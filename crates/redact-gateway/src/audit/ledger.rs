//! One deterministic, tenant-bound Redact record per processed request.

use std::cell::RefCell;
use std::future::Future;
use std::time::Duration;

use async_nats::{jetstream, ConnectOptions, ServerAddr};
use async_trait::async_trait;
use axum::response::Response;
use minicbor::Encoder;
use opentelemetry::trace::TraceContextExt;
use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;
use tracing_opentelemetry::OpenTelemetrySpanExt;

use super::{AuditContext, AuditDispatcher, AuditError, AuditEvent, AuditOutcome, AuditSink};
use crate::config::AuditSettings;
use crate::redact::RedactionOutcome;

const RECORD_TYPE: &str = "redact.request.processed";
const TIMEOUT: Duration = Duration::from_secs(3);

tokio::task_local! {
    static REQUEST: RefCell<AuditEvent>;
}

pub(crate) async fn process(
    audit: &AuditDispatcher,
    tenant: String,
    action: String,
    include_types: bool,
    request: impl Future<Output = Response>,
) -> Response {
    let trace = tracing::Span::current()
        .context()
        .span()
        .span_context()
        .trace_id();
    let event = AuditEvent::from_outcome(
        &RedactionOutcome::default(),
        AuditContext {
            tenant,
            action,
            trace_id: (trace != opentelemetry::trace::TraceId::INVALID).then(|| trace.to_string()),
            ..Default::default()
        },
    );
    let (response, mut event) = REQUEST
        .scope(RefCell::new(event), async {
            let response = request.await;
            (response, REQUEST.with(|record| record.borrow().clone()))
        })
        .await;
    if event.outcome == AuditOutcome::Allowed && !response.status().is_success() {
        event.outcome = match response.status().as_u16() {
            401 | 403 if event.provider_status.is_none() => AuditOutcome::Denied,
            _ => AuditOutcome::Error,
        };
    }
    if !include_types {
        event.entity_types.clear();
    }
    audit.enqueue(event);
    response
}

pub(crate) fn provider_status(status: u16) {
    let _ = REQUEST.try_with(|record| record.borrow_mut().provider_status = Some(status));
}

pub(crate) fn request_outcome(outcome: &RedactionOutcome) {
    let _ = REQUEST.try_with(|record| {
        let mut record = record.borrow_mut();
        record.redactions = outcome.redactions_applied;
        record.entity_types = outcome.entity_types();
        if outcome.is_blocked() {
            record.outcome = AuditOutcome::Blocked;
        }
    });
}

pub(super) fn capture_stage(stage: &AuditEvent) -> bool {
    REQUEST
        .try_with(|record| {
            let mut record = record.borrow_mut();
            record.outcome = stage.outcome;
            record.provider_status = stage.provider_status.or(record.provider_status);
            if let Some(digest) = &stage.content_sha256 {
                record.content_sha256 = Some(digest.clone());
            }
        })
        .is_ok()
}

pub(super) struct LedgerSink {
    address: ServerAddr,
    options: ConnectOptions,
    context: OnceCell<jetstream::Context>,
    metrics: Option<crate::telemetry::Metrics>,
}

impl std::fmt::Debug for LedgerSink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("LedgerSink").finish_non_exhaustive()
    }
}

impl LedgerSink {
    pub(super) fn new(
        audit: &AuditSettings,
        address: ServerAddr,
        metrics: Option<crate::telemetry::Metrics>,
    ) -> Result<Self, AuditError> {
        let settings = &audit.ledger;
        let mut options = ConnectOptions::new()
            .custom_inbox_prefix("_INBOX.producer.redact")
            .ignore_discovered_servers()
            .event_callback(|event| async move {
                if matches!(
                    event,
                    async_nats::Event::ServerError(_) | async_nats::Event::ClientError(_)
                ) {
                    tracing::warn!("ledger broker reported a connection or protocol error");
                }
            })
            .require_tls(address.tls_required());
        if let Some(path) = &settings.nkey_file {
            let seed = std::fs::read_to_string(path)
                .map_err(|_| AuditError::Config("cannot read ledger workload seed".into()))?;
            let seed = seed.trim();
            if !nkeys::KeyPair::from_seed(seed)
                .is_ok_and(|key| key.key_pair_type() == nkeys::KeyPairType::User)
            {
                return Err(AuditError::Config(
                    "invalid ledger workload user seed".into(),
                ));
            }
            options = options.nkey(seed.to_owned());
        }
        if let Some(path) = &settings.ca_file {
            std::fs::File::open(path)
                .map_err(|_| AuditError::Config("cannot read ledger CA".into()))?;
            options = options.add_root_certificates(path.clone());
        }
        Ok(Self {
            address,
            options,
            context: OnceCell::new(),
            metrics,
        })
    }

    async fn publish(&self, event: &AuditEvent) -> Result<(), AuditError> {
        let payload = encode(event)?;
        let id = format!(
            "{}/redact/{}/{}",
            event.tenant,
            event.event_id,
            hex::encode(Sha256::digest(&payload))
        );
        let context = self
            .context
            .get_or_try_init(|| async {
                self.options
                    .clone()
                    .connect(self.address.clone())
                    .await
                    .map(jetstream::new)
            })
            .await
            .map_err(|_| AuditError::Sink("ledger connection failed".into()))?;
        let mut headers = async_nats::HeaderMap::new();
        headers.insert("Nats-Msg-Id", id.as_str());
        let ack = context
            .publish_with_headers(
                format!("ledger.{}.{RECORD_TYPE}", event.tenant),
                headers,
                payload.into(),
            )
            .await
            .map_err(|_| AuditError::Sink("ledger publish failed".into()))?
            .await
            .map_err(|_| AuditError::Sink("ledger publish not acknowledged".into()))?;
        if ack.sequence == 0 || ack.stream.is_empty() {
            return Err(AuditError::Sink("invalid ledger acknowledgement".into()));
        }
        if let Some(metrics) = &self.metrics {
            metrics.record_audit_acknowledged();
        }
        Ok(())
    }
}

#[async_trait]
impl AuditSink for LedgerSink {
    fn name(&self) -> &'static str {
        "ledger"
    }

    async fn emit(&self, event: &AuditEvent) -> Result<(), AuditError> {
        tokio::time::timeout(TIMEOUT, self.publish(event))
            .await
            .map_err(|_| AuditError::Sink("ledger acknowledgement timed out".into()))?
    }
}

impl From<minicbor::encode::Error<std::convert::Infallible>> for AuditError {
    fn from(_: minicbor::encode::Error<std::convert::Infallible>) -> Self {
        Self::Config("ledger CBOR encoding failed".into())
    }
}

fn encode(event: &AuditEvent) -> Result<Vec<u8>, AuditError> {
    let invalid = || AuditError::Config("invalid Redact ledger record".into());
    let time = event
        .timestamp
        .timestamp_nanos_opt()
        .filter(|time| *time > 0)
        .ok_or_else(invalid)?;
    if uuid::Uuid::parse_str(&event.event_id).is_err()
        || !(1..=32).contains(&event.action.len())
        || !event
            .action
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'.')
    {
        return Err(invalid());
    }
    let types = event.entity_types.as_slice();
    if types.len() > 64 || types.iter().any(|name| !(1..=64).contains(&name.len())) {
        return Err(invalid());
    }
    let trace = event.trace_id.as_deref().filter(|trace| !trace.is_empty());
    if trace.is_some_and(|id| {
        id.len() != 32
            || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
            || id.bytes().all(|byte| byte == b'0')
    }) {
        return Err(invalid());
    }
    let mut record = Encoder::new(Vec::with_capacity(384));
    record
        .map(7 + u64::from(trace.is_some()) + u64::from(event.content_sha256.is_some()))?
        .str("id")?
        .str(&event.event_id)?
        .str("time")?
        .i64(time)?
        .str("type")?
        .str(RECORD_TYPE)?
        .str("attrs")?
        .map(3 + u64::from(!types.is_empty()) + u64::from(event.provider_status.is_some()))?
        .str("action")?
        .str(&event.action)?
        .str("outcome")?
        .str(event.outcome.as_str())?
        .str("redactions")?
        .u64(event.redactions as u64)?;
    if !types.is_empty() {
        record.str("entity_types")?.array(types.len() as u64)?;
        for name in types {
            record.str(name)?;
        }
    }
    if let Some(status) = event.provider_status {
        record.str("provider_status")?.u16(status)?;
    }
    record
        .str("source")?
        .str("redact")?
        .str("tenant")?
        .str(&event.tenant)?;
    if let Some(digest) = &event.content_sha256 {
        let mut bytes = [0; 32];
        hex::decode_to_slice(digest, &mut bytes).map_err(|_| invalid())?;
        record
            .str("digests")?
            .map(1)?
            .str("sha256:request")?
            .bytes(&bytes)?;
    }
    if let Some(id) = trace {
        record.str("trace_id")?.str(id)?;
    }
    record.str("specversion")?.str("censgate.ledger/v1")?;
    let bytes = record.into_writer();
    if bytes.len() > 16 * 1024 {
        return Err(invalid());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AuditExport, LedgerSettings};

    fn fixture() -> AuditEvent {
        let mut event = AuditEvent::from_outcome(
            &RedactionOutcome::default(),
            AuditContext {
                tenant: "demo".into(),
                action: "chat.completions".into(),
                subject: Some("private-user".into()),
                session_id: Some("private-session".into()),
                profile: "private-profile".into(),
                ..Default::default()
            },
        );
        event.event_id = "00000000-0000-4000-8000-000000000001".into();
        event.timestamp = chrono::DateTime::from_timestamp_nanos(1_797_638_400_123_456_789);
        event.redactions = 1;
        event
    }

    #[test]
    fn matches_independent_redact_vectors() {
        let mut event = fixture();
        let minimal = include_str!("../../testvectors/minimal.cbor.hex").trim();
        assert_eq!(hex::encode(encode(&event).unwrap()), minimal);
        event.entity_types = vec!["EMAIL_ADDRESS".into()];
        event.content_sha256 = Some(crate::redact::content_digest("[EMAIL_ADDRESS]"));
        event.trace_id = Some("0123456789abcdef0123456789abcdef".into());
        event.provider_status = Some(200);
        assert_eq!(
            hex::encode(encode(&event).unwrap()),
            include_str!("../../testvectors/full.cbor.hex").trim()
        );
    }

    #[test]
    fn rejects_unrepresentable_records() {
        let mut event = fixture();
        event.action = "x".repeat(33);
        assert!(encode(&event).is_err());
        event.action = "redact".into();
        event.entity_types = vec!["x".repeat(65)];
        assert!(encode(&event).is_err());
        event.entity_types = vec!["x".into(); 65];
        assert!(encode(&event).is_err());
        event.entity_types.clear();
        event.content_sha256 = Some("not a digest".into());
        assert!(encode(&event).is_err());
        event.content_sha256 = None;
        event.timestamp = chrono::DateTime::UNIX_EPOCH;
        assert!(encode(&event).is_err());
    }

    #[tokio::test]
    async fn tenant_mismatch_is_not_routed_and_is_reported_once() {
        let settings = AuditSettings {
            export: AuditExport::Ledger,
            ledger: LedgerSettings {
                tenants: ["other".into()].into(),
                url: "nats://127.0.0.1:4222".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let dispatcher = crate::audit::build_dispatcher(&settings, None).unwrap();
        dispatcher.emit(fixture());
        dispatcher.flush().await.unwrap();
        assert_eq!(dispatcher.dropped(), 1);
        dispatcher.shutdown().await.unwrap();
    }
}
