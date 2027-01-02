// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! Bounded audit dispatch to structured logs or JetStream.
//!
//! The gateway only **emits** audit records. Durable, immutable or WORM
//! retention is the operator's sink responsibility (for example an
//! OpenTelemetry Collector pipeline writing to object storage). This module
//! does not implement a database.

pub(crate) mod ledger;
pub mod sinks;

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures_util::future::join_all;
use futures_util::stream::{FuturesUnordered, StreamExt};
use serde::Serialize;
use thiserror::Error;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::config::{AuditExport, AuditSettings};
use crate::redact::RedactionOutcome;
use crate::telemetry::semconv;

pub use sinks::{FileSink, NoopSink, OtlpSink, StdoutSink};

/// Audit emission failures.
#[derive(Debug, Error)]
pub enum AuditError {
    /// The configured sink rejected the record.
    #[error("audit sink error: {0}")]
    Sink(String),
    /// Configuration is incomplete or inconsistent.
    #[error("audit configuration error: {0}")]
    Config(String),
    /// The dispatcher has been shut down.
    #[error("audit dispatcher shut down")]
    ShutDown,
}

impl AuditError {
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::Sink(_) => "sink",
            Self::Config(_) => "configuration",
            Self::ShutDown => "shut_down",
        }
    }
}

/// High-level outcome recorded on an audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    /// Request was allowed to proceed.
    Allowed,
    /// Policy blocked the payload.
    Blocked,
    /// Authentication / authorization denied the caller.
    Denied,
    /// Processing failed.
    Error,
}

impl AuditOutcome {
    /// Stable wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Blocked => "blocked",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }
}

/// A single audit record. Never carries prompt text, completions, or entity values.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    /// Stable event name (`redact.gateway.request`, …).
    pub event_name: &'static str,
    /// Random UUID v4.
    pub event_id: String,
    /// Event timestamp (UTC).
    pub timestamp: DateTime<Utc>,
    /// Gateway action (for example `chat.completions`).
    pub action: String,
    /// High-level outcome.
    pub outcome: AuditOutcome,
    /// Policy profile name.
    pub profile: String,
    /// Tenant identifier.
    pub tenant: String,
    /// Optional session id.
    pub session_id: Option<String>,
    /// Optional subject (caller id), never a secret.
    pub subject: Option<String>,
    /// Number of redactions applied.
    pub redactions: usize,
    /// Tokens minted.
    pub tokens_issued: usize,
    /// Detected entity types (omitted from sinks when configured off).
    pub entity_types: Vec<String>,
    /// Counts per entity type.
    pub entity_counts: BTreeMap<String, usize>,
    /// Entity types that triggered a block.
    pub blocked_entities: Vec<String>,
    /// SHA-256 of the **redacted** payload, never the original.
    pub content_sha256: Option<String>,
    /// Upstream HTTP status when known.
    pub provider_status: Option<u16>,
    /// Low-cardinality error class.
    pub error_type: Option<String>,
    /// Correlated trace id.
    pub trace_id: Option<String>,
    /// Correlated span id.
    pub span_id: Option<String>,
}

/// Context fields that accompany a [`RedactionOutcome`] when building an event.
#[derive(Debug, Clone, Default)]
pub struct AuditContext {
    /// Event name constant.
    pub event_name: &'static str,
    /// Gateway action.
    pub action: String,
    /// Outcome.
    pub outcome: Option<AuditOutcome>,
    /// Policy profile.
    pub profile: String,
    /// Tenant.
    pub tenant: String,
    /// Session id.
    pub session_id: Option<String>,
    /// Subject.
    pub subject: Option<String>,
    /// Digest of the redacted payload.
    pub content_sha256: Option<String>,
    /// Provider HTTP status.
    pub provider_status: Option<u16>,
    /// Error type.
    pub error_type: Option<String>,
    /// Trace id.
    pub trace_id: Option<String>,
    /// Span id.
    pub span_id: Option<String>,
    /// Whether to include entity type names.
    pub include_entity_types: bool,
}

impl AuditEvent {
    /// Build an event from a redaction outcome and request context.
    pub fn from_outcome(outcome: &RedactionOutcome, ctx: AuditContext) -> Self {
        let audit_outcome = ctx.outcome.unwrap_or_else(|| {
            if outcome.is_blocked() {
                AuditOutcome::Blocked
            } else {
                AuditOutcome::Allowed
            }
        });
        let entity_types = if ctx.include_entity_types {
            outcome.entity_types()
        } else {
            Vec::new()
        };
        Self {
            event_name: if ctx.event_name.is_empty() {
                semconv::event::RESPONSE
            } else {
                ctx.event_name
            },
            event_id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            action: ctx.action,
            outcome: audit_outcome,
            profile: ctx.profile,
            tenant: ctx.tenant,
            session_id: ctx.session_id,
            subject: ctx.subject,
            redactions: outcome.redactions_applied,
            tokens_issued: outcome.tokens_issued,
            entity_types,
            entity_counts: outcome.entity_counts.clone(),
            blocked_entities: outcome.blocked_entities.clone(),
            content_sha256: ctx.content_sha256,
            provider_status: ctx.provider_status,
            error_type: ctx.error_type,
            trace_id: ctx.trace_id,
            span_id: ctx.span_id,
        }
    }

    /// JSON object suitable for line-oriented sinks.
    pub fn to_json(&self, include_entity_types: bool) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("event_name".into(), self.event_name.into());
        map.insert("event_id".into(), self.event_id.clone().into());
        map.insert("timestamp".into(), self.timestamp.to_rfc3339().into());
        map.insert("action".into(), self.action.clone().into());
        map.insert("outcome".into(), self.outcome.as_str().into());
        map.insert("profile".into(), self.profile.clone().into());
        map.insert("tenant".into(), self.tenant.clone().into());
        if let Some(v) = &self.session_id {
            map.insert("session_id".into(), v.clone().into());
        }
        if let Some(v) = &self.subject {
            map.insert("subject".into(), v.clone().into());
        }
        map.insert("redactions".into(), self.redactions.into());
        map.insert("tokens_issued".into(), self.tokens_issued.into());
        if include_entity_types {
            map.insert(
                "entity_types".into(),
                serde_json::to_value(&self.entity_types).unwrap_or_default(),
            );
        }
        map.insert(
            "entity_counts".into(),
            serde_json::to_value(&self.entity_counts).unwrap_or_default(),
        );
        map.insert(
            "blocked_entities".into(),
            serde_json::to_value(&self.blocked_entities).unwrap_or_default(),
        );
        if let Some(v) = &self.content_sha256 {
            map.insert("content_sha256".into(), v.clone().into());
        }
        if let Some(v) = self.provider_status {
            map.insert("provider_status".into(), v.into());
        }
        if let Some(v) = &self.error_type {
            map.insert("error_type".into(), v.clone().into());
        }
        if let Some(v) = &self.trace_id {
            map.insert("trace_id".into(), v.clone().into());
        }
        if let Some(v) = &self.span_id {
            map.insert("span_id".into(), v.clone().into());
        }
        serde_json::Value::Object(map)
    }
}

/// Destination for audit records.
#[async_trait]
pub trait AuditSink: Send + Sync + Debug {
    /// Stable sink name for diagnostics.
    fn name(&self) -> &'static str;

    /// Emit one audit event.
    async fn emit(&self, event: &AuditEvent) -> Result<(), AuditError>;

    /// Flush buffered state. Default is a no-op.
    async fn flush(&self) -> Result<(), AuditError> {
        Ok(())
    }
}

type Reply = tokio::sync::oneshot::Sender<Result<(), AuditError>>;

enum DispatchMsg {
    Event(Box<AuditEvent>),
    Flush(Reply),
    Shutdown(Reply),
}

struct Losses {
    count: AtomicU64,
    metrics: Option<crate::telemetry::Metrics>,
}

impl Losses {
    fn record(&self) -> u64 {
        if let Some(metrics) = &self.metrics {
            metrics.record_audit_dropped(1);
        }
        self.count.fetch_add(1, Ordering::Relaxed) + 1
    }
}

type Queue = mpsc::Sender<DispatchMsg>;

enum Queues {
    Shared(Queue),
    Ledger(LedgerQueues),
}

/// One queue per tenant, so a slow or refused tenant cannot hold up another.
/// Admission has already checked the tenant. A tenant that is not in the
/// settings gets its queue with its first record.
struct LedgerQueues {
    tenants: Mutex<BTreeMap<String, Queue>>,
    from_token: bool,
    open: Box<dyn Fn() -> Queue + Send + Sync>,
}

impl LedgerQueues {
    fn get(&self, tenant: &str) -> Option<Queue> {
        let mut tenants = self.tenants.lock().unwrap_or_else(|err| err.into_inner());
        if self.from_token && !tenants.contains_key(tenant) {
            tenants.insert(tenant.to_owned(), (self.open)());
        }
        tenants.get(tenant).cloned()
    }

    fn all(&self) -> Vec<Queue> {
        let tenants = self.tenants.lock().unwrap_or_else(|err| err.into_inner());
        tenants.values().cloned().collect()
    }
}

/// Non-blocking audit dispatcher with bounded, tenant-isolated ledger queues.
pub struct AuditDispatcher {
    queues: Queues,
    dropped: Arc<Losses>,
    include_entity_types: bool,
    sink_name: &'static str,
}

impl std::fmt::Debug for AuditDispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditDispatcher")
            .field("sink", &self.sink_name)
            .field("dropped", &self.dropped())
            .finish()
    }
}

impl AuditDispatcher {
    /// Enqueue an event. Never blocks the request path.
    ///
    /// On a full queue the record is dropped, the drop counter is incremented,
    /// and a rate-limited warning is logged.
    pub fn emit(&self, mut event: AuditEvent) {
        if matches!(self.queues, Queues::Ledger(_)) {
            if ledger::capture_stage(&event) {
                return;
            }
            if !self.include_entity_types {
                event.entity_types.clear();
            }
        }
        self.enqueue(event);
    }

    fn enqueue(&self, event: AuditEvent) {
        let queue = match &self.queues {
            Queues::Shared(queue) => queue.clone(),
            Queues::Ledger(queues) => {
                let Some(queue) = queues.get(&event.tenant) else {
                    self.dropped.record();
                    return;
                };
                queue
            }
        };
        match queue.try_send(DispatchMsg::Event(Box::new(event))) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                let n = self.dropped.record();
                // Rate-limit: warn on the first drop and every 100 thereafter.
                if n == 1 || n.is_multiple_of(100) {
                    tracing::warn!(
                        dropped = n,
                        sink = self.sink_name,
                        "audit queue full; dropping records"
                    );
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                let n = self.dropped.record();
                if n == 1 || n.is_multiple_of(100) {
                    tracing::warn!(
                        dropped = n,
                        sink = self.sink_name,
                        "audit dispatcher closed; dropping records"
                    );
                }
            }
        }
    }

    /// Number of queue drops and records that exhausted delivery attempts.
    pub fn dropped(&self) -> u64 {
        self.dropped.count.load(Ordering::Relaxed)
    }

    /// Whether entity types are included in emitted JSON / attributes.
    pub fn include_entity_types(&self) -> bool {
        self.include_entity_types
    }

    /// Ask the worker to flush the sink.
    pub async fn flush(&self) -> Result<(), AuditError> {
        self.barrier(false).await
    }

    /// Drain pending records and wait for the worker to flush and stop.
    pub async fn shutdown(&self) -> Result<(), AuditError> {
        self.barrier(true).await
    }

    async fn barrier(&self, shutdown: bool) -> Result<(), AuditError> {
        let send = |queue: Queue| async move {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let msg = if shutdown {
                DispatchMsg::Shutdown(tx)
            } else {
                DispatchMsg::Flush(tx)
            };
            queue.send(msg).await.map_err(|_| AuditError::ShutDown)?;
            rx.await.map_err(|_| AuditError::ShutDown)?
        };
        match &self.queues {
            Queues::Shared(queue) => send(queue.clone()).await,
            Queues::Ledger(queues) => join_all(queues.all().into_iter().map(send))
                .await
                .into_iter()
                .collect(),
        }
    }
}

/// Build a dispatcher for the configured audit sink.
///
/// `logger_provider` is required when `export` is [`AuditExport::Otlp`].
pub fn build_dispatcher(
    settings: &AuditSettings,
    logger_provider: Option<&opentelemetry_sdk::logs::SdkLoggerProvider>,
) -> Result<AuditDispatcher, AuditError> {
    build_with_metrics(settings, logger_provider, None)
}

pub(crate) fn build_with_metrics(
    settings: &AuditSettings,
    logger_provider: Option<&opentelemetry_sdk::logs::SdkLoggerProvider>,
    metrics: Option<crate::telemetry::Metrics>,
) -> Result<AuditDispatcher, AuditError> {
    let dropped = Arc::new(Losses {
        count: AtomicU64::new(0),
        metrics,
    });
    // A tenant's queue can open later, from code that is not on the runtime.
    let runtime = tokio::runtime::Handle::current();
    let capacity = settings.queue_capacity.max(1);
    let losses = dropped.clone();
    let spawn = move |sink: Arc<dyn AuditSink>, concurrency| {
        let (tx, rx) = mpsc::channel(capacity);
        runtime.spawn(run_worker(rx, sink, losses.clone(), concurrency));
        tx
    };
    let queues = match settings.export {
        AuditExport::Ledger => {
            let address = settings
                .ledger
                .address()
                .map_err(|err| AuditError::Config(err.to_string()))?;
            let sink = Arc::new(ledger::LedgerSink::new(
                settings,
                address,
                dropped.metrics.clone(),
            )?);
            let open = move || spawn(sink.clone(), 32);
            let tenants = settings.ledger.tenants.iter();
            Queues::Ledger(LedgerQueues {
                tenants: Mutex::new(tenants.map(|name| (name.clone(), open())).collect()),
                from_token: settings.ledger.tenants_from_token,
                open: Box::new(open),
            })
        }
        AuditExport::Off => Queues::Shared(spawn(Arc::new(NoopSink), 1)),
        AuditExport::Stdout => Queues::Shared(spawn(
            Arc::new(StdoutSink::new(settings.include_entity_types)),
            1,
        )),
        AuditExport::File => {
            let path = settings.file_path.clone().ok_or_else(|| {
                AuditError::Config("audit export is file but no path is configured".into())
            })?;
            Queues::Shared(spawn(
                Arc::new(FileSink::new(path, settings.include_entity_types)?),
                1,
            ))
        }
        AuditExport::Otlp => {
            let provider = logger_provider.ok_or_else(|| {
                AuditError::Config(
                    "audit export is otlp but no OpenTelemetry logger provider was supplied".into(),
                )
            })?;
            Queues::Shared(spawn(
                Arc::new(OtlpSink::new(provider, settings.include_entity_types)),
                1,
            ))
        }
    };

    Ok(AuditDispatcher {
        queues,
        dropped,
        include_entity_types: settings.include_entity_types,
        sink_name: settings.export.as_str(),
    })
}

async fn run_worker(
    mut rx: mpsc::Receiver<DispatchMsg>,
    sink: Arc<dyn AuditSink>,
    dropped: Arc<Losses>,
    concurrency: usize,
) {
    let mut failure = None;
    let mut pending = FuturesUnordered::new();
    let mut barrier: Option<(bool, Reply)> = None;
    loop {
        if pending.is_empty() {
            if let Some((shutdown, reply)) = barrier.take() {
                let result = sink.flush().await.and(failure.take().map_or(Ok(()), Err));
                let _ = reply.send(result);
                if shutdown {
                    return;
                }
            }
        }
        tokio::select! {
            Some(result) = pending.next(), if !pending.is_empty() => {
                let result: Result<(), AuditError> = result;
                if let Err(err) = result {
                    let count = dropped.record();
                    if count == 1 || count.is_multiple_of(100) {
                        tracing::warn!(component = "audit", operation = "emit", kind = err.kind(), sink = sink.name(), dropped = count, "audit emit failed");
                    }
                    failure = Some(err);
                }
            }
            message = rx.recv(), if barrier.is_none() && pending.len() < concurrency => {
                match message {
                    Some(DispatchMsg::Event(event)) => {
                        let sink = sink.as_ref();
                        pending.push(async move { emit_with_retry(sink, &event).await });
                    }
                    Some(DispatchMsg::Flush(reply)) => barrier = Some((false, reply)),
                    Some(DispatchMsg::Shutdown(reply)) => barrier = Some((true, reply)),
                    None => {
                        while let Some(result) = pending.next().await {
                            if result.is_err() {
                                dropped.record();
                            }
                        }
                        return;
                    }
                }
            }
        }
    }
}

async fn emit_with_retry(sink: &dyn AuditSink, event: &AuditEvent) -> Result<(), AuditError> {
    const ATTEMPTS: u32 = 3;
    let mut delay = Duration::from_millis(10);
    let mut last_err = None;
    for attempt in 0..ATTEMPTS {
        match sink.emit(event).await {
            Ok(()) => return Ok(()),
            Err(err @ AuditError::Config(_)) => return Err(err),
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < ATTEMPTS {
                    tokio::time::sleep(delay).await;
                    delay = delay.saturating_mul(2);
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| AuditError::Sink("unknown".into())))
}
