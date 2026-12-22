//! Redact record delivery and compatibility routes.

mod support;

use async_nats::jetstream::{self, stream};
use futures_util::StreamExt;
use redact_gateway::audit::{AuditContext, AuditEvent};
use redact_gateway::config::{
    schema::GatewayDocument, AuditExport, AuthMode, ResolvedConfig, VaultBackend,
};
use redact_gateway::GatewayServer;
use serde_json::json;
use sha2::{Digest, Sha256};
use support::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

#[derive(Clone, Copy)]
enum BrokerReply {
    Disconnect,
    WrongInbox,
    Ack(&'static str),
    IsolatePermissionError,
}

struct Publication {
    id: String,
    payload: Vec<u8>,
}

async fn fake_ledger_broker(
    replies: Vec<BrokerReply>,
) -> (String, tokio::task::JoinHandle<Vec<Publication>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut publications = Vec::new();
        let mut received_pong = false;
        let isolate = matches!(replies.first(), Some(BrokerReply::IsolatePermissionError));
        let mut healthy_inbox = None;
        let mut denied_count = 0;
        while publications.len() < replies.len() || !received_pong {
            let (socket, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = socket.into_split();
            let mut reader = BufReader::new(reader);
            writer
                .write_all(b"INFO {\"server_id\":\"test\",\"version\":\"2.10.0\",\"proto\":1,\"host\":\"127.0.0.1\",\"port\":4222,\"max_payload\":1048576,\"headers\":true}\r\nPING\r\n")
                .await
                .unwrap();
            let mut subscription = None;
            let mut connected = false;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap() == 0 {
                    assert!(!isolate, "publisher closed the shared connection early");
                    break;
                }
                let fields: Vec<_> = line.split_ascii_whitespace().collect();
                match fields.first().copied() {
                    Some("CONNECT") => connected = true,
                    Some("SUB") => {
                        assert!(connected);
                        assert_eq!(fields.len(), 3);
                        assert!(fields[1].starts_with("_INBOX.producer.redact."));
                        assert!(fields[1].ends_with(".*"));
                        subscription = Some((
                            fields[1].trim_end_matches('*').to_owned(),
                            fields[2].to_owned(),
                        ));
                    }
                    Some("PING") => writer.write_all(b"PONG\r\n").await.unwrap(),
                    Some("PONG") => received_pong = true,
                    Some("HPUB") => {
                        assert_eq!(fields.len(), 5);
                        if !isolate {
                            assert_eq!(fields[1], "ledger.default.redact.request.processed");
                        }
                        let (prefix, sid) =
                            subscription.as_ref().expect("missing inbox subscription");
                        assert!(fields[2].starts_with(prefix));
                        let header_len: usize = fields[3].parse().unwrap();
                        let total_len: usize = fields[4].parse().unwrap();
                        assert!(header_len <= total_len);
                        let mut frame = vec![0; total_len + 2];
                        reader.read_exact(&mut frame).await.unwrap();
                        assert_eq!(&frame[total_len..], b"\r\n");
                        let headers = std::str::from_utf8(&frame[..header_len]).unwrap();
                        let id = headers
                            .lines()
                            .find_map(|header| header.strip_prefix("Nats-Msg-Id:"))
                            .expect("missing Nats-Msg-Id")
                            .trim()
                            .to_owned();
                        publications.push(Publication {
                            id,
                            payload: frame[header_len..total_len].to_vec(),
                        });
                        match replies[publications.len() - 1] {
                            BrokerReply::Disconnect => break,
                            BrokerReply::IsolatePermissionError => {
                                match fields[1] {
                                    "ledger.healthy.redact.request.processed" => {
                                        assert!(
                                            healthy_inbox.replace(fields[2].to_owned()).is_none(),
                                            "healthy record was republished"
                                        );
                                    }
                                    "ledger.denied.redact.request.processed" => denied_count += 1,
                                    subject => panic!("unexpected subject: {subject}"),
                                }
                                if publications.len() >= 2 {
                                    writer
                                        .write_all(b"-ERR 'Permissions Violation for Publish to \"ledger.denied.redact.request.processed\"'\r\n")
                                        .await
                                        .unwrap();
                                }
                                if publications.len() == 2 {
                                    assert_eq!(denied_count, 1);
                                    let inbox = healthy_inbox
                                        .as_ref()
                                        .expect("healthy record not in flight");
                                    let body = r#"{"stream":"REDACT_TEST","seq":1}"#;
                                    let ack =
                                        format!("MSG {inbox} {sid} {}\r\n{body}\r\n", body.len());
                                    writer.write_all(ack.as_bytes()).await.unwrap();
                                }
                            }
                            reply => {
                                let (subject, body) = match reply {
                                    BrokerReply::WrongInbox => (
                                        format!("{prefix}wrong"),
                                        r#"{"stream":"REDACT_TEST","seq":1}"#,
                                    ),
                                    BrokerReply::Ack(body) => (fields[2].to_owned(), body),
                                    BrokerReply::Disconnect
                                    | BrokerReply::IsolatePermissionError => unreachable!(),
                                };
                                writer
                                    .write_all(
                                        format!("MSG {subject} {sid} {}\r\n{body}\r\n", body.len())
                                            .as_bytes(),
                                    )
                                    .await
                                    .unwrap();
                            }
                        }
                    }
                    other => panic!("unexpected NATS command: {other:?}"),
                }
                if publications.len() == replies.len() && received_pong {
                    return publications;
                }
            }
        }
        publications
    });
    (format!("nats://{address}"), task)
}

async fn exercise_ledger_broker(replies: Vec<BrokerReply>, succeeds: bool) {
    let count = replies.len();
    let (url, broker) = fake_ledger_broker(replies).await;
    let mut config = ResolvedConfig::default();
    config.audit.export = AuditExport::Ledger;
    config.audit.ledger.url = url;
    config.audit.ledger.tenants.insert("default".into());
    let audit = redact_gateway::audit::build_dispatcher(&config.audit, None).unwrap();
    let event = AuditEvent::from_outcome(
        &Default::default(),
        AuditContext {
            tenant: "default".into(),
            action: "redact".into(),
            ..Default::default()
        },
    );
    audit.emit(event.clone());
    let result = tokio::time::timeout(std::time::Duration::from_secs(15), audit.shutdown())
        .await
        .expect("audit delivery timed out");
    assert_eq!(result.is_ok(), succeeds);
    assert_eq!(audit.dropped(), u64::from(!succeeds));
    let publications = tokio::time::timeout(std::time::Duration::from_secs(3), broker)
        .await
        .expect("fake broker did not finish")
        .unwrap();
    assert_eq!(publications.len(), count);
    let first = &publications[0];
    assert_eq!(
        first.id,
        format!(
            "default/redact/{}/{}",
            event.event_id,
            hex::encode(Sha256::digest(&first.payload))
        )
    );
    for publication in &publications[1..] {
        assert_eq!(publication.id, first.id);
        assert_eq!(publication.payload, first.payload);
    }
}

#[tokio::test]
async fn ledger_retries_disconnect_and_wrong_inbox_with_same_message_id() {
    exercise_ledger_broker(
        vec![
            BrokerReply::Disconnect,
            BrokerReply::WrongInbox,
            BrokerReply::Ack(r#"{"stream":"REDACT_TEST","seq":1,"duplicate":true}"#),
        ],
        true,
    )
    .await;
}

#[tokio::test]
async fn ledger_accepts_a_valid_ack() {
    exercise_ledger_broker(
        vec![BrokerReply::Ack(r#"{"stream":"REDACT_TEST","seq":1}"#)],
        true,
    )
    .await;
}

#[tokio::test]
async fn ledger_publish_permission_error_preserves_concurrent_healthy_ack() {
    let (url, broker) = fake_ledger_broker(vec![BrokerReply::IsolatePermissionError; 4]).await;
    let mut config = ResolvedConfig::default();
    config.audit.export = AuditExport::Ledger;
    config.audit.ledger.url = url;
    config
        .audit
        .ledger
        .tenants
        .extend(["denied".into(), "healthy".into()]);
    let audit = redact_gateway::audit::build_dispatcher(&config.audit, None).unwrap();
    for tenant in ["denied", "healthy"] {
        audit.emit(AuditEvent::from_outcome(
            &Default::default(),
            AuditContext {
                tenant: tenant.into(),
                action: "redact".into(),
                ..Default::default()
            },
        ));
    }
    let (result, publications) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        tokio::join!(audit.shutdown(), broker)
    })
    .await
    .expect("audit delivery timed out");
    let publications = publications.unwrap();
    assert!(result.is_err());
    assert_eq!(audit.dropped(), 1);
    let denied: Vec<_> = publications
        .iter()
        .filter(|publication| publication.id.starts_with("denied/"))
        .collect();
    assert_eq!(denied.len(), 3);
    assert!(denied
        .iter()
        .all(|publication| publication.id == denied[0].id
            && publication.payload == denied[0].payload));
    assert_eq!(
        publications
            .iter()
            .filter(|publication| publication.id.starts_with("healthy/"))
            .count(),
        1
    );
}

#[tokio::test]
async fn ledger_rejects_invalid_acks_after_three_attempts() {
    for ack in [
        r#"{"stream":"","seq":1}"#,
        r#"{"stream":"REDACT_TEST","seq":0}"#,
        r#"{"error":{"code":503,"description":"unavailable"}}"#,
        "not json",
    ] {
        exercise_ledger_broker(vec![BrokerReply::Ack(ack); 3], false).await;
    }
}

#[test]
fn scoped_oidc_requires_jetstream_and_audience_validation() {
    let mut config = ResolvedConfig::default();
    config.auth.mode = AuthMode::Oidc;
    config.auth.oidc.issuer = Some("https://issuer.example.com".into());
    config.auth.oidc.audience = Some("redact".into());
    config.auth.oidc.tenant_claim = Some("tid".into());
    assert!(config.validate().is_err());
    config.audit.export = AuditExport::Ledger;
    config.audit.ledger.url = "nats://127.0.0.1:4222".into();
    config.audit.ledger.tenants.insert("demo".into());
    config.validate().unwrap();
    config.auth.oidc.allow_missing_audience = true;
    assert!(config.validate().is_err());
}

#[test]
fn ledger_config_validates_and_freezes_the_tenant_boundary() {
    let mut config = ResolvedConfig::default();
    let doc = GatewayDocument::from_yaml(
        r#"
auth:
  mode: api_key
  tenant_key_files: {demo: demo.key}
audit:
  export: ledger
  ledger:
    url: tls://example.invalid:4222
    tenants: [demo]
    nkey_file: redact.seed
    ca_file: ca.pem
"#,
        "test",
    )
    .unwrap();
    doc.apply(&mut config, Some(std::path::Path::new("/test")))
        .unwrap();
    config.validate().unwrap();
    assert_eq!(
        config.audit.ledger.nkey_file.as_deref().unwrap(),
        std::path::Path::new("/test").join("redact.seed")
    );
    let mut next = config.clone();
    next.audit.ledger.tenants = ["other".into()].into();
    assert!(config
        .restart_required_changes(&next)
        .contains(&"audit.ledger"));
    assert_eq!(
        config.effective_for_reload(next).audit.ledger,
        config.audit.ledger
    );
    for bad in [
        "",
        "a.b",
        "*",
        "a>",
        "Upper",
        "-alpha",
        "_alpha",
        &"x".repeat(65),
    ] {
        config.audit.ledger.tenants = [bad.into()].into();
        config.auth.tenant_key_files = [(bad.into(), "demo.key".into())].into();
        assert!(config.validate().is_err());
    }
    config.audit.ledger.tenants = ["demo".into()].into();
    config.auth.tenant_key_files = [("demo".into(), "demo.key".into())].into();
    for bad in [
        "nats://example.invalid",
        "tls://user:pass@example.invalid",
        "tls://example.invalid?token=bad",
        "tls://example.invalid/path",
    ] {
        config.audit.ledger.url = bad.into();
        assert!(config.validate().is_err());
    }
}

#[tokio::test]
async fn mesh_transport_requires_an_explicit_workload_user_seed() {
    let files = tempfile::tempdir().unwrap();
    let path = files.path().join("redact.seed");
    let mut config = ResolvedConfig::default();
    config.audit.export = AuditExport::Ledger;
    config.audit.ledger.url = "nats://broker.example.invalid:4222".into();
    config.audit.ledger.tenants.insert("default".into());
    config.audit.ledger.mesh_mtls = true;
    assert!(config.validate().is_err());
    config.audit.ledger.nkey_file = Some(path.clone());
    assert!(config.validate().is_err());
    config.audit.ledger.url = "nats://broker.example.svc.cluster.local:4222".into();
    config.validate().unwrap();
    config.audit.ledger.mesh_mtls = false;
    assert!(config.validate().is_err());
    config.audit.ledger.mesh_mtls = true;
    config.audit.ledger.ca_file = Some("ca.pem".into());
    assert!(config.validate().is_err());
    config.audit.ledger.ca_file = None;
    for invalid in [
        "not-a-seed".to_owned(),
        nkeys::KeyPair::new_account().seed().unwrap(),
    ] {
        std::fs::write(&path, invalid).unwrap();
        assert!(GatewayServer::new(config.clone()).await.is_err());
    }
    std::fs::write(
        &path,
        format!("{}\n", nkeys::KeyPair::new_user().seed().unwrap()),
    )
    .unwrap();
    GatewayServer::new(config).await.unwrap();
}

#[tokio::test]
async fn tenant_keys_bind_audit_and_restore_without_header_overrides() {
    let files = tempfile::tempdir().unwrap();
    let alpha = files.path().join("alpha.key");
    let beta = files.path().join("beta.key");
    std::fs::write(&alpha, "caller-alpha\n").unwrap();
    std::fs::write(&beta, "caller-alpha\n").unwrap();
    let mut config = ResolvedConfig::default();
    config.auth.mode = AuthMode::ApiKey;
    config.auth.tenant_key_files = [("alpha".into(), alpha), ("beta".into(), beta.clone())].into();
    config.vault.backend = VaultBackend::Memory;
    config.policy = std::sync::Arc::new(policy_with(tokenize_profile(true)));
    assert!(config.validate().is_err());
    config.audit.export = AuditExport::Ledger;
    config.audit.ledger.url = "nats://127.0.0.1:1".into();
    config.audit.ledger.tenants.insert("alpha".into());
    assert!(config.validate().is_err());
    config.audit.ledger.tenants.insert("beta".into());
    config.auth.api_keys.push("shared".into());
    assert!(config.validate().is_err());
    config.auth.api_keys.clear();
    config.validate().unwrap();
    assert!(GatewayServer::new(config.clone()).await.is_err());
    std::fs::write(&beta, "caller-beta\n").unwrap();
    let server = GatewayServer::new(config).await.unwrap();
    let router = server.router();
    let original = json!({"text":"alpha@example.com", "session_id":"shared-context"});
    let owner = [("authorization", "Bearer caller-alpha")];
    let foreign = [
        ("authorization", "Bearer caller-beta"),
        ("x-tenant-id", "alpha"),
    ];
    let minted =
        post_json_with_headers(router.clone(), "/v1/redact", original.clone(), &owner).await;
    assert_eq!(minted.status, 200);
    assert_ne!(minted.json()["text"], original["text"]);
    let restore = json!({"text":minted.json()["text"], "session_id":"shared-context"});
    let missed =
        post_json_with_headers(router.clone(), "/v1/restore", restore.clone(), &foreign).await;
    assert_eq!(missed.status, 200);
    assert_eq!(missed.json()["text"], restore["text"]);
    let restored = post_json_with_headers(router, "/v1/restore", restore, &owner).await;
    assert_eq!(restored.json()["text"], original["text"]);
    assert!(server.audit().shutdown().await.is_err());
    assert_eq!(server.audit().dropped(), 3);
}

#[tokio::test]
async fn supported_gateway_routes_have_no_deprecation_or_sunset() {
    let upstream = mock_json_upstream(chat_response("ok")).await;
    let router = router_for(config_for(&upstream)).await;
    for path in [
        "/v1/redact",
        "/v1/restore",
        "/v1/vault/context/verify",
        "/v1/credentials/predecessors",
    ] {
        let response = post_json(router.clone(), path, json!({"text":"hello"})).await;
        assert!(!response.headers.contains_key("deprecation"));
        assert!(!response.headers.contains_key("sunset"));
    }
    let erased =
        delete_json_with_headers(router.clone(), "/v1/vault/context", json!({}), &[]).await;
    assert!(!erased.headers.contains_key("deprecation"));
    assert!(!erased.headers.contains_key("sunset"));
    let chat = post_json(
        router.clone(),
        "/v1/chat/completions",
        chat_request("hello"),
    )
    .await;
    assert!(!chat.headers.contains_key("deprecation"));
    assert!(!get_path(router, "/v1/compliance/status")
        .await
        .headers
        .contains_key("deprecation"));
}

#[tokio::test]
#[ignore = "requires a dedicated empty local JetStream server on LEDGER_TEST_URL"]
async fn tenant_bursts_are_isolated_even_when_one_stream_disappears() {
    let url = std::env::var("LEDGER_TEST_URL").unwrap();
    assert!(url.starts_with("nats://127.0.0.1:"));
    let js = jetstream::new(async_nats::connect(&url).await.unwrap());
    let mut config = ResolvedConfig::default();
    config.audit.export = AuditExport::Ledger;
    config.audit.ledger.url = url;
    config.auth.mode = AuthMode::ApiKey;
    config.audit.include_entity_types = false;
    let keys = tempfile::tempdir().unwrap();
    let mut streams = Vec::new();
    for tenant in ["alpha", "beta"] {
        let file = keys.path().join(tenant);
        std::fs::write(&file, format!("caller-{tenant}")).unwrap();
        config.auth.tenant_key_files.insert(tenant.into(), file);
        config.audit.ledger.tenants.insert(tenant.into());
        streams.push(
            js.create_stream(stream::Config {
                name: tenant.into(),
                subjects: vec![format!("ledger.{tenant}.redact.request.processed")],
                storage: stream::StorageType::Memory,
                ..Default::default()
            })
            .await
            .unwrap(),
        );
    }
    let server = GatewayServer::new(config).await.unwrap();
    let router = server.router();
    let audit = server.audit();
    let denied = post_json(router.clone(), "/v1/redact", json!({"text":"hello"})).await;
    assert_eq!(denied.status, 401);
    let send = |index: usize| {
        let router = router.clone();
        async move {
            let (auth, spoof, profile) = if index.is_multiple_of(2) {
                ("Bearer caller-alpha", "beta", "strict")
            } else {
                ("Bearer caller-beta", "alpha", "default")
            };
            let response = post_json_with_headers(
                router,
                "/v1/redact",
                json!({"text":"private@example.com", "session_id":"private-session", "profile":profile}),
                &[("authorization", auth), ("x-tenant-id", spoof)],
            )
            .await;
            assert_eq!(response.status, 200);
        }
    };
    futures_util::stream::iter(0..1024)
        .for_each_concurrent(16, send)
        .await;
    audit.flush().await.unwrap();
    for stream in &mut streams {
        let info = stream.info().await.unwrap();
        assert_eq!(info.state.messages, 512);
        let name = info.config.name.clone();
        let message = stream.get_raw_message(512).await.unwrap();
        let text = String::from_utf8_lossy(&message.payload);
        assert!(text.contains(&name));
        assert!(text.contains(if name == "alpha" {
            "blocked"
        } else {
            "allowed"
        }));
        for excluded in [
            "caller-",
            "private",
            "entity_types",
            "EMAIL_ADDRESS",
            "key:",
        ] {
            assert!(!text.contains(excluded));
        }
        assert!(message
            .headers
            .get("Nats-Msg-Id")
            .unwrap()
            .as_str()
            .starts_with(&format!("{name}/redact/")));
    }
    js.delete_stream("alpha").await.unwrap();
    tokio::join!(send(0), send(1));
    assert!(audit.shutdown().await.is_err());
    assert_eq!(audit.dropped(), 1);
    assert_eq!(streams[1].info().await.unwrap().state.messages, 513);
    js.delete_stream("beta").await.unwrap();
}

#[tokio::test]
#[ignore = "requires a dedicated empty local JetStream server on LEDGER_TEST_URL"]
async fn jetstream_roundtrip() {
    let url = std::env::var("LEDGER_TEST_URL").unwrap();
    assert!(url.starts_with("nats://127.0.0.1:"));
    let js = jetstream::new(async_nats::connect(&url).await.unwrap());
    let subject = "ledger.default.redact.request.processed";
    let observer = js.client();
    let mut publications = observer.subscribe(subject).await.unwrap();
    observer.flush().await.unwrap();
    let mut stream = js
        .create_stream(stream::Config {
            name: "REDACT_TEST".into(),
            subjects: vec![subject.into()],
            storage: stream::StorageType::Memory,
            ..Default::default()
        })
        .await
        .unwrap();
    let upstream = mock_json_upstream(chat_response("ok")).await;
    let mut config = config_for(&upstream);
    config.audit.export = AuditExport::Ledger;
    config.audit.ledger.tenants = ["default".into()].into();
    config.audit.ledger.url = url;
    let server = GatewayServer::new(config).await.unwrap();
    let router = server.router();
    let audit = server.audit();
    let chat = post_json(
        router.clone(),
        "/v1/chat/completions",
        chat_request("private-text"),
    )
    .await;
    assert_eq!(chat.status, 200);
    audit.flush().await.unwrap();
    let publication = tokio::time::timeout(std::time::Duration::from_secs(3), publications.next())
        .await
        .unwrap()
        .unwrap();
    assert!(publication
        .reply
        .unwrap()
        .as_str()
        .starts_with("_INBOX.producer.redact."));
    let redacted = post_json(
        router,
        "/v1/redact",
        json!({"profile":"strict", "text":"name@example.com"}),
    )
    .await;
    assert_eq!(redacted.json()["blocked"], true);
    audit.flush().await.unwrap();
    let event = AuditEvent::from_outcome(
        &Default::default(),
        AuditContext {
            tenant: "default".into(),
            action: "redact".into(),
            ..Default::default()
        },
    );
    audit.emit(event.clone());
    audit.emit(event.clone());
    audit.flush().await.unwrap();
    assert_eq!(stream.info().await.unwrap().state.messages, 3);
    let first = stream.get_raw_message(1).await.unwrap();
    assert_eq!(first.subject.as_str(), subject);
    let text = String::from_utf8_lossy(&first.payload);
    assert!(text.contains("chat.completions") && text.contains("provider_status"));
    assert!(!text.contains("private-text"));
    let blocked = stream.get_raw_message(2).await.unwrap();
    let text = String::from_utf8_lossy(&blocked.payload);
    assert!(text.contains("blocked") && !text.contains("name@example.com"));
    let last = stream.get_raw_message(3).await.unwrap();
    assert_eq!(
        last.headers.get("Nats-Msg-Id").unwrap().as_str(),
        format!(
            "default/redact/{}/{}",
            event.event_id,
            hex::encode(Sha256::digest(&last.payload))
        )
    );
    js.delete_stream("REDACT_TEST").await.unwrap();
    audit.emit(event);
    assert!(audit.shutdown().await.is_err());
    assert_eq!(audit.dropped(), 1);
}
