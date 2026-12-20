//! Run against an empty, disposable loopback NATS server with JetStream enabled.

use anyhow::{ensure, Result};
use async_nats::jetstream::{self, stream};
use axum::{body::Body, http::Request};
use redact_gateway::{
    config::{AuditExport, ResolvedConfig},
    GatewayServer,
};
use tower::ServiceExt;

#[tokio::main]
async fn main() -> Result<()> {
    let port = std::env::args()
        .nth(1)
        .map(|port| port.parse::<u16>())
        .transpose()?
        .unwrap_or(14222);
    let mut config = ResolvedConfig::default();
    config.audit.export = AuditExport::Ledger;
    config.audit.ledger.url = format!("nats://127.0.0.1:{port}");
    config.audit.ledger.tenants.insert("default".into());
    let client = async_nats::ConnectOptions::new()
        .ignore_discovered_servers()
        .connect(&config.audit.ledger.url)
        .await?;
    let broker = jetstream::new(client);
    let name = format!("REDACT_DEMO_{}", uuid::Uuid::new_v4().simple());
    let stream = broker
        .create_stream(stream::Config {
            name: name.clone(),
            subjects: vec!["ledger.default.redact.request.processed".into()],
            storage: stream::StorageType::Memory,
            max_messages: 10,
            ..Default::default()
        })
        .await?;
    let result = async {
        let gateway = GatewayServer::new(config).await?;
        let request = Request::post("/v1/redact")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"text":"hello@example.invalid","profile":"strict"}"#,
            ))?;
        let response = gateway.router().oneshot(request).await?;
        ensure!(response.status().is_success(), "redaction failed");
        gateway.audit().shutdown().await?;
        let record = stream.get_raw_message(1).await?;
        println!("{}: {}", record.subject, minicbor::display(&record.payload));
        Ok(())
    }
    .await;
    broker.delete_stream(&name).await?;
    result
}
