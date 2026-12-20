//! Provision or check the disposable loopback stream used by token-store acceptance.

use anyhow::{ensure, Context, Result};
use async_nats::jetstream::{self, stream};

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let port = args
        .next()
        .context("expected a loopback port")?
        .parse::<u16>()?;
    let client = async_nats::ConnectOptions::new()
        .ignore_discovered_servers()
        .connect(format!("nats://127.0.0.1:{port}"))
        .await?;
    let broker = jetstream::new(client);
    const NAME: &str = "REDACT_ACCEPTANCE";
    if let Some(count) = args.next() {
        let expected = count.parse::<u64>()?;
        let mut stream = broker.get_stream(NAME).await?;
        let received = stream.info().await?.state.messages;
        ensure!(
            expected > 0 && received == expected,
            "expected {expected} records, received {received}"
        );
    } else {
        broker
            .create_stream(stream::Config {
                name: NAME.into(),
                subjects: vec!["ledger.default.redact.request.processed".into()],
                storage: stream::StorageType::Memory,
                ..Default::default()
            })
            .await?;
    }
    Ok(())
}
