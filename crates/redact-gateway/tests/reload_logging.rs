//! Reload failures use sanitized diagnostics in both the server and watcher.

#![cfg(all(unix, feature = "otlp"))]

use std::process::{Child, Command, Stdio};
use std::time::Duration;

use axum::body::Bytes;
use axum::routing::post;
use axum::Router;
use tokio::sync::mpsc;

struct GatewayChild(Child);

impl Drop for GatewayChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn collect_until(
    logs: &mut mpsc::UnboundedReceiver<Bytes>,
    ready: impl Fn(&str) -> bool,
) -> String {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut collected = String::new();
        while let Some(body) = logs.recv().await {
            collected.push_str(&String::from_utf8_lossy(&body));
            if ready(&collected) {
                return collected;
            }
        }
        panic!("log collector stopped");
    })
    .await
    .expect("gateway did not export the expected log event")
}

fn reload(child: &Child) {
    assert!(Command::new("kill")
        .args(["-HUP", &child.id().to_string()])
        .status()
        .unwrap()
        .success());
}

#[tokio::test]
async fn sighup_reload_reports_a_safe_diagnostic_without_the_secret_or_path() {
    let directory = tempfile::tempdir().unwrap();
    let path_marker = "synthetic-private-config-path";
    let config = directory.path().join(format!("{path_marker}.yaml"));
    std::fs::write(&config, "server:\n  host: 127.0.0.1\n  port: 0\n").unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/v1/logs", listener.local_addr().unwrap());
    let (sender, mut logs) = mpsc::unbounded_channel();
    let collector = Router::new().route(
        "/v1/logs",
        post(move |body: Bytes| async move {
            sender.send(body).unwrap();
            [("content-type", "application/x-protobuf")]
        }),
    );
    tokio::spawn(async move { axum::serve(listener, collector).await.unwrap() });

    let mut child = GatewayChild(
        Command::new(env!("CARGO_BIN_EXE_redact-gateway"))
            .env_clear()
            .env("CENSGATE_CONFIG_SOURCE", "file")
            .env("CENSGATE_CONFIG_FILE", &config)
            .env("OTEL_TRACES_EXPORTER", "none")
            .env("OTEL_METRICS_EXPORTER", "none")
            .env("OTEL_LOGS_EXPORTER", "otlp")
            .env("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", endpoint)
            .env("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "http/protobuf")
            .env("OTEL_BLRP_SCHEDULE_DELAY", "20")
            .env("RUST_LOG", "redact_gateway=debug")
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );

    collect_until(&mut logs, |body| body.contains("redact-gateway listening")).await;
    let secret = "synthetic-reload-secret-not-a-real-key";
    std::fs::write(&config, format!("auth:\n  mode: {secret}\n")).unwrap();
    reload(&child.0);
    let diagnostics = collect_until(&mut logs, |body| {
        body.matches("configuration reload failed").count() >= 2
    })
    .await;
    assert!(
        !diagnostics.contains(secret),
        "reload logged the planted value"
    );
    assert!(
        !diagnostics.contains(path_marker),
        "reload logged the configuration path"
    );
    assert_eq!(
        diagnostics
            .matches("(kind: parse) config, line 2, column 9: Invalid YAML syntax or field value.")
            .count(),
        2
    );

    let padding = "x".repeat(65_536);
    let yaml = format!("{{server: {{host: '{padding}'}}, provider: {{base_url: 'http://127.0.0.1', base_url: {secret}}}}}");
    let column = yaml.rfind("base_url").unwrap() + 1;
    let expected = format!("(kind: parse) config, line 1, column {column}: Repeated field.");
    std::fs::write(&config, yaml).unwrap();
    reload(&child.0);
    let diagnostics = collect_until(&mut logs, |body| {
        body.matches("configuration reload failed").count() >= 2
    })
    .await;
    assert_eq!(diagnostics.matches(&expected).count(), 2);
    assert!(!diagnostics.contains(secret));
    assert!(!diagnostics.contains(path_marker));

    std::fs::write(&config, "server:\n  host: 127.0.0.1\n  port: 0\n").unwrap();
    reload(&child.0);
    collect_until(&mut logs, |body| body.contains("configuration reloaded")).await;
    assert!(child.0.try_wait().unwrap().is_none());
}
