//! Regression tests for value-free gateway diagnostics.

use std::io::Write;
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use redact_gateway::packs::load_packs;
use redact_gateway::{GatewayServer, ResolvedConfig};
use redact_ner::{IdentityNerOptions, IdentityRecognizer, NerConfig, NerRecognizer};
use tower::ServiceExt;

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuffer {
    fn contents(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

fn capture_debug() -> (LogBuffer, tracing::subscriber::DefaultGuard) {
    let logs = LogBuffer::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    (logs, tracing::subscriber::set_default(subscriber))
}

#[tokio::test]
async fn request_trace_omits_the_request_target() {
    let (logs, _guard) = capture_debug();
    let server = GatewayServer::new(ResolvedConfig::default()).await.unwrap();
    let response = server
        .router()
        .oneshot(
            Request::builder()
                .uri("/planted-path-marker?tenant=planted-query-marker")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let output = logs.contents();
    assert!(!output.contains("planted-path-marker"));
    assert!(!output.contains("planted-query-marker"));
    assert!(output.contains("finished processing request"));
    assert!(output.contains("status=404"));
}

#[test]
fn pack_and_ner_diagnostics_omit_values() {
    let (logs, _guard) = capture_debug();
    let dir = tempfile::tempdir().unwrap();
    let valid_yaml = dir.path().join("planted-pack-path.yaml");
    std::fs::write(
        &valid_yaml,
        "name: planted-pack-name\npatterns:\n  - id: planted-pattern-id\n    regex: '[planted-regex-value'\n",
    )
    .unwrap();
    let bad_yaml = dir.path().join("bad.yaml");
    std::fs::write(&bad_yaml, "patterns: planted-yaml-value\n").unwrap();
    let (_, report) = load_packs(&[valid_yaml, bad_yaml]).unwrap();
    assert_eq!(report.errors.len(), 2);

    let model = dir.path().join("planted-model-path.onnx");
    std::fs::write(
        dir.path().join("config.json"),
        "{\n  \"id2label\": planted-json-value\n}",
    )
    .unwrap();
    NerRecognizer::from_file(&model).unwrap();
    IdentityRecognizer::from_options(IdentityNerOptions {
        model_path: Some(model),
        required: false,
    })
    .unwrap();
    let tokenizer = dir.path().join("planted-tokenizer-path.json");
    std::fs::write(&tokenizer, "planted-tokenizer-value").unwrap();
    NerRecognizer::from_config(NerConfig {
        tokenizer_path: Some(tokenizer.to_string_lossy().into_owned()),
        ..NerConfig::default()
    })
    .unwrap();

    let output = logs.contents();
    for diagnostic in [
        "invalid_regex",
        "field=\"regex\"",
        "packs.paths",
        "line=1",
        "config.json",
        "line=2",
        "column=",
        "ner.model_path",
        "tokenizer_path",
        "load_failed",
    ] {
        assert!(
            output.contains(diagnostic),
            "missing {diagnostic}: {output}"
        );
    }
    assert!(!output.contains("planted-"), "{output}");
}

#[test]
fn startup_diagnostic_omits_bind_values() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_redact-gateway"))
        .env_clear()
        .env("RUST_LOG", "debug")
        .env("OTEL_TRACES_EXPORTER", "none")
        .env("OTEL_METRICS_EXPORTER", "none")
        .env("OTEL_LOGS_EXPORTER", "none")
        .args(["--host", "127.0.0.1", "--port", &address.port().to_string()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(combined.contains("server.host,server.port"), "{combined}");
    assert!(combined.contains("AddrInUse"), "{combined}");
    assert!(!combined.contains(&address.to_string()), "{combined}");
}
