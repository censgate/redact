//! Regression tests for value-free gateway diagnostics.

use std::ffi::OsStr;
use std::io::Write;
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use redact_gateway::config::env as config_env;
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
        "name: planted-pack-name\npatterns:\n  - id: disabled\n    regex: unused\n    enabled: false\n  - id: planted-pattern-id\n    regex: '[planted-regex-value'\n",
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
    let parse = output
        .lines()
        .find(|line| line.contains("could not parse pattern pack"))
        .unwrap();
    assert!(parse.contains("file_index=1"), "{parse}");
    let regex = output
        .lines()
        .find(|line| line.contains("invalid_regex"))
        .unwrap();
    assert!(regex.contains("file_index=2"), "{regex}");
    assert!(regex.contains("pattern_index=2"), "{regex}");
    assert!(!output.contains("planted-"), "{output}");
}

#[test]
fn a_log_filter_for_the_gateway_shows_pack_warnings() {
    let dir = tempfile::tempdir().unwrap();
    let pack = dir.path().join("bad.yaml");
    std::fs::write(
        &pack,
        "patterns:\n  - {id: a, regex: '(', enabled: true}\n  - {id: b, regex: 'b', enabled: true, entropy: other}\n  - {id: c, regex: 'c', enabled: true, entropy: generic}\n  - {id: d, regex: 'd', enabled: true, value_group: 9}\n",
    )
    .unwrap();
    let unreadable = dir.path().join("worse.yaml");
    std::fs::write(&unreadable, "patterns: [").unwrap();
    let logs = LogBuffer::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .with_env_filter("redact_gateway=warn")
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        load_packs(&[pack, unreadable]).unwrap();
        load_packs(&[dir.path().join("missing.yaml")]).unwrap_err();
    });
    let output = logs.contents();
    for kind in [
        "invalid_regex",
        "unsupported_mode",
        "missing_capture_group",
        "out_of_range",
        "parse",
        "missing",
    ] {
        assert!(output.contains(&format!("kind=\"{kind}\"")), "{output}");
    }
}

fn gateway_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_redact-gateway"));
    command
        .env_clear()
        .env("RUST_LOG", "debug")
        .env("OTEL_TRACES_EXPORTER", "none")
        .env("OTEL_METRICS_EXPORTER", "none")
        .env("OTEL_LOGS_EXPORTER", "none");
    #[cfg(windows)]
    if let Some(system_root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", system_root);
    }
    command
}

fn gateway_failure(command: &mut Command, planted_value: &str) -> String {
    let output = command.output().unwrap();
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains(planted_value), "{stdout}");
    assert!(!stderr.contains(planted_value), "{stderr}");
    stderr.into_owned()
}

#[test]
fn startup_diagnostic_omits_bind_values() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let stderr = gateway_failure(
        gateway_command().args(["--host", "127.0.0.1", "--port", &address.port().to_string()]),
        &address.to_string(),
    );
    assert!(
        stderr.contains("component=listener settings=server.host,server.port"),
        "{stderr}"
    );
    assert!(
        stderr.contains("could not bind the configured listener"),
        "{stderr}"
    );
    assert!(
        stderr
            .split_whitespace()
            .any(|word| word.strip_prefix("kind=").is_some_and(
                |kind| !kind.is_empty() && kind.bytes().all(|byte| byte.is_ascii_alphabetic())
            )),
        "{stderr}"
    );
}

#[test]
fn startup_failures_report_the_stage_on_stderr_without_values() {
    let dir = tempfile::tempdir().unwrap();
    let pack = dir.path().join("planted-missing-pack.yaml");
    let model = dir.path().join("planted-missing-model.onnx");
    let audit = dir.path().join("planted-audit-directory");
    std::fs::create_dir(&audit).unwrap();

    for (settings, diagnostic) in [
        (
            &[(config_env::PATTERN_PACKS, pack.as_os_str())][..],
            "kind=missing component=pattern_pack setting=packs.paths: a configured pattern pack path does not exist",
        ),
        (
            &[(config_env::NER_REQUIRED, OsStr::new("true")), (config_env::NER_MODEL_PATH, model.as_os_str())][..],
            "kind=missing component=ner setting=ner.model_path: the configured NER model does not exist",
        ),
        (
            &[(config_env::AUDIT_EXPORT, OsStr::new("file")), (config_env::AUDIT_FILE, audit.as_os_str())][..],
            "kind=sink component=audit setting=audit.file_path: could not open the configured audit file",
        ),
        (
            &[(config_env::AUDIT_EXPORT, OsStr::new("otlp")), ("OTEL_EXPORTER_OTLP_ENDPOINT", OsStr::new("http://planted-endpoint.invalid"))][..],
            "kind=configuration component=audit setting=audit.export: OTLP audit requires an OpenTelemetry logger provider",
        ),
    ] {
        let stderr = gateway_failure(gateway_command().envs(settings.iter().copied()), "planted-");
        assert!(stderr.contains(diagnostic), "{stderr}");
    }
}
