//! Gateway startup diagnostics must not include raw configuration values.

use std::process::Command;

#[test]
fn startup_config_error_reports_kind_without_identifiers() {
    let directory = tempfile::tempdir().unwrap();
    let tenant = "synthetic-tenant-logging-test";
    let user = "synthetic-user-logging-test";
    let path = directory.path().join(format!("{tenant}.yaml"));
    std::fs::write(&path, format!("auth:\n  mode: {user}\n")).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_redact-gateway"))
        .env_clear()
        .args(["--config-source", "file", "--config"])
        .arg(&path)
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!stderr.contains(tenant) && !stderr.contains(user));
    assert!(stderr.contains("could not resolve configuration (kind: parse)"));
}
