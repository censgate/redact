//! Gateway startup diagnostics must not include raw configuration values.

use std::process::Command;

fn gateway() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_redact-gateway"));
    command.env_clear();
    command
}

fn check_diagnostic(command: &mut Command, expected: &str, excluded: &[&str]) {
    let output = command.output().unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    for value in excluded {
        assert!(!stderr.contains(value));
    }
    assert_eq!(
        stderr,
        format!("error: could not resolve configuration {expected}\n")
    );
}

#[test]
fn startup_yaml_error_reports_position_without_identifiers() {
    let directory = tempfile::tempdir().unwrap();
    let tenant = "synthetic-tenant-logging-test";
    let user = "synthetic-user-logging-test";
    let path = directory.path().join(format!("{tenant}.yaml"));
    std::fs::write(&path, format!("auth:\n  mode: {user}\n")).unwrap();

    check_diagnostic(
        gateway()
            .args(["--config-source", "file", "--config"])
            .arg(&path),
        "(kind: parse) config, line 2, column 9: Invalid YAML syntax or field value.",
        &[tenant, user],
    );
}

#[test]
fn startup_policy_file_error_reports_position_without_identifiers() {
    let directory = tempfile::tempdir().unwrap();
    let path_marker = "synthetic-policy-path";
    let value = "synthetic-policy-value";
    let path = directory.path().join(format!("{path_marker}.yaml"));
    std::fs::write(&path, format!("profiles: {value}\n")).unwrap();

    check_diagnostic(
        gateway().arg("--policy").arg(&path),
        "(kind: invalid_policy) policy_file, line 1, column 11: Invalid YAML syntax or field value.",
        &[path_marker, value],
    );
}

#[test]
fn startup_duplicate_yaml_field_points_to_the_repeated_key() {
    let directory = tempfile::tempdir().unwrap();
    let value = "synthetic-duplicate-field-value";
    let path = directory.path().join("config.yaml");
    std::fs::write(
        &path,
        format!("server: {{host: 127.0.0.1}}\nprovider: {{}}\n'server': {value}\n"),
    )
    .unwrap();
    check_diagnostic(
        gateway()
            .args(["--config-source", "file", "--config"])
            .arg(&path),
        "(kind: parse) config, line 3, column 1: Repeated field.",
        &[value],
    );
    std::fs::write(
        &path,
        format!(
            "server: {{host: 127.0.0.1}}\nprovider: {{base_url: 'https://é', base_url: {value}}}\n"
        ),
    )
    .unwrap();
    check_diagnostic(
        gateway()
            .args(["--config-source", "file", "--config"])
            .arg(&path),
        "(kind: parse) config, line 2, column 35: Repeated field.",
        &[value],
    );
}

#[test]
fn startup_duplicate_policy_field_points_to_the_repeated_key() {
    let directory = tempfile::tempdir().unwrap();
    let value = "synthetic-duplicate-policy-value";
    let path = directory.path().join("policy.yaml");
    std::fs::write(
        &path,
        format!("profiles:\n  default:\n    min_confidence: 0.5\n    min_confidence: {value}\n"),
    )
    .unwrap();
    check_diagnostic(
        gateway().arg("--policy").arg(&path),
        "(kind: invalid_policy) policy_file, line 4, column 5: Repeated field.",
        &[value],
    );
}

#[test]
fn startup_duplicate_yaml_field_handles_wide_flow_mappings() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let padding = "é".repeat(65_536);
    let value = "synthetic-wide-mapping-value";
    let yaml = format!("{{server: {{host: '{padding}'}}, provider: {{base_url: 'http://127.0.0.1', base_url: {value}}}}}");
    std::fs::write(&path, &yaml).unwrap();
    let offset = yaml.rfind("base_url").unwrap();
    let column = yaml[..offset].chars().count() + 1;
    check_diagnostic(
        gateway()
            .args(["--config-source", "file", "--config"])
            .arg(&path),
        &format!("(kind: parse) config, line 1, column {column}: Repeated field."),
        &[value],
    );
}

#[test]
fn startup_validation_error_names_the_setting_and_reason_without_the_value() {
    let value = "synthetic-not-a-provider-url";
    check_diagnostic(
        gateway().args(["--provider-base-url", value]),
        "(kind: invalid_configuration) provider.base_url: The URL must start with http:// or https://.",
        &[value],
    );
}

#[test]
fn startup_env_error_names_the_setting_and_reason_without_the_value() {
    let value = "synthetic-not-an-auth-mode";
    check_diagnostic(
        gateway().env("CENSGATE_AUTH_MODE", value),
        "(kind: invalid_value) CENSGATE_AUTH_MODE: Expected none, api_key or oidc.",
        &[value],
    );
}

#[test]
fn startup_env_overflow_reports_range_error_without_the_number() {
    let value = "99999999999999999999999999999999999999";
    check_diagnostic(
        gateway().env("CENSGATE_PROVIDER_CONNECT_TIMEOUT_SECS", value),
        "(kind: invalid_value) CENSGATE_PROVIDER_CONNECT_TIMEOUT_SECS: The number is out of range.",
        &[value],
    );
}

#[test]
fn startup_cli_error_names_the_flag_and_reason_without_the_value() {
    let value = "synthetic-not-a-port";
    check_diagnostic(
        gateway().args(["--port", value]),
        "(kind: invalid_value) --port: Expected a port number between 0 and 65535.",
        &[value],
    );
}

#[test]
fn startup_cli_error_names_missing_required_maintenance_flags() {
    check_diagnostic(
        gateway().arg("maintain-token-store"),
        "(kind: invalid_value) --inventory, --checkpoint: A required argument is missing. See --help.",
        &[],
    );
}

#[test]
fn startup_cli_error_names_maintenance_and_commitment_flags() {
    let value = "synthetic-maintenance-value";
    for flag in [
        "--batch-limit",
        "--max-batches-per-context",
        "--max-contexts",
        "--max-attempts",
        "--deadline-secs",
    ] {
        check_diagnostic(
            gateway().args([
                "maintain-token-store",
                "--inventory",
                "unused",
                "--checkpoint",
                "unused",
                flag,
                value,
            ]),
            &format!(
                "(kind: invalid_value) {flag}: Invalid or missing argument value. See --help."
            ),
            &[value],
        );
    }
    for (subcommand, flag) in [
        ("maintain-token-store", "--inventory"),
        ("maintain-token-store", "--checkpoint"),
        ("token-store-commitment", "--output"),
    ] {
        check_diagnostic(
            gateway().args([subcommand, flag]),
            &format!(
                "(kind: invalid_value) {flag}: Invalid or missing argument value. See --help."
            ),
            &[],
        );
    }
    check_diagnostic(
        gateway()
            .args([
                "maintain-token-store",
                "--inventory",
                "unused",
                "--checkpoint",
                "unused",
            ])
            .arg(format!("--restart-pass={value}")),
        "(kind: invalid_value) --restart-pass: Invalid or missing argument value. See --help.",
        &[value],
    );
}

#[test]
fn startup_missing_file_names_the_setting_without_the_path() {
    let directory = tempfile::tempdir().unwrap();
    let path_marker = "synthetic-missing-config-file";
    let path = directory.path().join(format!("{path_marker}.yaml"));
    check_diagnostic(
        gateway()
            .args(["--config-source", "file", "--config"])
            .arg(&path),
        "(kind: io) config: The file was not found.",
        &[path_marker],
    );
}
