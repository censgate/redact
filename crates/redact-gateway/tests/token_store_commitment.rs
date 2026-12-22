//! The released binary computes what an operator installs in each shard.
use base64::Engine as _;
use std::process::{Command, Output};

const CONFIG: &str = r#"
auth:
  mode: api_key
vault:
  backend: postgres
  ttl_secs: 3600
  indexed:
    shard_ids: [shard-0, shard-1]
    connection_env: [UNUSED_0, UNUSED_1]
    ownership: OWNERSHIP
audit:
  export: ledger
  ledger:
    url: nats://127.0.0.1:4222
    tenants: [default]
"#;

fn run(key: Option<&str>, arguments: &[&str]) -> Output {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("gateway.yaml");
    let ownership: Vec<usize> = (0..256).map(|bucket| bucket % 2).collect();
    std::fs::write(
        &path,
        CONFIG.replace("OWNERSHIP", &serde_json::to_string(&ownership).unwrap()),
    )
    .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_redact-gateway"));
    command
        .env_clear()
        .env("CENSGATE_API_KEYS", "synthetic-caller")
        .arg("--config")
        .arg(&path)
        .arg("token-store-commitment")
        .args(arguments);
    if let Some(key) = key {
        command.env("CENSGATE_TOKEN_DEK", key);
    }
    command.output().unwrap()
}

#[test]
fn prints_the_commitment_that_startup_expects_and_never_the_key() {
    let key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let output = run(Some(&key), &[]);
    let printed = String::from_utf8(output.stdout).unwrap();
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{errors}");
    let ownership: Vec<usize> = (0..256).map(|bucket| bucket % 2).collect();
    let routing = serde_json::to_vec(&(["shard-0", "shard-1"], ownership)).unwrap();
    let expected = redact_token_store::Vault::greenfield_commitment(&[7u8; 32], &routing);
    let lines: Vec<serde_json::Value> = printed
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        lines,
        ["shard-0", "shard-1"]
            .map(|id| serde_json::json!({"shard_id": id, "commitment": expected}))
    );
    assert!(!printed.contains(&key) && !errors.contains(&key));

    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("commitment");
    let output = run(Some(&key), &["--output", file.to_str().unwrap()]);
    assert!(output.status.success() && output.stdout.is_empty());
    assert_eq!(std::fs::read_to_string(file).unwrap(), printed);
}

#[test]
fn refuses_to_commit_to_a_generated_key() {
    let output = run(None, &[]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}
