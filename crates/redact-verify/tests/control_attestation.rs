//! CLI tests for detached control-attestation verification.

use assert_cmd::Command;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn control(framework: &str, control_id: &str) -> Value {
    json!({
        "framework": framework,
        "control_id": control_id,
        "result": "effective",
        "exceptions": []
    })
}

fn valid_manifest(record_hash: &str) -> Value {
    json!({
        "format": "redact-control-attestation-v1",
        "tenant_id": "tenant-123",
        "reporting_window": {"start": "2026-01-01", "end": "2026-12-31"},
        "controls": [
            control("GDPR", "Art. 5(2)"),
            control("CCPA", "operator-control-1"),
            control("SOC_2_TYPE_2", "CC6.1"),
            control("HIPAA", "164.312(a)(1)"),
            control("EU_AI_ACT", "operator-control-2"),
            control("NIST_AI_RMF", "operator-control-3"),
            control("ISO_42001", "operator-control-4"),
            control("SEC_REG_S_P", "incident_response"),
            control("SEC_REG_S_P", "vendor_oversight"),
            control("SEC_FY2027_EVIDENCE", "operator-defined-evidence-id")
        ],
        "evidence": [{
            "file": "redact-records.jsonl",
            "sha256": record_hash,
            "role": "redact_records"
        }]
    })
}

fn sign_manifest(dir: &Path, manifest: &Value, key: &SigningKey) -> Vec<u8> {
    let bytes = serde_json::to_vec(manifest).unwrap();
    let signature = key.sign(&bytes);
    fs::write(dir.join("manifest.json"), &bytes).unwrap();
    fs::write(dir.join("manifest.sig"), hex::encode(signature.to_bytes())).unwrap();
    bytes
}

fn run(dir: &TempDir, key: &SigningKey) -> std::process::Output {
    fs::write(
        dir.path().join("operator.hex"),
        hex::encode(key.verifying_key().to_bytes()),
    )
    .unwrap();
    Command::cargo_bin("redact-verify")
        .unwrap()
        .args([
            "attestation",
            "--manifest",
            dir.path().join("manifest.json").to_str().unwrap(),
            "--signature",
            dir.path().join("manifest.sig").to_str().unwrap(),
            "--evidence-dir",
            dir.path().join("evidence").to_str().unwrap(),
            "--pubkey",
            dir.path().join("operator.hex").to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap()
}

fn setup() -> (TempDir, SigningKey, Value) {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("evidence")).unwrap();
    let records = b"{\"event\":\"redacted\"}\n";
    fs::write(dir.path().join("evidence/redact-records.jsonl"), records).unwrap();
    let hash = hex::encode(Sha256::digest(records));
    let key = SigningKey::from_bytes(&[7; 32]);
    let manifest = valid_manifest(&hash);
    (dir, key, manifest)
}

#[test]
fn verifies_signature_and_local_evidence_bindings() {
    let (dir, key, manifest) = setup();
    sign_manifest(dir.path(), &manifest, &key);

    let output = run(&dir, &key);

    assert_eq!(output.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["verdict"], "pass");
    assert_eq!(report["signature_valid"], true);
    assert_eq!(report["evidence_bindings_valid"], true);
    assert!(report["scope_notice"]
        .as_str()
        .unwrap()
        .contains("does not prove ledger inclusion"));
}

#[test]
fn signature_covers_exact_manifest_bytes() {
    let (dir, key, manifest) = setup();
    let bytes = sign_manifest(dir.path(), &manifest, &key);
    fs::write(
        dir.path().join("manifest.json"),
        [bytes, b"\n".to_vec()].concat(),
    )
    .unwrap();

    let output = run(&dir, &key);

    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["signature_valid"], false);
}

#[test]
fn evidence_digest_mismatch_fails_verification() {
    let (dir, key, mut manifest) = setup();
    manifest["evidence"][0]["sha256"] = json!("a".repeat(64));
    sign_manifest(dir.path(), &manifest, &key);

    let output = run(&dir, &key);

    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["signature_valid"], true);
    assert_eq!(report["evidence_bindings_valid"], false);
}

#[test]
fn invalid_detached_signature_fails_verification() {
    let (dir, key, manifest) = setup();
    sign_manifest(dir.path(), &manifest, &key);
    fs::write(dir.path().join("manifest.sig"), "00".repeat(64)).unwrap();

    assert_eq!(run(&dir, &key).status.code(), Some(1));
}

#[test]
fn permits_scoped_manifest_but_requires_both_reg_s_p_controls_for_sec() {
    let (dir, key, mut manifest) = setup();
    manifest["controls"]
        .as_array_mut()
        .unwrap()
        .retain(|item| item["framework"] == "CCPA");
    sign_manifest(dir.path(), &manifest, &key);
    assert_eq!(run(&dir, &key).status.code(), Some(0));

    let (dir, key, mut manifest) = setup();
    manifest["controls"]
        .as_array_mut()
        .unwrap()
        .retain(|item| item["control_id"] != "vendor_oversight");
    sign_manifest(dir.path(), &manifest, &key);
    assert_eq!(run(&dir, &key).status.code(), Some(2));
}

#[test]
fn rejects_path_traversal_and_symlink_evidence() {
    let (dir, key, mut manifest) = setup();
    manifest["evidence"][0]["file"] = json!("../redact-records.jsonl");
    sign_manifest(dir.path(), &manifest, &key);
    assert_eq!(run(&dir, &key).status.code(), Some(2));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let (dir, key, manifest) = setup();
        fs::remove_file(dir.path().join("evidence/redact-records.jsonl")).unwrap();
        fs::write(dir.path().join("outside.jsonl"), b"outside\n").unwrap();
        symlink(
            dir.path().join("outside.jsonl"),
            dir.path().join("evidence/redact-records.jsonl"),
        )
        .unwrap();
        sign_manifest(dir.path(), &manifest, &key);
        assert_eq!(run(&dir, &key).status.code(), Some(2));
    }
}

#[test]
fn rejects_tenant_tokens_outside_the_publisher_contract() {
    let (dir, key, mut manifest) = setup();
    for tenant in ["-alpha", "_alpha", "alpha.beta", "Upper", &"x".repeat(65)] {
        manifest["tenant_id"] = json!(tenant);
        sign_manifest(dir.path(), &manifest, &key);
        assert_eq!(run(&dir, &key).status.code(), Some(2));
    }
}

#[test]
fn rejects_invalid_reporting_dates_and_non_regular_evidence() {
    let (dir, key, mut manifest) = setup();
    manifest["reporting_window"]["start"] = json!("2026-02-30");
    sign_manifest(dir.path(), &manifest, &key);
    assert_eq!(run(&dir, &key).status.code(), Some(2));

    let (dir, key, mut manifest) = setup();
    manifest["reporting_window"]["start"] = json!("2026-1-001");
    sign_manifest(dir.path(), &manifest, &key);
    assert_eq!(run(&dir, &key).status.code(), Some(2));

    let (dir, key, manifest) = setup();
    fs::remove_file(dir.path().join("evidence/redact-records.jsonl")).unwrap();
    fs::create_dir(dir.path().join("evidence/redact-records.jsonl")).unwrap();
    sign_manifest(dir.path(), &manifest, &key);
    assert_eq!(run(&dir, &key).status.code(), Some(2));
}
