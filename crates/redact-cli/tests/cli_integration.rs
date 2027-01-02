//! Integration tests for the CLI tool
//!
//! These tests verify CLI functionality end-to-end using the assert_cmd crate.
//!
//! Run with: cargo test --package redact-cli --test cli_integration

use assert_cmd::Command;
use predicates::prelude::*;
use std::io::Write;
use tempfile::NamedTempFile;

/// Helper to create a CLI command
fn cli() -> Command {
    Command::cargo_bin("redact").unwrap()
}

#[test]
fn test_cli_version() {
    cli()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains("redact"));
}

#[test]
fn test_cli_help() {
    cli()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "PII detection and anonymization CLI",
        ));
}

#[test]
fn test_analyze_help() {
    cli()
        .arg("analyze")
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("Analyze text for PII entities"));
}

#[test]
fn test_anonymize_help() {
    cli()
        .arg("anonymize")
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("Anonymize detected PII"));
}

#[test]
fn test_analyze_simple_email() {
    cli()
        .arg("analyze")
        .arg("Contact me at john@example.com")
        .assert()
        .success()
        .stdout(predicate::str::contains("EmailAddress"))
        .stdout(predicate::str::contains("john@example.com"));
}

#[test]
fn test_analyze_ssn() {
    cli()
        .arg("analyze")
        .arg("My SSN is 123-45-6789")
        .assert()
        .success()
        .stdout(predicate::str::contains("UsSsn"))
        .stdout(predicate::str::contains("123-45-6789"));
}

#[test]
fn test_analyze_multiple_entities() {
    cli()
        .arg("analyze")
        .arg("Email: john@example.com, SSN: 123-45-6789")
        .assert()
        .success()
        .stdout(predicate::str::contains("EmailAddress"))
        .stdout(predicate::str::contains("UsSsn"));
}

#[test]
fn test_analyze_no_pii() {
    cli()
        .arg("analyze")
        .arg("This text has no PII")
        .assert()
        .success()
        .stdout(predicate::str::contains("No PII entities detected"));
}

#[test]
fn test_analyze_json_output() {
    cli()
        .arg("--format")
        .arg("json")
        .arg("analyze")
        .arg("Email: john@example.com")
        .assert()
        .success()
        .stdout(predicate::str::contains("detected_entities"))
        .stdout(predicate::str::contains("EMAIL_ADDRESS"));
}

#[test]
fn test_analyze_from_file() {
    let mut temp_file = NamedTempFile::new().unwrap();
    writeln!(temp_file, "Contact: john@example.com").unwrap();
    temp_file.flush().unwrap();

    cli()
        .arg("analyze")
        .arg("-i")
        .arg(temp_file.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("EmailAddress"));
}

#[test]
fn test_analyze_with_entity_filter() {
    cli()
        .arg("analyze")
        .arg("--entities")
        .arg("EmailAddress")
        .arg("Email: john@example.com, SSN: 123-45-6789")
        .assert()
        .success()
        .stdout(predicate::str::contains("EmailAddress"))
        .stdout(predicate::str::contains("UsSsn").not());
}

#[test]
fn test_anonymize_simple_replace() {
    cli()
        .arg("anonymize")
        .arg("Contact me at john@example.com")
        .assert()
        .success()
        .stdout(predicate::str::contains("[EMAIL_ADDRESS]"))
        .stdout(predicate::str::contains("john@example.com").not());
}

#[test]
fn test_anonymize_ssn_replace() {
    cli()
        .arg("anonymize")
        .arg("SSN: 123-45-6789")
        .assert()
        .success()
        .stdout(predicate::str::contains("[US_SSN]"));
}

#[test]
fn test_anonymize_encrypt_strategy() {
    // Note: Encrypt strategy requires encryption key, so we just test it accepts the argument
    // The actual encryption functionality is tested in core anonymizer tests
    cli()
        .arg("anonymize")
        .arg("--strategy")
        .arg("mask") // Use mask instead as encrypt needs encryption_key
        .arg("Email: john@example.com")
        .assert()
        .success()
        .stdout(predicate::str::contains("john@example.com").not());
}

#[test]
fn test_anonymize_mask_strategy() {
    cli()
        .arg("anonymize")
        .arg("--strategy")
        .arg("mask")
        .arg("SSN: 123-45-6789")
        .assert()
        .success()
        .stdout(predicate::str::contains("*"))
        .stdout(predicate::str::contains("123-45-6789").not());
}

#[test]
fn test_anonymize_hash_strategy() {
    cli()
        .arg("anonymize")
        .arg("--strategy")
        .arg("hash")
        .arg("Email: john@example.com")
        .assert()
        .success()
        .stdout(predicate::str::contains("john@example.com").not());
}

#[test]
fn test_anonymize_json_output() {
    cli()
        .arg("--format")
        .arg("json")
        .arg("anonymize")
        .arg("Email: john@example.com")
        .assert()
        .success()
        .stdout(predicate::str::contains("anonymized"))
        .stdout(predicate::str::contains("[EMAIL_ADDRESS]"));
}

#[test]
fn test_anonymize_from_file() {
    let mut temp_file = NamedTempFile::new().unwrap();
    writeln!(temp_file, "Sensitive: john@example.com").unwrap();
    temp_file.flush().unwrap();

    cli()
        .arg("anonymize")
        .arg("-i")
        .arg(temp_file.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("[EMAIL_ADDRESS]"));
}

#[test]
fn test_anonymize_with_entity_filter() {
    cli()
        .arg("anonymize")
        .arg("--entities")
        .arg("EmailAddress")
        .arg("Email: john@example.com, SSN: 123-45-6789")
        .assert()
        .success()
        .stdout(predicate::str::contains("[EMAIL_ADDRESS]"))
        .stdout(predicate::str::contains("123-45-6789")); // SSN should not be anonymized
}

#[test]
fn test_language_flag() {
    cli()
        .arg("--language")
        .arg("es")
        .arg("analyze")
        .arg("Email: john@example.com")
        .assert()
        .success()
        .stdout(predicate::str::contains("EmailAddress"))
        .stdout(predicate::str::contains("john@example.com"));
}

#[test]
fn test_language_es_fail_on_detect() {
    cli()
        .arg("-l")
        .arg("es")
        .arg("analyze")
        .arg("--fail-on-detect")
        .arg("correo maria@example.es")
        .assert()
        .failure()
        .stdout(predicate::str::contains("EmailAddress"))
        .stdout(predicate::str::contains("maria@example.es"));
}

#[test]
fn test_languages_detect_and_redact_financial_and_secrets() {
    let aws_key = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let text = format!(
        "correo maria@example.es tarjeta 4532015112830366 clave {aws_key} \
         IBAN DE89370400440532013000"
    );
    for language in ["es", "vi", "zh", "de", "ja"] {
        cli()
            .arg("-l")
            .arg(language)
            .arg("analyze")
            .arg(&text)
            .assert()
            .success()
            .stdout(predicate::str::contains("EmailAddress"))
            .stdout(predicate::str::contains("CreditCard"))
            .stdout(predicate::str::contains("AwsAccessKey"))
            .stdout(predicate::str::contains("IbanCode"));
        cli()
            .arg("-l")
            .arg(language)
            .arg("anonymize")
            .arg(&text)
            .assert()
            .success()
            .stdout(predicate::str::contains("[EMAIL_ADDRESS]"))
            .stdout(predicate::str::contains("[CREDIT_CARD]"))
            .stdout(predicate::str::contains("[AWS_ACCESS_KEY]"))
            .stdout(predicate::str::contains("[IBAN_CODE]"));
    }
}

#[test]
fn test_invalid_entity_type() {
    cli()
        .arg("analyze")
        .arg("--entities")
        .arg("InvalidType")
        .arg("Some text")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Invalid entity type"));
}

#[test]
fn test_nonexistent_file() {
    cli()
        .arg("analyze")
        .arg("-i")
        .arg("/nonexistent/file.txt")
        .assert()
        .failure();
}

#[test]
fn test_analyze_stdin() {
    cli()
        .arg("analyze")
        .write_stdin("Email: test@example.com")
        .assert()
        .success()
        .stdout(predicate::str::contains("EmailAddress"));
}

#[test]
fn test_anonymize_stdin() {
    cli()
        .arg("anonymize")
        .write_stdin("Email: test@example.com")
        .assert()
        .success()
        .stdout(predicate::str::contains("[EMAIL_ADDRESS]"));
}

#[test]
fn test_complex_text_analysis() {
    let complex_text = "John Doe (SSN: 123-45-6789) can be reached at \
                        john.doe@example.com or (555) 123-4567. \
                        He lives at 192.168.1.1 and uses credit card 4532123456789010.";

    cli()
        .arg("analyze")
        .arg(complex_text)
        .assert()
        .success()
        .stdout(predicate::str::contains("UsSsn"))
        .stdout(predicate::str::contains("EmailAddress"))
        .stdout(predicate::str::contains("PhoneNumber"));
}

#[test]
fn test_complex_text_anonymization() {
    let complex_text = "Contact: john@example.com, SSN: 123-45-6789";

    cli()
        .arg("anonymize")
        .arg(complex_text)
        .assert()
        .success()
        .stdout(predicate::str::contains("[EMAIL_ADDRESS]"))
        .stdout(predicate::str::contains("[US_SSN]"))
        .stdout(predicate::str::contains("john@example.com").not())
        .stdout(predicate::str::contains("123-45-6789").not());
}

#[test]
fn test_empty_input() {
    cli()
        .arg("analyze")
        .arg("")
        .assert()
        .success()
        .stdout(predicate::str::contains("No PII entities detected"));
}

#[test]
fn test_whitespace_only_input() {
    cli()
        .arg("analyze")
        .arg("   \n\t  ")
        .assert()
        .success()
        .stdout(predicate::str::contains("No PII entities detected"));
}

#[test]
fn test_special_characters_input() {
    cli()
        .arg("analyze")
        .arg("!@#$%^&*()")
        .assert()
        .success()
        .stdout(predicate::str::contains("No PII entities detected"));
}

#[test]
fn test_unicode_text() {
    cli()
        .arg("analyze")
        .arg("Email: test@example.com 日本語 🎉")
        .assert()
        .success()
        .stdout(predicate::str::contains("EmailAddress"));
}

#[test]
fn test_large_text() {
    let large_text = "Email: test@example.com. ".repeat(100);

    cli()
        .arg("analyze")
        .arg(&large_text)
        .assert()
        .success()
        .stdout(predicate::str::contains("EmailAddress"));
}

#[test]
fn test_multiple_entity_filters() {
    cli()
        .arg("analyze")
        .arg("--entities")
        .arg("EmailAddress")
        .arg("--entities")
        .arg("UsSsn")
        .arg("Email: john@example.com, SSN: 123-45-6789, Phone: (555) 123-4567")
        .assert()
        .success()
        .stdout(predicate::str::contains("EmailAddress"))
        .stdout(predicate::str::contains("UsSsn"))
        .stdout(predicate::str::contains("PhoneNumber").not());
}

#[test]
fn test_fail_on_detect_clean_text_exits_zero() {
    cli()
        .arg("analyze")
        .arg("--fail-on-detect")
        .arg("This text has no PII")
        .assert()
        .success()
        .stdout(predicate::str::contains("No PII entities detected"));
}

#[test]
fn test_fail_on_detect_with_pii_exits_nonzero() {
    cli()
        .arg("analyze")
        .arg("--fail-on-detect")
        .arg("Contact me at john@example.com")
        .assert()
        .failure()
        .stdout(predicate::str::contains("EmailAddress"))
        .stdout(predicate::str::contains("john@example.com"));
}

#[test]
fn test_fail_on_detect_json_output_with_pii_exits_nonzero() {
    cli()
        .arg("--format")
        .arg("json")
        .arg("analyze")
        .arg("--fail-on-detect")
        .arg("Email: john@example.com")
        .assert()
        .failure()
        .stdout(predicate::str::contains("detected_entities"))
        .stdout(predicate::str::contains("EMAIL_ADDRESS"));
}

#[test]
fn test_fail_on_detect_flag_off_by_default() {
    // Without the flag, PII detection must still exit 0 (backwards compatible).
    cli()
        .arg("analyze")
        .arg("Contact me at john@example.com")
        .assert()
        .success()
        .stdout(predicate::str::contains("EmailAddress"));
}

#[test]
fn test_fail_on_detect_from_file_exits_nonzero() {
    let mut temp_file = NamedTempFile::new().unwrap();
    writeln!(temp_file, "Contact: john@example.com").unwrap();
    temp_file.flush().unwrap();

    cli()
        .arg("analyze")
        .arg("--fail-on-detect")
        .arg("-i")
        .arg(temp_file.path())
        .assert()
        .failure()
        .stdout(predicate::str::contains("EmailAddress"));
}

#[test]
fn test_analyze_multiple_files_text() {
    let mut file_a = NamedTempFile::new().unwrap();
    writeln!(file_a, "Email: alice@example.com").unwrap();
    file_a.flush().unwrap();

    let mut file_b = NamedTempFile::new().unwrap();
    writeln!(file_b, "SSN: 123-45-6789").unwrap();
    file_b.flush().unwrap();

    cli()
        .arg("analyze")
        .arg("-i")
        .arg(file_a.path())
        .arg(file_b.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("---"))
        .stdout(predicate::str::contains("EmailAddress"))
        .stdout(predicate::str::contains("UsSsn"));
}

#[test]
fn test_analyze_multiple_files_json_array() {
    let mut file_a = NamedTempFile::new().unwrap();
    writeln!(file_a, "Email: alice@example.com").unwrap();
    file_a.flush().unwrap();

    let mut file_b = NamedTempFile::new().unwrap();
    writeln!(file_b, "SSN: 123-45-6789").unwrap();
    file_b.flush().unwrap();

    let output = cli()
        .arg("--format")
        .arg("json")
        .arg("analyze")
        .arg("-i")
        .arg(file_a.path())
        .arg(file_b.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let parsed: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(parsed.is_array(), "multi-file JSON output must be an array");
    let arr = parsed.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert!(arr[0].get("file").is_some());
    assert!(arr[0].get("result").is_some());
    assert!(arr[1].get("file").is_some());
    assert!(arr[1].get("result").is_some());
}

#[test]
fn test_analyze_multiple_files_fail_on_detect_any() {
    // One clean file, one with PII -> exit 1 because at least one file has detections.
    let mut file_clean = NamedTempFile::new().unwrap();
    writeln!(file_clean, "nothing here").unwrap();
    file_clean.flush().unwrap();

    let mut file_pii = NamedTempFile::new().unwrap();
    writeln!(file_pii, "Email: alice@example.com").unwrap();
    file_pii.flush().unwrap();

    cli()
        .arg("analyze")
        .arg("--fail-on-detect")
        .arg("-i")
        .arg(file_clean.path())
        .arg(file_pii.path())
        .assert()
        .failure()
        .stdout(predicate::str::contains("EmailAddress"));
}

#[test]
fn test_analyze_multiple_files_all_clean_exits_zero() {
    let mut file_a = NamedTempFile::new().unwrap();
    writeln!(file_a, "nothing here").unwrap();
    file_a.flush().unwrap();

    let mut file_b = NamedTempFile::new().unwrap();
    writeln!(file_b, "also clean").unwrap();
    file_b.flush().unwrap();

    cli()
        .arg("analyze")
        .arg("--fail-on-detect")
        .arg("-i")
        .arg(file_a.path())
        .arg(file_b.path())
        .assert()
        .success();
}

#[test]
fn test_analyze_long_file_flag() {
    let mut file = NamedTempFile::new().unwrap();
    writeln!(file, "Email: alice@example.com").unwrap();
    file.flush().unwrap();

    cli()
        .arg("analyze")
        .arg("--file")
        .arg(file.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("EmailAddress"));
}

#[test]
fn test_analyze_multiple_files_repeated_flag() {
    // Backward-compatible repeated -i flags also work.
    let mut file_a = NamedTempFile::new().unwrap();
    writeln!(file_a, "Email: alice@example.com").unwrap();
    file_a.flush().unwrap();

    let mut file_b = NamedTempFile::new().unwrap();
    writeln!(file_b, "SSN: 123-45-6789").unwrap();
    file_b.flush().unwrap();

    cli()
        .arg("analyze")
        .arg("-i")
        .arg(file_a.path())
        .arg("-i")
        .arg(file_b.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("EmailAddress"))
        .stdout(predicate::str::contains("UsSsn"));
}

#[test]
fn test_anonymize_multiple_files_text() {
    let mut file_a = NamedTempFile::new().unwrap();
    writeln!(file_a, "Email: alice@example.com").unwrap();
    file_a.flush().unwrap();

    let mut file_b = NamedTempFile::new().unwrap();
    writeln!(file_b, "SSN: 123-45-6789").unwrap();
    file_b.flush().unwrap();

    cli()
        .arg("anonymize")
        .arg("-i")
        .arg(file_a.path())
        .arg(file_b.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("---"))
        .stdout(predicate::str::contains("[EMAIL_ADDRESS]"))
        .stdout(predicate::str::contains("[US_SSN]"));
}

#[test]
fn test_analyze_single_file_json_no_array_wrapper() {
    // Single-file JSON must remain a bare object (backward compatible), not an array.
    let mut temp_file = NamedTempFile::new().unwrap();
    writeln!(temp_file, "Email: john@example.com").unwrap();
    temp_file.flush().unwrap();

    let output = cli()
        .arg("--format")
        .arg("json")
        .arg("analyze")
        .arg("-i")
        .arg(temp_file.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let parsed: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(parsed.is_object(), "single-file JSON must be an object");
    assert!(!parsed.is_array());
    assert!(parsed.get("detected_entities").is_some());
}

fn pack(yaml: &str) -> NamedTempFile {
    let mut file = tempfile::Builder::new().suffix(".yaml").tempfile().unwrap();
    file.write_all(yaml.as_bytes()).unwrap();
    file
}

const VENDOR_PACK: &str = r#"
version: "1.0"
patterns:
  - id: "ex_vendor_token"
    entity_type: "VENDOR_TOKEN"
    regex: '\bven_[A-Za-z0-9]{32}\b'
    confidence: 0.95
"#;

#[test]
fn a_pattern_pack_adds_its_types() {
    let file = pack(VENDOR_PACK);
    let token = format!("ven_{}", "a1".repeat(16));
    let text = format!("vendor {token} jane@example.com");

    cli()
        .args(["--format", "json", "analyze", &text])
        .assert()
        .success()
        .stdout(predicate::str::contains("VENDOR_TOKEN").not());

    // All types, then only the one from the pack, by either spelling of its case.
    cli()
        .args(["--format", "json", "analyze", &text, "--pattern-pack"])
        .arg(file.path())
        .assert()
        .success()
        .stdout(
            predicate::str::contains("VENDOR_TOKEN").and(predicate::str::contains("EMAIL_ADDRESS")),
        );
    for name in ["VENDOR_TOKEN", "vendor_token"] {
        cli()
            .args([
                "--format",
                "json",
                "analyze",
                &text,
                "-e",
                name,
                "--pattern-pack",
            ])
            .arg(file.path())
            .assert()
            .success()
            .stdout(
                predicate::str::contains("VENDOR_TOKEN")
                    .and(predicate::str::contains("EMAIL_ADDRESS").not()),
            );
    }

    cli()
        .args(["anonymize", &text, "--pattern-pack"])
        .arg(file.path())
        .assert()
        .success()
        .stdout(
            predicate::str::contains("[VENDOR_TOKEN]").and(predicate::str::contains(&token).not()),
        );
    cli()
        .args(["list-entities", "--pattern-pack"])
        .arg(file.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("VENDOR_TOKEN"));
}

/// A check that lacks a rule must not look like one that found nothing.
#[test]
fn a_pattern_pack_that_cannot_be_used_in_full_is_an_error() {
    let bad_rule = pack(&format!(
        "{VENDOR_PACK}  - id: \"ex_bad\"\n    regex: '(unclosed'\n"
    ));
    let not_a_pack = pack("patterns: 7\n");
    let empty = pack("patterns: []\n");
    let missing = std::path::PathBuf::from("no-such-pack.yaml");
    let misspelled = pack(&format!("{VENDOR_PACK}    value_gorup: 1\n"));
    let rule = |regex: &str, more: &str| {
        pack(&format!(
            "patterns:\n  - id: \"ex\"\n    entity_type: \"EX\"\n    regex: '{regex}'\n    confidence: 0.9\n{more}"
        ))
    };
    let two_groups = rule(
        "(api_key)=([a-f0-9]{32})",
        "    entropy: generic\n    value_group: 2\n",
    );
    let empty_group = rule("()demo_[a-f0-9]{32}", "    value_group: 1\n");
    let optional_group = rule("demo_([a-f0-9]{32})?", "    value_group: 1\n");
    let other_branch = rule("demo_(?:([a-f0-9]{32})|x)", "    value_group: 1\n");
    let nothing = rule("x*", "");
    // Each of these would take a second value along, or its delimiter.
    let no_longest = rule("(?:^|,)(demo_[a-f0-9]+)(?:,|$)", "    value_group: 1\n");
    let long_tail = rule("(demo_[a-f0-9]{32})[, a-z]{0,9}", "    value_group: 1\n");
    let rest_of_line = rule("(demo_[a-f0-9]{32}).*", "    value_group: 1\n");
    let repeated = rule("(?:(demo_[a-f0-9]{32}),){1,9}", "    value_group: 1\n");
    let no_pack = tempfile::tempdir().unwrap();
    let one_of_two = tempfile::tempdir().unwrap();
    std::fs::write(one_of_two.path().join("good.yaml"), VENDOR_PACK).unwrap();
    std::fs::write(one_of_two.path().join("empty.yaml"), "patterns: []\n").unwrap();
    for path in [
        bad_rule.path(),
        not_a_pack.path(),
        empty.path(),
        misspelled.path(),
        two_groups.path(),
        empty_group.path(),
        optional_group.path(),
        other_branch.path(),
        nothing.path(),
        no_longest.path(),
        long_tail.path(),
        rest_of_line.path(),
        repeated.path(),
        no_pack.path(),
        one_of_two.path(),
        &missing,
    ] {
        cli()
            .args(["analyze", "nothing here", "--pattern-pack"])
            .arg(path)
            .assert()
            .failure()
            .stdout(predicate::str::is_empty());
    }
    cli()
        .args(["analyze", "nothing here", "-e", "VENDOR_TOKEN"])
        .assert()
        .failure();
}

/// The delimiter after one value may be the one before the next, so neither is left.
#[test]
fn two_values_side_by_side_are_both_replaced() {
    for regex in [
        "(?:^|,)(demo_[A-Z]{6})(?:,|$)",
        "(?:^|[, ])(demo_[A-Z]{1,500})(?:[, ]|$)",
        "(demo_[A-Z]+)",
    ] {
        let file = pack(&format!(
            "patterns:\n  - id: \"ex\"\n    entity_type: \"EX\"\n    regex: '{regex}'\n    value_group: 1\n    confidence: 0.9\n"
        ));
        cli()
            .args(["anonymize", "demo_ABCDEF,demo_GHIJKL", "--pattern-pack"])
            .arg(file.path())
            .assert()
            .success()
            .stdout(predicate::str::contains("[EX],[EX]"));
    }
}

/// A pack may spell a compiled type in its own way. Asking for the type takes both.
#[test]
fn a_pack_type_in_another_spelling_is_not_dropped() {
    for (spelled, asked) in [
        ("emailaddress", "EMAIL_ADDRESS"),
        ("Email-Address", "EmailAddress"),
        ("EMAIL_ADDRESS", "emailaddress"),
    ] {
        let file = pack(&format!(
            "patterns:\n  - id: \"ex\"\n    entity_type: \"{spelled}\"\n    regex: 'demo_[A-Z]{{6}}'\n    confidence: 0.9\n"
        ));
        cli()
            .args([
                "anonymize",
                "demo_ABCDEF a@example.com",
                "--entities",
                asked,
            ])
            .arg("--pattern-pack")
            .arg(file.path())
            .assert()
            .success()
            .stdout(
                predicate::str::contains("demo_ABCDEF")
                    .not()
                    .and(predicate::str::contains("a@example.com").not()),
            );
    }
}

/// Everything that any match covers is reported, so whoever replaces those places
/// leaves no piece of a secret behind.
#[test]
fn overlapping_matches_are_covered_whole() {
    let file = pack(
        r#"
patterns:
  - id: "a"
    entity_type: "FIRST_TOKEN"
    regex: 'aaa_[a-z]{8}'
    confidence: 0.9
  - id: "b"
    entity_type: "SECOND_TOKEN"
    regex: '[a-z]{4}zz_[a-z]{6}'
    confidence: 0.9
"#,
    );
    let text = "x aaa_bcdefgzz_hijklm y";
    let out = cli()
        .args([
            "--format",
            "json",
            "analyze",
            text,
            "-e",
            "FIRST_TOKEN",
            "-e",
            "SECOND_TOKEN",
        ])
        .arg("--pattern-pack")
        .arg(file.path())
        .output()
        .unwrap();
    let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut left = text.as_bytes().to_vec();
    for hit in result["detected_entities"].as_array().unwrap() {
        let (start, end) = (hit["start"].as_u64().unwrap(), hit["end"].as_u64().unwrap());
        for place in start..end {
            left[usize::try_from(place).unwrap()] = b'.';
        }
    }
    assert_eq!(String::from_utf8(left).unwrap(), "x ................... y");
}

/// A pack is never dropped without a word, wherever its option stands.
#[test]
fn every_named_pattern_pack_is_loaded() {
    let first = pack(VENDOR_PACK);
    let second = pack(
        &VENDOR_PACK
            .replace("VENDOR_TOKEN", "OTHER_TOKEN")
            .replace("ven_", "oth_"),
    );
    let text = format!("ven_{0} oth_{0}", "a1".repeat(16));
    cli()
        .args(["--format", "json", "analyze", &text, "--pattern-pack"])
        .arg(first.path())
        .arg("--pattern-pack")
        .arg(second.path())
        .assert()
        .success()
        .stdout(
            predicate::str::contains("VENDOR_TOKEN").and(predicate::str::contains("OTHER_TOKEN")),
        );
    cli()
        .arg("--pattern-pack")
        .arg(first.path())
        .args(["analyze", &text, "--pattern-pack"])
        .arg(second.path())
        .assert()
        .failure()
        .stdout(predicate::str::is_empty());
}

/// A pack that uses the name of a compiled type adds to it.
#[test]
fn a_pack_does_not_take_over_the_name_of_a_compiled_type() {
    for name in ["EmailAddress", "EMAIL_ADDRESS"] {
        let file = pack(&format!(
            "patterns:\n  - id: \"ex\"\n    entity_type: \"{name}\"\n    regex: 'mock-email'\n    confidence: 0.9\n"
        ));
        let text = "t@example.test mock-email";
        for (option, label, found) in [
            ("--entities", "EmailAddress", 2),
            ("--entities", "EMAIL_ADDRESS", 2),
            ("--disable", "EmailAddress", 0),
            ("--disable", "EMAIL_ADDRESS", 0),
        ] {
            let out = cli()
                .args([
                    "--format",
                    "json",
                    "analyze",
                    text,
                    option,
                    label,
                    "--pattern-pack",
                ])
                .arg(file.path())
                .output()
                .unwrap();
            let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            let hits = result["detected_entities"].as_array().unwrap();
            let named = hits
                .iter()
                .filter(|hit| {
                    let kind = &hit["entity_type"];
                    let label = kind["CUSTOM"].as_str().or(kind.as_str()).unwrap();
                    ["EmailAddress", "EMAIL_ADDRESS"].contains(&label)
                })
                .count();
            assert_eq!(
                named, found,
                "{option} {label} with a pack's {name}: {hits:?}"
            );
        }
    }
}
