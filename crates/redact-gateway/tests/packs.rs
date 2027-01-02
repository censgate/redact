// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! Integration tests for YAML pattern pack loading.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use redact_core::packs::load_pack_str;
use redact_core::recognizers::word_edges::WordEdgeRegex;
use redact_core::types::EntityType;
use redact_core::{AnalyzerEngine, Recognizer};
use redact_gateway::packs::{load_packs, PackError};
use tempfile::tempdir;

fn repo_patterns_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../patterns")
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/packs")
}

#[test]
fn loads_all_shipped_repo_pattern_packs() {
    let patterns = repo_patterns_dir();
    assert!(
        patterns.is_dir(),
        "expected shipped packs at {}",
        patterns.display()
    );

    let (recognizer, report) = load_packs(&[patterns]).expect("repo packs should load");
    let recognizer = recognizer.expect("repo packs should yield a recognizer");

    assert_eq!(report.packs_loaded, 5, "expected all five shipped packs");
    assert!(
        report.patterns_loaded > 0,
        "expected nonzero patterns, got {}",
        report.patterns_loaded
    );
    assert_eq!(
        report.patterns_skipped, 0,
        "shipped packs must compile: {:?}",
        report.errors
    );
    assert!(report.sources.len() >= 5);

    // Assemble at run time so committed source has no contiguous secret-shaped
    // literal (GitHub secret scanning false positive).
    let aws_key = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let text = format!("Email user@example.com and key {aws_key}");
    let hits = recognizer.analyze(&text, "en").expect("analyze");
    assert!(
        hits.iter().any(|h| {
            h.entity_type == EntityType::EmailAddress
                && h.text.as_deref() == Some("user@example.com")
        }),
        "email not detected: {hits:?}"
    );
    assert!(
        hits.iter().any(|h| {
            h.entity_type == EntityType::AwsAccessKey && h.text.as_deref() == Some(aws_key.as_str())
        }),
        "aws key not detected: {hits:?}"
    );

    for language in ["es", "vi", "zh", "de"] {
        let hits = recognizer
            .analyze(&text, language)
            .unwrap_or_else(|e| panic!("analyze {language}: {e}"));
        assert!(
            hits.iter().any(|h| {
                h.entity_type == EntityType::EmailAddress
                    && h.text.as_deref() == Some("user@example.com")
            }),
            "email not detected for {language}: {hits:?}"
        );
        assert!(
            hits.iter().any(|h| {
                h.entity_type == EntityType::AwsAccessKey
                    && h.text.as_deref() == Some(aws_key.as_str())
            }),
            "aws key not detected for {language}: {hits:?}"
        );
    }

    let mac = "00:1B:44:11:3A:B7";
    let mac_hits = recognizer.analyze(mac, "en").expect("analyze");
    assert!(
        mac_hits
            .iter()
            .any(|h| { h.entity_type == EntityType::MacAddress && &mac[h.start..h.end] == mac }),
        "MAC pack rules must keep the full span, not group 1: {mac_hits:?}"
    );
}

#[test]
fn loads_fixture_directory_recursively_and_ignores_non_yaml() {
    let tmp = tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("nested")).unwrap();
    std::fs::copy(
        fixtures_dir().join("basic.yaml"),
        tmp.path().join("basic.yaml"),
    )
    .unwrap();
    std::fs::copy(
        fixtures_dir().join("nested/aws.yaml"),
        tmp.path().join("nested/aws.yaml"),
    )
    .unwrap();
    std::fs::copy(
        fixtures_dir().join("invalid_regex.yaml"),
        tmp.path().join("invalid_regex.yaml"),
    )
    .unwrap();
    std::fs::write(tmp.path().join("readme.txt"), "not a pack").unwrap();

    let (recognizer, report) = load_packs(&[tmp.path().to_path_buf()]).expect("fixtures load");
    let recognizer = recognizer.expect("fixture recognizer");

    assert!(report.packs_loaded >= 2);
    assert!(report.patterns_loaded >= 2);
    assert!(
        report.patterns_skipped >= 1,
        "invalid_regex.yaml should skip"
    );
    assert!(
        !report.sources.iter().any(|p| p.ends_with("readme.txt")),
        "non-yaml files must be ignored"
    );

    let aws_key = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let hits = recognizer
        .analyze(&format!("ping user@example.com {aws_key}"), "en")
        .unwrap();
    assert!(hits
        .iter()
        .any(|h| h.text.as_deref() == Some("user@example.com")));
    assert!(hits
        .iter()
        .any(|h| h.text.as_deref() == Some(aws_key.as_str())));
}

#[test]
fn loads_from_temp_directory() {
    let tmp = tempdir().unwrap();
    let pack_path = tmp.path().join("temp_pack.yaml");
    std::fs::write(
        &pack_path,
        r#"
version: "1.0"
name: "temp_pack"
patterns:
  - id: "global_email"
    regex: '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'
    confidence: 0.9
    enabled: true
"#,
    )
    .unwrap();

    let (recognizer, report) = load_packs(&[tmp.path().to_path_buf()]).unwrap();
    let recognizer = recognizer.unwrap();
    assert_eq!(report.packs_loaded, 1);
    assert_eq!(report.patterns_loaded, 1);
    assert!(recognizer
        .pack_names()
        .iter()
        .any(|name| name == "temp_pack"));

    let hits = recognizer.analyze("a@b.co", "en").unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].entity_type, EntityType::EmailAddress);
}

#[test]
fn missing_path_is_a_hard_error() {
    let missing = PathBuf::from("/tmp/redact-gateway-packs-definitely-missing-xyz");
    let err = load_packs(std::slice::from_ref(&missing)).unwrap_err();
    match err {
        PackError::PathNotFound(path) => assert_eq!(path, missing),
        other => panic!("expected PathNotFound, got {other}"),
    }
}

#[test]
fn recognizer_composes_with_analyzer_engine() {
    let basic = fixtures_dir().join("basic.yaml");
    let (recognizer, report) = load_packs(&[basic]).unwrap();
    assert_eq!(report.patterns_loaded, 1);
    let recognizer = recognizer.unwrap();

    let mut engine = AnalyzerEngine::new();
    engine
        .recognizer_registry_mut()
        .add_recognizer(Arc::new(recognizer));

    let result = engine
        .analyze("Contact alice@example.com please", None)
        .unwrap();
    assert!(
        result
            .detected_entities
            .iter()
            .any(|e| e.text.as_deref() == Some("alice@example.com")),
        "engine detections: {:?}",
        result.detected_entities
    );
}

fn pack_noise_corpus() -> String {
    // SHA-1 (40 hex), MD5 (32 hex), a short assignment, a generic hooks URL,
    // and a Stripe publishable key. None of these should become secret types
    // via the default pack path or a quarantined credentials.yaml.
    let pk = format!("{}{}_{}", "pk", "_test", "a".repeat(24));
    format!(
        "sha1 {sha1} md5 {md5} api_key=not-a-secret hooks {hooks} stripe {pk}",
        sha1 = "a".repeat(40),
        md5 = "b".repeat(32),
        hooks = "https://hooks.zapier.com/hooks/catch/123456/abcdef/",
    )
}

fn assert_no_pack_secret_bombs(hits: &[redact_core::types::RecognizerResult], label: &str) {
    let forbidden = hits.iter().filter(|h| {
        matches!(
            h.entity_type,
            EntityType::PrivateKey | EntityType::SlackWebhook | EntityType::StripeApiKey
        ) || matches!(
            &h.entity_type,
            EntityType::Custom(name)
                if name.eq_ignore_ascii_case("AWS_SECRET_KEY")
                    || name.eq_ignore_ascii_case("AZURE_KEY")
                    || name.eq_ignore_ascii_case("API_KEY")
                    || name.eq_ignore_ascii_case("GENERIC_API_KEY")
        )
    });
    let leaked: Vec<_> = forbidden
        .map(|h| format!("{:?} {:?}", h.entity_type, h.text))
        .collect();
    assert!(
        leaked.is_empty(),
        "{label}: unexpected secret-shaped pack hits: {leaked:?} from {hits:?}"
    );
}

#[test]
fn default_compliance_pii_path_emits_no_secret_bombs() {
    let patterns = repo_patterns_dir();
    let paths = [patterns.join("compliance"), patterns.join("pii")];
    let (recognizer, report) = load_packs(&paths).expect("default packs should load");
    assert!(report.packs_loaded >= 2, "report: {report:?}");
    let recognizer = recognizer.expect("default packs should yield a recognizer");

    let hits = recognizer
        .analyze(&pack_noise_corpus(), "en")
        .expect("analyze");
    assert_no_pack_secret_bombs(&hits, "default compliance:pii path");
}

#[test]
fn explicit_credentials_yaml_emits_no_secret_bombs() {
    let credentials = repo_patterns_dir().join("security/credentials.yaml");
    let (recognizer, report) = load_packs(&[credentials]).expect("credentials.yaml should parse");
    assert_eq!(report.patterns_skipped, 0, "errors: {:?}", report.errors);
    // Disabled bombs must not compile. Prefix rules that remain (AWS AKIA,
    // GitHub, Slack token, Google, JWT, PEM, DB URL) may still load.
    let corpus = pack_noise_corpus();
    match recognizer {
        None => {}
        Some(recognizer) => {
            let hits = recognizer.analyze(&corpus, "en").expect("analyze");
            assert_no_pack_secret_bombs(&hits, "explicit credentials.yaml");
        }
    }
}

#[test]
fn optional_and_quarantine_dirs_are_not_auto_discovered() {
    let tmp = tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("optional")).unwrap();
    std::fs::create_dir_all(tmp.path().join("quarantine")).unwrap();
    std::fs::write(
        tmp.path().join("optional/hidden.yaml"),
        r#"
name: hidden_optional
patterns:
  - id: "global_email"
    regex: '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'
    enabled: true
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("quarantine/hidden.yaml"),
        r#"
name: hidden_quarantine
patterns:
  - id: "global_email"
    regex: '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'
    enabled: true
"#,
    )
    .unwrap();

    let (recognizer, report) = load_packs(&[tmp.path().to_path_buf()]).unwrap();
    assert_eq!(
        report.packs_loaded, 0,
        "skipped dirs must not load: {report:?}"
    );
    assert!(recognizer.is_none());
}

#[test]
fn optional_providers_v1_loads_explicitly_and_stays_off_the_tree_walk() {
    let pack = repo_patterns_dir().join("optional/providers-v1.yaml");
    let (recognizer, report) = load_packs(&[pack]).expect("explicit optional pack");
    let recognizer = recognizer.expect("providers-v1 should compile");
    assert_eq!(report.packs_loaded, 1);
    assert_eq!(
        report.patterns_skipped, 0,
        "providers-v1 must compile: {:?}",
        report.errors
    );
    assert!(
        recognizer.pattern_count() <= 25,
        "optional pack must stay at ≤25 rules, got {}",
        recognizer.pattern_count()
    );

    let grafana = format!("glc_{}", "A".repeat(40));
    let grafana_hits = recognizer.analyze(&grafana, "en").expect("analyze");
    let grafana_hit = grafana_hits
        .iter()
        .find(|h| matches!(h.entity_type, EntityType::Custom(ref n) if n == "GRAFANA_CLOUD_TOKEN"))
        .expect("grafana prefix");
    assert_eq!(&grafana[grafana_hit.start..grafana_hit.end], grafana);

    let oversized = format!("glc_{}", "A".repeat(500));
    let oversized_hits = recognizer.analyze(&oversized, "en").expect("analyze");
    assert!(
        oversized_hits.iter().all(|h| {
            !matches!(h.entity_type, EntityType::Custom(ref n) if n == "GRAFANA_CLOUD_TOKEN")
        }),
        "grafana rule must not truncate a longer blob: {oversized_hits:?}"
    );

    let shopify = format!("shpat_{}", "a".repeat(32));
    let hits = recognizer.analyze(&shopify, "en").expect("analyze");
    assert!(
        hits.iter().any(
            |h| matches!(h.entity_type, EntityType::Custom(ref n) if n == "SHOPIFY_ACCESS_TOKEN")
        ),
        "shopify prefix not detected: {hits:?}"
    );

    let (walked, walk_report) = load_packs(&[repo_patterns_dir()]).expect("tree walk");
    assert_eq!(
        walk_report.packs_loaded, 5,
        "optional/ must not be discovered by walking patterns/: {walk_report:?}"
    );
    let walked = walked.expect("shipped packs");
    let walked_hits = walked.analyze(&shopify, "en").expect("analyze");
    assert!(
        walked_hits.iter().all(|h| {
            !matches!(h.entity_type, EntityType::Custom(ref n) if n == "SHOPIFY_ACCESS_TOKEN")
        }),
        "tree walk must not load providers-v1: {walked_hits:?}"
    );
}

#[test]
fn every_shipped_pack_loads_in_full() {
    let optional = repo_patterns_dir().join("optional");
    for dir in [repo_patterns_dir(), optional] {
        let packs = redact_gateway::packs::load_packs_in_full(&[dir]).expect("shipped packs");
        assert!(!packs.is_empty());
    }
}

#[test]
#[cfg_attr(
    tarpaulin,
    ignore = "the coverage tool interrupts the searches that are timed"
)]
fn shipped_rules_load_and_search_hostile_text_below_quadratic_time() {
    let root = repo_patterns_dir();
    let mut dirs = vec![root.clone(), root.join("optional")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).expect("patterns directory") {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                if path != root.join("optional") {
                    dirs.push(path);
                }
                continue;
            }
            if !matches!(
                path.extension().and_then(|ext| ext.to_str()),
                Some("yaml" | "yml")
            ) {
                continue;
            }
            let yaml = std::fs::read_to_string(&path).expect("read shipped pack");
            let pack =
                load_pack_str(&yaml, &path.display().to_string()).expect("parse shipped pack");
            let loaded = redact_gateway::packs::load_packs_in_full(std::slice::from_ref(&path))
                .expect("load shipped pack in full");
            assert_eq!(
                loaded[0].pattern_count(),
                pack.patterns.iter().filter(|rule| rule.enabled).count()
            );

            for rule in pack.patterns {
                let regex = WordEdgeRegex::new(&rule.regex).expect(&rule.id);
                let group = if rule.entropy.as_deref() == Some("generic") {
                    1
                } else {
                    rule.value_group.unwrap_or(0)
                };
                let source = rule
                    .regex
                    .trim_start_matches("(?i)")
                    .trim_start_matches(r"\b")
                    .trim_start_matches('^');
                let prefix: String = source
                    .strip_prefix("(?:")
                    .unwrap_or_else(|| source.trim_start_matches('('))
                    .chars()
                    .take_while(|ch| ch.is_ascii_alphanumeric() || "_:/=-".contains(*ch))
                    .collect();
                let chunk = format!("X a. key= https:// eyJ    {prefix}Xx09._- ");
                let small = chunk.repeat((64 * 1024) / chunk.len());
                let large = small.repeat(4);
                let search = |text: &str| {
                    let start = Instant::now();
                    std::hint::black_box(regex.matches(text, group, false, None).count());
                    start.elapsed()
                };
                let timings: Vec<_> = (0..3).map(|_| (search(&small), search(&large))).collect();
                let small_time = timings.iter().map(|(small, _)| *small).min().unwrap();
                let large_time = timings.iter().map(|(_, large)| *large).min().unwrap();
                assert!(
                    large_time <= small_time * 10 + Duration::from_millis(2),
                    "{} / {}: 64 KiB {small_time:?}, 256 KiB {large_time:?}",
                    path.display(),
                    rule.id
                );
            }
        }
    }
}

#[test]
fn strict_pack_accepts_line_anchored_values_with_horizontal_suffixes() {
    let dir = tempdir().expect("temp dir");
    let path = dir.path().join("line.yaml");
    for (regex, accepts) in [
        (r"(?m)^secret=([A-Z]+)[ \t]*$", true),
        (r"(?m)^secret=([A-Z]+).*$", true),
        (r"(?mR)^secret=([A-Z]+)[ \t]*$", true),
        (r"(?mR)^secret=([A-Z]+)[ \r]*$", false),
        (r"(?m)^secret=([A-Z]+)\s*$", false),
        (r"(?m)^.*\nsecret=([A-Z]+)[ \t]*$", false),
    ] {
        std::fs::write(&path, format!("patterns:\n  - id: line_secret\n    regex: '{regex}'\n    value_group: 1\n    entropy: ''\n")).expect("write pack");
        let loaded = redact_gateway::packs::load_packs_in_full(std::slice::from_ref(&path));
        if accepts {
            let hits = loaded.expect("line-anchored pack")[0]
                .analyze("secret=FIRST  \nsecret=SECOND\t", "en")
                .expect("search pack");
            assert_eq!(hits.len(), 2);
        } else {
            assert!(loaded.is_err(), "accepted {regex}");
        }
    }
}
