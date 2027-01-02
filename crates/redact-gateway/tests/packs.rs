// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! Integration tests for YAML pattern pack loading.

use base64::{engine::general_purpose::STANDARD, Engine as _};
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

/// Made-up credentials, put together here so that no scanner takes this file for
/// a leak: what the pack calls each, the part that has to go, and its text.
fn infrastructure_samples() -> Vec<(&'static str, String, String)> {
    let letters = |n: usize| {
        "aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0z"
            .chars()
            .cycle()
            .take(n)
            .collect::<String>()
    };
    let hex = |n: usize| {
        "0a1b2c3d4e5f6789"
            .chars()
            .cycle()
            .take(n)
            .collect::<String>()
    };
    let guid = format!("{}-{}-{}-{}-{}", hex(8), hex(4), hex(4), hex(4), hex(12));
    let whole = |kind, secret: String| (kind, secret.clone(), format!("value: {secret}\n"));
    let seed: String = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        .chars()
        .cycle()
        .take(56)
        .collect();
    let signature = format!("{}%3D", letters(43));
    let tunnel = |order: &[&str]| {
        let rest: String = order
            .iter()
            .map(|name| {
                // Secrets of other lengths, so that each way to encode what
                // follows is met. The endpoint is as long as a host name can be.
                let value = match *name {
                    "t" => guid.clone(),
                    "e" => "example-host.".repeat(20)[..248].to_string(),
                    "E" => "example.test".to_string(),
                    "ee" => "a.example.tes".to_string(),
                    "endpoint_url" => "https://example.test/x?x=1".to_string(),
                    "s" => STANDARD.encode(letters(32)),
                    "S" => STANDARD.encode(letters(33)),
                    _ => STANDARD.encode(letters(36)),
                };
                let name = &name[..1].to_ascii_lowercase();
                format!(",\"{name}\":\"{value}\"")
            })
            .collect();
        STANDARD.encode(format!("{{\"a\":\"{}\"{rest}}}", hex(32)))
    };
    vec![
        whole("NATS_SEED", format!("SU{seed}")),
        whole("NATS_SEED", format!("SA{seed}")),
        (
            "NATS_SEED",
            format!("SU{seed}"),
            format!("-----BEGIN USER NKEY SEED-----\nSU{seed}\n------END USER NKEY SEED------\n"),
        ),
        whole("HASHICORP_VAULT_TOKEN", format!("s.{}", letters(24))),
        (
            "HASHICORP_VAULT_TOKEN",
            format!("s.{}", "aBcDeFgH".repeat(3)),
            format!("VAULT_TOKEN=s.{}\n", "aBcDeFgH".repeat(3)),
        ),
        (
            "HASHICORP_VAULT_TOKEN",
            format!("s.{}", letters(24)),
            format!("The token is s.{}.", letters(24)),
        ),
        (
            "HASHICORP_VAULT_TOKEN",
            format!("s.{}", letters(24)),
            format!("The token is \"s.{}.\"", letters(24)),
        ),
        whole("HASHICORP_VAULT_TOKEN", format!("r.{}", letters(24))),
        whole("HASHICORP_VAULT_TOKEN", format!("s.{}.aB3dE", letters(24))),
        whole("HASHICORP_VAULT_TOKEN", format!("b.AAAAAQ{}", letters(140))),
        whole("HASHICORP_VAULT_TOKEN", format!("s.{}7", "aBcDeFgH".repeat(3).split_at(23).0)),
        whole("HASHICORP_VAULT_TOKEN", format!("s.7{}", "aBcDeFgH".repeat(3).split_at(23).0)),
        whole("CLOUDFLARE_API_TOKEN", format!("cfut_{}", letters(48))),
        whole("CLOUDFLARE_API_TOKEN", format!("cfat_{}", letters(48))),
        whole("CLOUDFLARE_API_TOKEN", format!("cfk_{}", letters(48))),
        whole("CLOUDFLARE_API_TOKEN", format!("cfast_{}", letters(48))),
        whole("CLOUDFLARE_API_TOKEN", format!("cfoat_{}", letters(43))),
        (
            "CLOUDFLARE_TUNNEL_TOKEN",
            tunnel(&["t", "s"]),
            format!("cloudflared tunnel run --token {}\n", tunnel(&["t", "s"])),
        ),
        whole("CLOUDFLARE_TUNNEL_TOKEN", tunnel(&["s", "t"])),
        whole("CLOUDFLARE_TUNNEL_TOKEN", tunnel(&["s", "t", "e"])),
        whole("CLOUDFLARE_TUNNEL_TOKEN", tunnel(&["t", "s", "e"])),
        whole("CLOUDFLARE_TUNNEL_TOKEN", tunnel(&["t", "e", "s"])),
        whole("CLOUDFLARE_TUNNEL_TOKEN", tunnel(&["t", "E", "s"])),
        whole("CLOUDFLARE_TUNNEL_TOKEN", tunnel(&["t", "ee", "s"])),
        whole("CLOUDFLARE_TUNNEL_TOKEN", tunnel(&["S", "t"])),
        whole("CLOUDFLARE_TUNNEL_TOKEN", tunnel(&["ss", "t"])),
        whole("CLOUDFLARE_TUNNEL_TOKEN", tunnel(&["t", "s", "endpoint_url"])),
        whole("CLOUDFLARE_TUNNEL_TOKEN", tunnel(&["s", "t", "endpoint_url"])),
        whole("CLOUDFLARE_TUNNEL_TOKEN", tunnel(&["t", "endpoint_url", "s"])),
        whole("WEBHOOK_SIGNING_SECRET", format!("whsec_{}", letters(32))),
        whole("WEBHOOK_SIGNING_SECRET", format!("whsec_{}/+=", letters(41))),
        whole("AZURE_ACCESS_KEY", format!("{}+ASt{}A==", letters(76), letters(5))),
        whole("AZURE_ACCESS_KEY", format!("{}ACDb{}Q==", letters(76), letters(5))),
        whole("AZURE_ACCESS_KEY", format!("{}/ACDb{}/Q==", letters(75), letters(4))),
        (
            "AZURE_ACCESS_KEY",
            format!("{}/==", letters(85)),
            format!("AccountKey={}/==;", letters(85)),
        ),
        (
            "AZURE_ACCESS_KEY",
            format!("{}==", letters(86)),
            format!("DefaultEndpointsProtocol=https;AccountName=a;AccountKey={}==;EndpointSuffix=x\n", letters(86)),
        ),
        (
            "AZURE_ACCESS_KEY",
            format!("{}==", letters(86)),
            format!("AccountKey=\"{}==\"\n", letters(86)),
        ),
        (
            "AZURE_ACCESS_KEY",
            format!("{}==", letters(86)),
            format!("{{\"AccountKey\": \"{}==\"}}\n", letters(86)),
        ),
        (
            "AZURE_ACCESS_KEY",
            format!("{}AzFu{}A%3D%3D", letters(44), letters(5)),
            format!("https://example.azurewebsites.net/api/f?code={}AzFu{}A%3D%3D&x=1", letters(44), letters(5)),
        ),
        (
            "AZURE_ACCESS_KEY",
            format!("{}+ASbA{}=", letters(33), letters(5)),
            format!("SharedAccessKeyName=root;SharedAccessKey={}+ASbA{}=\n", letters(33), letters(5)),
        ),
        whole("AZURE_ACCESS_KEY", format!("{}+ACRA{}", letters(42), letters(5))),
        whole("AZURE_ACCESS_KEY", format!("{}/+ASbA{}/=", letters(32), letters(4))),
        whole("AZURE_ACCESS_KEY", format!("{}/+ACRA{}/", letters(41), letters(4))),
        whole("AZURE_ACCESS_KEY", format!("{}AzFu{}A==", letters(44), letters(5))),
        whole(
            "AZURE_ACCESS_KEY",
            format!("{}JQQJ99BAACAAAAAAAAAAAAABACOG{}", letters(52), letters(4)),
        ),
        (
            "AZURE_SAS_SIGNATURE",
            signature.clone(),
            format!("[file](https://example.blob.core.windows.net/a/b.pdf?sv=2024-01-01&sp=r&sig={signature})"),
        ),
        (
            "AZURE_SAS_SIGNATURE",
            signature.clone(),
            format!("https://example.blob.core.windows.net/a/b.pdf?sig={signature}&se=2030-01-01"),
        ),
        (
            "AZURE_SAS_SIGNATURE",
            letters(43),
            format!("https://example.logic.azure.com/workflows/a?sv=1.0&sig={}", letters(43)),
        ),
        (
            "AZURE_SAS_SIGNATURE",
            format!("%2B{}%2f", letters(41)),
            format!("https://example.logic.azure.com/workflows/a?sig=%2B{}%2f&sv=1.0", letters(41)),
        ),
        whole(
            "TEAMS_WEBHOOK",
            format!("https://example.webhook.office.com/webhookb2/{guid}@{guid}/IncomingWebhook/{}/{guid}", hex(32)),
        ),
        whole(
            "DISCORD_WEBHOOK",
            format!("https://discord.com/api/webhooks/{}/{}", "1234567890".repeat(2), letters(68)),
        ),
    ]
}

fn infrastructure_pack() -> redact_gateway::packs::PackRecognizer {
    let pack = repo_patterns_dir().join("optional/infrastructure-v1.yaml");
    let (recognizer, report) = load_packs(&[pack]).expect("explicit optional pack");
    assert_eq!(report.errors, Vec::<String>::new());
    recognizer.expect("infrastructure-v1 should compile")
}

fn assert_infrastructure_span(
    pack: &redact_gateway::packs::PackRecognizer,
    kind: &str,
    text: &str,
    secret: &str,
) {
    let start = text.find(secret).expect("the sample holds its secret");
    let end = start + secret.len();
    let hits = pack.analyze(text, "en").expect("analyze");
    assert!(
        hits.iter()
            .any(|hit| hit.entity_type.as_str() == kind && hit.start == start && hit.end == end)
            && hits.iter().all(|hit| hit.start >= start && hit.end <= end),
        "{kind} in {text:?}: {hits:?}"
    );
}

fn encode_link(link: &str, lower: bool) -> String {
    use std::fmt::Write;

    let mut encoded = String::new();
    for byte in link.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(char::from(byte));
        } else if lower {
            write!(encoded, "%{byte:02x}").expect("format into string");
        } else {
            write!(encoded, "%{byte:02X}").expect("format into string");
        }
    }
    encoded
}

#[test]
fn infrastructure_links_are_found_inside_json_and_other_links() {
    let pack = infrastructure_pack();
    let raw_signature = format!("{}+/", "aB3d".repeat(10) + "E");
    let discord_token = format!("{}A-_", "aB3d".repeat(49) + "Z");
    let discord = format!(
        "https://discord.com/api/v10/webhooks/{}/{discord_token}",
        "1234567890".repeat(2)
    );
    let samples = infrastructure_samples().into_iter().filter(|(kind, _, _)| {
        matches!(
            *kind,
            "TEAMS_WEBHOOK" | "DISCORD_WEBHOOK" | "AZURE_SAS_SIGNATURE"
        )
    });
    let extra = [
        ("DISCORD_WEBHOOK", discord.clone(), discord),
        (
            "AZURE_SAS_SIGNATURE",
            raw_signature.clone(),
            format!("https://example.test/file?sig={raw_signature}&x=1"),
        ),
        (
            "AZURE_SAS_SIGNATURE",
            format!("{raw_signature}="),
            format!("https://example.test/file?sig={raw_signature}=&x=1"),
        ),
    ];
    for (kind, secret, text) in samples.chain(extra) {
        let text = text.trim().strip_prefix("value: ").unwrap_or(text.trim());
        let text = text
            .strip_prefix("[file](")
            .and_then(|link| link.strip_suffix(')'))
            .unwrap_or(text);
        assert_infrastructure_span(&pack, kind, &format!("[link]({text})"), &secret);
        let json = serde_json::json!({"url": text})
            .to_string()
            .replace('/', r"\/");
        assert_infrastructure_span(&pack, kind, &json, &secret.replace('/', r"\/"));
        let json = json.replace('&', r"\u0026");
        assert_infrastructure_span(&pack, kind, &json, &secret.replace('/', r"\/"));
        for lower in [false, true] {
            let nested = |value: &str| {
                let mut encoded = encode_link(value, lower);
                if kind == "DISCORD_WEBHOOK" {
                    encoded = encoded
                        .replace('-', if lower { "%2d" } else { "%2D" })
                        .replace('_', if lower { "%5f" } else { "%5F" });
                }
                encoded
            };
            let outer = format!("https://example.test/redirect?url={}&outer=1", nested(text));
            assert_infrastructure_span(&pack, kind, &outer, &nested(&secret));
        }
    }
}

#[test]
fn webhook_signing_secrets_are_found_in_links() {
    let pack = infrastructure_pack();
    let secret = format!("whsec_{}+/AA=", "aB3d".repeat(7));
    for lower in [false, true] {
        let once = encode_link(&secret, lower);
        let link = format!("https://example.test/hook?secret={once}&x=1");
        assert_infrastructure_span(&pack, "WEBHOOK_SIGNING_SECRET", &link, &once);
        let outer = format!("https://example.test/go?url={}", encode_link(&link, lower));
        let twice = encode_link(&once, lower);
        assert_infrastructure_span(&pack, "WEBHOOK_SIGNING_SECRET", &outer, &twice);
        for end in ["%25", "%2526x", "%", "% x", "%2C", "\\", "\\é", "\\n漢"] {
            let text = format!("secret={once}{end}");
            assert_infrastructure_span(&pack, "WEBHOOK_SIGNING_SECRET", &text, &once);
        }
        for between in [
            ",",
            "%2C",
            "%2c",
            "%20",
            "%252C",
            "&b=",
            "%26b%3D",
            "\\n",
            "\\r\\n",
            "\\u0026",
            "\\u0026b=",
        ] {
            let text = format!("{once}{between}{once}");
            let hits = pack.analyze(&text, "en").expect("analyze");
            let mut spans: Vec<_> = hits.iter().map(|hit| (hit.start, hit.end)).collect();
            spans.sort_unstable();
            spans.dedup();
            let second = once.len() + between.len();
            assert_eq!(
                spans,
                [(0, once.len()), (second, text.len())],
                "{between:?}"
            );
        }
    }
}

#[test]
fn legacy_vault_batch_tokens_can_carry_long_metadata() {
    let pack = infrastructure_pack();
    let token = |body_len| format!("b.{}==.aB3dE", "aB3d".repeat(513).split_at(body_len).0);
    for body_len in [512, 2047, 2048] {
        let secret = token(body_len);
        let input = format!("export VAULT_TOKEN='{secret}'");
        assert_infrastructure_span(&pack, "HASHICORP_VAULT_TOKEN", &input, &secret);
    }
    let overlong = token(2049);
    assert!(pack.analyze(&overlong, "en").expect("analyze").is_empty());
}

#[test]
fn azure_functions_padding_can_be_partially_escaped() {
    let pack = infrastructure_pack();
    let body = format!("{}AzFu{}A", "aB3d".repeat(11), "eF6gH");
    for padding in ["==", "=%3D", "%3d=", "%3D%3d"] {
        let secret = format!("{body}{padding}");
        let input = format!("https://example.test/api/demo?code={secret}&x=1");
        assert_infrastructure_span(&pack, "AZURE_ACCESS_KEY", &input, &secret);
    }
    let alphabet_encoded = body.replace("AzFu", "%41zFu");
    let input = format!("https://example.test/api/demo?code={alphabet_encoded}==");
    assert!(pack.analyze(&input, "en").expect("analyze").is_empty());
}

#[test]
fn azure_functions_keys_are_found_in_nested_links() {
    let pack = infrastructure_pack();
    let body = format!("{}AzFu{}A", "aB3d".repeat(11), "eF6gH");
    for lower in [false, true] {
        for padding in ["==", "=%3D", "%3d=", "%3D%3d"] {
            let secret = format!("{body}{padding}");
            let inner = format!("https://example.test/api/demo?code={secret}&x=1");
            let outer = format!(
                "https://example.test/redirect?url={}",
                encode_link(&inner, lower)
            );
            assert_infrastructure_span(
                &pack,
                "AZURE_ACCESS_KEY",
                &outer,
                &encode_link(&secret, lower),
            );
        }
    }
}

#[test]
fn infrastructure_credentials_are_found_in_common_config_formats() {
    let pack = infrastructure_pack();
    let mut escaped_slashes = 0;
    for (kind, secret, sample) in infrastructure_samples() {
        let name = if sample.contains("AccountKey") {
            "AccountKey"
        } else if sample.starts_with("VAULT_TOKEN=") {
            "VAULT_TOKEN"
        } else {
            "CREDENTIAL"
        };
        let value = if kind == "AZURE_SAS_SIGNATURE" {
            format!("https://example.test/resource?sig={secret}")
        } else {
            secret.clone()
        };
        let json = serde_json::json!({ name: value }).to_string();
        for text in [
            format!("{name}={value}"),
            format!("{name}: '{value}'"),
            format!("export {name}='{value}'"),
            json.clone(),
        ] {
            assert_infrastructure_span(&pack, kind, &text, &secret);
        }
        let escaped = secret.replace('/', r"\/");
        escaped_slashes += usize::from(escaped != secret);
        assert_infrastructure_span(&pack, kind, &json.replace('/', r"\/"), &escaped);
    }
    assert!(escaped_slashes > 2);
}

#[test]
fn infrastructure_credentials_are_found_whole() {
    let pack = infrastructure_pack();
    for (kind, secret, text) in infrastructure_samples() {
        for text in [
            text.clone(),
            format!("| a | {secret} |\n"),
            format!("`{secret}`"),
            format!("{{\"value\": \"{secret}\"}}"),
        ] {
            // A signature or a bare key is only one in its place.
            if !text.contains("sig=") && kind == "AZURE_SAS_SIGNATURE"
                || !text.contains("AccountKey")
                    && secret.len() == 88
                    && !secret.contains("ASt")
                    && !secret.contains("ACDb")
                || !text.contains("TOKEN")
                    && kind == "HASHICORP_VAULT_TOKEN"
                    && !secret.contains(|c: char| c.is_ascii_digit())
            {
                continue;
            }
            let start = text.find(&secret).expect("the sample holds its secret");
            let hits = pack.analyze(&text, "en").expect("analyze");
            assert!(
                hits.iter().any(|hit| hit.entity_type.as_str() == kind
                    && hit.start <= start
                    && hit.end >= start + secret.len()),
                "{kind} in {text:?}: {hits:?}"
            );
            assert!(
                hits.iter()
                    .all(|hit| hit.start >= start && hit.end <= start + secret.len()),
                "{kind} takes more than itself in {text:?}: {hits:?}"
            );
        }
    }
}

#[test]
fn infrastructure_credentials_stop_at_trailing_delimiters() {
    let pack = infrastructure_pack();
    let suffixes = [
        "%",
        "%20x",
        "%22",
        "%26a=1",
        ".",
        ",",
        ";",
        "&",
        ")",
        "\"",
        "'",
        "\\",
        "<",
        "\n",
        "",
        "\\n",
        "\\nnext",
        "\\t",
        "\\u0026a=1",
    ];
    for (kind, secret, text) in infrastructure_samples() {
        let start = text.find(&secret).expect("the sample holds its secret");
        let end = start + secret.len();
        let assert_suffix = |suffix: &str, included: usize| {
            let input = format!("{}{suffix}", &text[..end]);
            let hits = pack.analyze(&input, "en").expect("analyze");
            assert!(
                hits.iter().any(|hit| hit.entity_type.as_str() == kind
                    && hit.start == start
                    && hit.end == end + included)
                    && hits
                        .iter()
                        .all(|hit| hit.start >= start && hit.end <= end + included),
                "{kind} in {input:?}: {hits:?}"
            );
        };
        for suffix in suffixes {
            assert_suffix(suffix, 0);
            if kind == "HASHICORP_VAULT_TOKEN" && suffix != "." {
                assert_suffix(&format!(".{suffix}"), 0);
            }
        }
        if kind == "AZURE_SAS_SIGNATURE" {
            for more in ["%2BA", "%2fA", "%3DA"] {
                let input = format!("{}{more}", &text[..end]);
                let hits = pack.analyze(&input, "en").expect("analyze");
                assert!(
                    hits.iter().all(|hit| hit.end != end),
                    "partial signature in {input:?}: {hits:?}"
                );
            }
        }
        if kind == "TEAMS_WEBHOOK" {
            assert_suffix("/", 1);
            assert_suffix("/x/y", 2);
        }
    }
}

#[test]
fn overlong_infrastructure_credentials_are_not_partially_matched() {
    let pack = infrastructure_pack();
    let tail = "A".repeat(1024);
    for (kind, secret, mut text) in infrastructure_samples() {
        let start = text.find(&secret).expect("the sample holds its secret");
        let original_end = start + secret.len();
        let end = original_end + tail.len();
        text.insert_str(original_end, &tail);
        let hits = pack.analyze(&text, "en").expect("analyze");
        assert!(
            hits.iter().any(|hit| hit.start <= start && hit.end >= end)
                || hits.iter().all(|hit| hit.end <= start || hit.start >= end),
            "{kind} partially matched an overlong credential: {hits:?}"
        );
    }
}

#[test]
fn discord_webhook_matches_the_full_200_character_token() {
    let pack = infrastructure_pack();
    let id = "1234567890".repeat(2);
    let token = format!("{}-", "A".repeat(199));
    let link = format!("https://discord.com/api/webhooks/{id}/{token}");
    let hits = pack.analyze(&format!("`{link}`"), "en").expect("analyze");
    assert!(hits
        .iter()
        .any(|hit| hit.text.as_deref() == Some(link.as_str())));
}

/// The delimiter after one credential is also the one before the next.
#[test]
fn infrastructure_credentials_side_by_side_are_all_found() {
    let pack = infrastructure_pack();
    for (kind, secret, text) in infrastructure_samples() {
        let both = match kind {
            "AZURE_SAS_SIGNATURE" => format!("?sig={secret}&sig={secret}"),
            // Only in its place: see the samples.
            _ if !text.starts_with("value: ") => continue,
            _ => format!("{secret}\n{secret},{secret}"),
        };
        let hits = pack.analyze(&both, "en").expect("analyze");
        for (start, _) in both.match_indices(&secret) {
            assert!(
                hits.iter()
                    .any(|hit| hit.start <= start && hit.end >= start + secret.len()),
                "{kind} at {start} in {both:?}: {hits:?}"
            );
        }
    }
}

#[test]
fn what_only_looks_like_an_infrastructure_credential_stays() {
    let pack = infrastructure_pack();
    let digest = "0a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f6789";
    for text in [
        // A method call of 24 letters, also with a digit, and a longer name.
        "s.handleAuthenticationFlow()".to_string(),
        "s.handleAuthenticationFlow".to_string(),
        "s.handleAuthenticationFl2w()".to_string(),
        "s.handleAuthenticationFl2w.next".to_string(),
        "props.handleAuthenticationFl2w".to_string(),
        "s.handleAuthentication2FlowNow".to_string(),
        "b.handleAuthenticationFl2w".to_string(),
        // Base64 of another JSON text that starts with "a".
        format!("eyJhIjoi{}==", "aB3d".repeat(42)),
        STANDARD.encode(format!(
            "{{\"a\":\"{}\",\"s\":\"{}\"}}",
            &digest[..32],
            "only ordinary words ".repeat(8)
        )),
        format!("https://example.test/file?sig={digest}"),
        format!("https://example.test/file?sig={digest}&a=1"),
        // Public keys, digests and hashes.
        format!("U{}", "ABCDEFG2".repeat(7)),
        format!("sha256:{digest}"),
        "sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==".to_string(),
        "h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=".to_string(),
        // Names and placeholders.
        "whsec_your_secret_here".to_string(),
        "cfut_<your-token>".to_string(),
        "AccountKey=<key>;".to_string(),
        "https://example.blob.core.windows.net/a?sig=${SAS_SIGNATURE}".to_string(),
        "https://discord.com/api/webhooks/123/abc".to_string(),
    ] {
        let hits = pack.analyze(&text, "en").expect("analyze");
        assert!(hits.is_empty(), "{text:?}: {hits:?}");
    }
}

#[test]
fn every_shipped_pack_loads_in_full() {
    let optional = repo_patterns_dir().join("optional");
    for dir in [repo_patterns_dir(), optional] {
        let packs = redact_gateway::packs::load_packs_in_full(&[dir]).expect("shipped packs");
        assert!(!packs.is_empty());
    }
}

fn hostile_chunks(prefix: &str) -> [String; 2] {
    let ascii = format!("X a. key= https:// eyJ    {prefix}Xx09._- ");
    let unicode = format!("{ascii}漢{prefix}Xx09 café ");
    [ascii, unicode]
}

#[test]
fn hostile_corpus_reaches_unicode_only_regex_paths() {
    let chunks = hostile_chunks("demo");
    let regex = WordEdgeRegex::new(r"\b漢demoXx09\b").expect("valid regex");
    assert!(!chunks[0].contains('漢'));
    assert_eq!(
        chunks
            .iter()
            .map(|chunk| regex.matches(chunk, 0, false, None).count())
            .sum::<usize>(),
        1
    );
}

#[test]
#[cfg_attr(
    tarpaulin,
    ignore = "the coverage tool interrupts the searches that are timed"
)]
fn shipped_rules_load_and_search_hostile_text_below_quadratic_time() {
    let root = repo_patterns_dir();
    let mut dirs = vec![root.clone(), root.join("optional")];
    let mut failures = Vec::new();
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
                let search = |text: &str| {
                    let start = Instant::now();
                    std::hint::black_box(regex.matches(text, group, false, None).count());
                    start.elapsed()
                };
                for chunk in hostile_chunks(&prefix) {
                    let small = chunk.repeat((64 * 1024) / chunk.len());
                    let large = small.repeat(4);
                    let timings: Vec<_> =
                        (0..3).map(|_| (search(&small), search(&large))).collect();
                    let small_time = timings.iter().map(|(small, _)| *small).min().unwrap();
                    let large_time = timings.iter().map(|(_, large)| *large).min().unwrap();
                    if large_time > small_time * 10 + Duration::from_millis(2) {
                        let double = large.repeat(2);
                        let double_time = (0..3).map(|_| search(&double)).min().unwrap();
                        if double_time > large_time * 3 + Duration::from_millis(2) {
                            failures.push(format!(
                                "{} / {}, ASCII={}: 64 KiB {small_time:?}, 256 KiB {large_time:?}, 512 KiB {double_time:?}",
                                path.display(),
                                rule.id,
                                small.is_ascii()
                            ));
                        }
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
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
