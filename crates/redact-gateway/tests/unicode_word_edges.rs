//! End-to-end comparisons of original and supplementary word edges.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use redact_core::{AnalyzerEngine, EntityType, Recognizer, RecognizerRegistry, RecognizerResult};
use redact_gateway::packs::load_packs;

const SCRIPTS: &[&str] = &[
    "联系",
    "電話",
    "は",
    "ナンバー",
    "전화",
    "เบอร์",
    "ລາວ",
    "ខ្មែរ",
    "မြန်မာ",
    "ㄅㄆ",
    "\u{200d}",
];
const PHONE: &str = "202-555-0124";
const SSN: &str = "123-45-6789";

#[derive(Debug)]
struct OriginalEdges(Arc<dyn Recognizer>);

impl Recognizer for OriginalEdges {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn supported_entities(&self) -> &[EntityType] {
        self.0.supported_entities()
    }

    fn analyze(&self, text: &str, language: &str) -> anyhow::Result<Vec<RecognizerResult>> {
        Ok(self.0.analyze_with_supplemental(text, language)?.0)
    }

    fn supports_language(&self, language: &str) -> bool {
        self.0.supports_language(language)
    }
}

fn registries(paths: &[PathBuf]) -> (RecognizerRegistry, RecognizerRegistry) {
    let engine = AnalyzerEngine::new();
    let mut current = engine.recognizer_registry().clone();
    if !paths.is_empty() {
        let (packs, report) = load_packs(paths).unwrap();
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        current.add_recognizer(Arc::new(packs.unwrap()));
    }
    let mut original = RecognizerRegistry::new();
    for recognizer in current.recognizers() {
        original.add_recognizer(Arc::new(OriginalEdges(Arc::clone(recognizer))));
    }
    (original, current)
}

fn packs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../patterns")
}

fn covers_value(hits: &[RecognizerResult], start: usize, value: &str) -> bool {
    hits.iter()
        .any(|hit| hit.start == start && hit.end == start + value.len())
}

#[test]
fn core_and_shipped_packs_detect_attached_values() {
    let shipped = packs_dir();
    let (_, core) = registries(&[]);
    let (packs, _) =
        load_packs(&[shipped.clone(), shipped.join("optional/providers-v1.yaml")]).unwrap();
    let packs = packs.unwrap();
    let github = format!("ghp_{}", "aB7".repeat(12));
    for script in SCRIPTS {
        for value in [PHONE, SSN, "4111111111111111", "AB123456C", &github] {
            let text = format!("{script}{value}{script}");
            assert!(
                covers_value(&core.analyze(&text, "en").unwrap(), script.len(), value),
                "core: {text}"
            );
            assert!(
                covers_value(&packs.analyze(&text, "en").unwrap(), script.len(), value),
                "packs: {text}"
            );
        }
    }
    let (_, combined) = registries(&[shipped.join("compliance"), shipped.join("pii")]);
    for (prefix, entity, value) in [
        ("電話は", EntityType::PhoneNumber, PHONE),
        ("SSNは", EntityType::UsSsn, SSN),
    ] {
        for (left, right) in [(prefix, "です。"), (prefix, "。"), ("：", "です。")] {
            let text = format!("{left}{value}{right}");
            let hits = combined
                .analyze_with_entities(&text, "ja", std::slice::from_ref(&entity))
                .unwrap();
            assert!(covers_value(&hits, left.len(), value));
            assert!(covers_value(
                &combined.analyze(&text, "ja").unwrap(),
                left.len(),
                value
            ));
        }
    }
}

#[test]
fn source_rules_keep_spaced_hits_but_skip_low_signal_supplements() {
    let shipped = packs_dir();
    let (_, combined) = registries(&[shipped]);
    for (entity, value) in [
        (EntityType::UsZipCode, "12345"),
        (EntityType::DomainName, "example.invalid"),
        (EntityType::from("PROCEDURE_CODES".to_owned()), "12345"),
    ] {
        let entities = &[entity];
        assert!(combined
            .analyze_with_entities(&format!("前{value}後"), "en", entities)
            .unwrap()
            .is_empty());
        assert!(covers_value(
            &combined
                .analyze_with_entities(&format!(" {value} "), "en", entities)
                .unwrap(),
            1,
            value
        ));
    }
    for value in ["123456789", "1234567890"] {
        assert!(covers_value(
            &combined.analyze(&format!("前{value}後"), "en").unwrap(),
            "前".len(),
            value
        ));
    }
}

#[test]
fn original_spans_stay_covered_on_awkward_text() {
    let shipped = packs_dir();
    for (mode, paths) in [
        ("core", vec![]),
        (
            "compliance and PII packs",
            vec![shipped.join("compliance"), shipped.join("pii")],
        ),
        (
            "all shipped packs",
            vec![shipped.clone(), shipped.join("optional/providers-v1.yaml")],
        ),
    ] {
        let (original, current) = registries(&paths);
        let compare = |texts: &[String], label: &str| {
            let mut prior = 0;
            let mut expanded = 0;
            let mut new = 0;
            for (index, text) in texts.iter().enumerate() {
                let before = original.analyze(text, "en").unwrap();
                let after = current.analyze(text, "en").unwrap();
                for hit in &before {
                    if !after.contains(hit) {
                        assert!(
                            after.iter().any(|candidate| candidate.start <= hit.start
                                && candidate.end >= hit.end
                                && (candidate.start < hit.start || candidate.end > hit.end)),
                            "{mode}: lost or changed a result in {label} case {index}"
                        );
                        expanded += 1;
                    }
                }
                prior += before.len();
                new += after.iter().filter(|hit| !before.contains(hit)).count();
            }
            eprintln!(
                "{mode} / {label}: {} texts, {} unchanged, {expanded} expanded, {new} new hits",
                texts.len(),
                prior - expanded
            );
            new
        };

        let mut generated = Vec::new();
        let edges = SCRIPTS
            .iter()
            .copied()
            .chain([
                "", " ", "é", "١", "๗", "１", "_", "x", "e\u{301}", "（", "\u{202f}",
            ])
            .collect::<Vec<_>>();
        for left in &edges {
            for right in &edges {
                for value in [
                    PHONE,
                    SSN,
                    "(202) 555-0124",
                    "202-555-012４",
                    "user@example.invalid",
                    "https://example.invalid/a。",
                    "4111 1111 1111 1111",
                    "AB123456C",
                ] {
                    generated.push(format!("{left}{value}{right} / {right}{value}{left}"));
                }
            }
        }
        assert!(compare(&generated, "generated mixed edges") > 0);

        let negatives: Vec<_> = SCRIPTS[..7]
            .iter()
            .flat_map(|script| {
                [
                    "数量12345個",
                    "管理版123-45-6789号",
                    "商品123456789個",
                    "部品8826709812345個",
                    "項目192.0.2.1版",
                ]
                .map(|label| format!("{script}{label}{script}"))
            })
            .collect();
        compare(
            &negatives,
            "labeled benign numbers (all additions are false positives)",
        );

        if let Some(corpora) = std::env::var_os("REDACT_WORD_EDGE_CORPORA") {
            for path in std::env::split_paths(&corpora) {
                let corpus = std::fs::read_to_string(&path).unwrap();
                let texts: Vec<_> = corpus
                    .lines()
                    .map(|hex_text| String::from_utf8(hex::decode(hex_text).unwrap()).unwrap())
                    .collect();
                compare(&texts, path.file_name().unwrap().to_str().unwrap());
            }
        }
    }
}
