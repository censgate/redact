// Copyright 2026 Censgate LLC. // pragma: allowlist secret
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! `AnonymizerRegistry::anonymize` with caller-supplied spans: unsorted,
//! overlapping, empty or nested, but inside the text on char boundaries.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use redact_core::anonymizers::encrypt::EncryptAnonymizer;
use redact_core::{
    floor_char_boundary, AnonymizationStrategy, AnonymizerConfig, AnonymizerRegistry, EntityType,
    RecognizerResult,
};
use std::sync::{Arc, OnceLock};

const ENTITY_TYPES: [&str; 6] = [
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "US_SSN",
    "GENERIC_SECRET",
    "FUZZ_CUSTOM",
];

#[derive(Debug, Arbitrary)]
struct Span {
    entity: u8,
    start: u16,
    len: u8,
    score: f32,
}

#[derive(Debug, Arbitrary)]
struct Input {
    strategy: u8,
    mask_char: char,
    mask_start_chars: u8,
    mask_end_chars: u8,
    preserve_format: bool,
    spans: Vec<Span>,
    text: String,
}

static REGISTRY: OnceLock<AnonymizerRegistry> = OnceLock::new();

fuzz_target!(|input: Input| {
    let registry = REGISTRY.get_or_init(|| {
        let mut registry = AnonymizerRegistry::new();
        registry.register(
            AnonymizationStrategy::Encrypt,
            Arc::new(EncryptAnonymizer::new().with_iterations(1)),
        );
        registry
    });
    let text = input.text.as_str();
    let entities = input
        .spans
        .iter()
        .take(32)
        .map(|span| {
            let start = floor_char_boundary(text, usize::from(span.start));
            let end = floor_char_boundary(text, start + usize::from(span.len)).max(start);
            let name = ENTITY_TYPES[usize::from(span.entity) % ENTITY_TYPES.len()];
            RecognizerResult::new(
                EntityType::from(name.to_string()),
                start,
                end,
                span.score,
                "fuzz",
            )
            .with_text(text)
        })
        .collect();
    let strategy = match input.strategy % 4 {
        0 => AnonymizationStrategy::Replace,
        1 => AnonymizationStrategy::Mask,
        2 => AnonymizationStrategy::Hash,
        _ => AnonymizationStrategy::Encrypt,
    };
    let config = AnonymizerConfig {
        strategy,
        mask_char: input.mask_char,
        mask_start_chars: usize::from(input.mask_start_chars),
        mask_end_chars: usize::from(input.mask_end_chars),
        encryption_key: Some("fuzz-password".to_string()),
        hash_salt: None,
        preserve_format: input.preserve_format,
    };
    let _ = registry.anonymize(text, entities, &config);
});
