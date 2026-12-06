// Copyright 2026 Censgate LLC. // pragma: allowlist secret
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! `AnalyzerEngine::analyze_and_anonymize` on arbitrary text under every
//! strategy and arbitrary anonymizer config: no panic, no hang.

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use redact_core::anonymizers::encrypt::EncryptAnonymizer;
use redact_core::{AnalyzerEngine, AnonymizationStrategy, AnonymizerConfig};
use std::sync::{Arc, OnceLock};

/// Synthetic fuzzing key material, not a secret.
const FUZZ_DEK: [u8; 32] = [7; 32];

#[derive(Debug, Arbitrary)]
struct Input {
    strategy: u8,
    mask_char: char,
    mask_start_chars: usize,
    mask_end_chars: usize,
    preserve_format: bool,
    hash_salt: Option<String>,
    text: String,
}

fn engine(dek: bool) -> &'static AnalyzerEngine {
    static PASSWORD: OnceLock<AnalyzerEngine> = OnceLock::new();
    static DEK: OnceLock<AnalyzerEngine> = OnceLock::new();
    let (cell, encrypt) = if dek {
        (&DEK, EncryptAnonymizer::with_dek(FUZZ_DEK))
    } else {
        // One PBKDF2 round keeps the password path reachable at fuzzing speed.
        (&PASSWORD, EncryptAnonymizer::new().with_iterations(1))
    };
    cell.get_or_init(|| {
        let mut engine = AnalyzerEngine::new();
        engine
            .anonymizer_registry_mut()
            .register(AnonymizationStrategy::Encrypt, Arc::new(encrypt));
        engine
    })
}

fuzz_target!(|input: Input| {
    let strategy = match input.strategy % 5 {
        0 => AnonymizationStrategy::Replace,
        1 => AnonymizationStrategy::Mask,
        2 => AnonymizationStrategy::Hash,
        3 => AnonymizationStrategy::Encrypt,
        _ => AnonymizationStrategy::Redact,
    };
    let config = AnonymizerConfig {
        strategy,
        mask_char: input.mask_char,
        mask_start_chars: input.mask_start_chars,
        mask_end_chars: input.mask_end_chars,
        encryption_key: Some("fuzz-password".to_string()),
        hash_salt: input.hash_salt,
        preserve_format: input.preserve_format,
    };
    let engine = engine(input.strategy & 0x80 != 0);
    let _ = engine.analyze_and_anonymize(&input.text, None, &config);
});
