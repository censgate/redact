// Copyright 2026 Censgate LLC. // pragma: allowlist secret
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! `AnalyzerEngine::analyze` on arbitrary text: no panic, and every detected
//! span lies inside the input on char boundaries.

#![no_main]

use libfuzzer_sys::fuzz_target;
use redact_core::AnalyzerEngine;
use std::sync::OnceLock;

static ENGINE: OnceLock<AnalyzerEngine> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let engine = ENGINE.get_or_init(AnalyzerEngine::new);
    let Ok(result) = engine.analyze(&text, None) else {
        return;
    };
    for entity in &result.detected_entities {
        assert!(entity.start <= entity.end, "inverted span {entity:?}");
        assert!(entity.end <= text.len(), "span past end {entity:?}");
        assert!(
            text.is_char_boundary(entity.start),
            "start splits a char {entity:?}"
        );
        assert!(
            text.is_char_boundary(entity.end),
            "end splits a char {entity:?}"
        );
    }
});
