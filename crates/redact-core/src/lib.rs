// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! Redact Core - PII Detection and Anonymization Engine
//!
//! A high-performance, Rust-based PII detection and anonymization library
//! designed as a replacement for Microsoft Presidio.
//!
//! # Features
//!
//! - **Pattern-based Detection**: Regex-based PII recognizers for structured data
//! - **NER Support**: Named Entity Recognition using ONNX Runtime (via redact-ner)
//! - **Multiple Anonymization Strategies**: Replace, mask, hash, encrypt
//! - **Policy-Aware**: Configurable rules and thresholds
//! - **Multi-platform**: Server, CLI, and (via `redact-wasm`) WebAssembly
//! - **High Performance**: Zero-copy where possible, efficient overlap resolution
//!
//! # WebAssembly
//!
//! For `wasm32-unknown-unknown`, use the **`redact-wasm`** crate as the supported
//! entry point. It enables the JS RNG backends (`getrandom` / `uuid`) required by
//! this crate on WASM. Building `redact-core` alone for wasm32 is not supported.
//!
//! # Example
//!
//! ```no_run
//! use redact_core::{AnalyzerEngine, AnonymizerConfig, AnonymizationStrategy};
//!
//! let mut analyzer = AnalyzerEngine::new();
//!
//! let text = "Contact John Doe at john@example.com or 555-1234";
//! let result = analyzer.analyze(text, None).unwrap();
//!
//! println!("Detected {} entities", result.detected_entities.len());
//!
//! // Anonymize with replacement strategy
//! let config = AnonymizerConfig {
//!     strategy: AnonymizationStrategy::Replace,
//!     ..Default::default()
//! };
//! let anonymized = analyzer.anonymize(text, None, &config).unwrap();
//! println!("Anonymized: {}", anonymized.text);
//! ```

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::dbg_macro
)]

/// Anonymization strategies.
pub mod anonymizers;
/// Analyzer engine that runs recognizers and anonymizers.
pub mod engine;
/// Runtime loading of YAML pattern packs.
#[cfg(feature = "packs")]
pub mod packs;
/// Policies that filter and configure detection.
pub mod policy;
/// Pattern and secret recognizers.
pub mod recognizers;
pub mod trace;
/// Entity types and result types.
pub mod types;
pub mod utf8;

// Re-export commonly used types
pub use anonymizers::{AnonymizationStrategy, AnonymizerConfig, AnonymizerRegistry};
pub use engine::AnalyzerEngine;
pub use recognizers::{evaluate_generic_candidate, Recognizer, RecognizerRegistry};
pub use trace::{operations_enabled, with_operation_spans};
pub use types::{
    AnalysisMetadata, AnalysisResult, AnonymizedResult, EntityType, RecognizerResult, Token,
};
pub use utf8::{ceil_char_boundary, floor_char_boundary};

/// Version of the redact-core library
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version() {
        assert!(!VERSION.is_empty());
    }
}
