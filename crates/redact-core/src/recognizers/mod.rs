// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

pub mod entropy;
pub mod generic;
/// Regex pattern recognizer.
pub mod pattern;
/// Recognizer registry.
pub mod registry;
pub mod validation;
/// Supplementary Unicode word-edge matching for regex recognizers.
pub mod word_edges;

pub use generic::{evaluate_generic_candidate, GenericSecretRecognizer};
pub use registry::RecognizerRegistry;
pub use validation::validate_entity;

use crate::types::{EntityType, RecognizerResult};
use anyhow::Result;
use std::fmt::Debug;

/// Trait for all PII recognizers
pub trait Recognizer: Send + Sync + Debug {
    /// Get the name of this recognizer
    fn name(&self) -> &str;

    /// Get the entity types this recognizer can detect
    fn supported_entities(&self) -> &[EntityType];

    /// Whether this recognizer runs a machine-learned model, such as the
    /// ONNX NER pass, rather than pattern matching.
    ///
    /// The registry may skip a model-backed recognizer when the caller's
    /// entity filter rejects every entity type it supports. Pattern
    /// recognizers keep running in that case, so detections a policy
    /// allows are still reported to the caller.
    fn is_model_backed(&self) -> bool {
        false
    }

    /// Analyze text and return detected entities
    fn analyze(&self, text: &str, language: &str) -> Result<Vec<RecognizerResult>>;

    /// Return primary and supplementary results separately. The registry
    /// resolves the primary results before considering supplementary matches.
    ///
    /// # Errors
    /// Returns an error if the recognizer cannot analyze the text.
    fn analyze_with_supplemental(
        &self,
        text: &str,
        language: &str,
    ) -> Result<(Vec<RecognizerResult>, Vec<RecognizerResult>)> {
        Ok((self.analyze(text, language)?, Vec::new()))
    }

    /// Return fallback matches that may fill gaps but never replace an
    /// existing resolved span or affect an incremental cut point.
    fn analyze_uncovered(
        &self,
        _text: &str,
        _primary: &[RecognizerResult],
    ) -> Vec<RecognizerResult> {
        Vec::new()
    }

    /// Process supplements after ordinary coverage is resolved, without moving
    /// streaming boundaries. They may extend a finding of the same type and
    /// source, but cannot replace a different finding.
    fn supplemental_after_coverage(&self) -> bool {
        false
    }

    /// Get the minimum confidence score for this recognizer
    fn min_score(&self) -> f32 {
        0.0
    }

    /// Check if this recognizer supports the given language
    fn supports_language(&self, language: &str) -> bool {
        language == "en" // Default to English only
    }
}

/// Trait for recognizers that can be loaded from configuration
pub trait ConfigurableRecognizer: Recognizer {
    /// Configuration type for this recognizer
    type Config;

    /// Create a new instance from configuration
    fn from_config(config: Self::Config) -> Result<Self>
    where
        Self: Sized;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct TestRecognizer;

    impl Recognizer for TestRecognizer {
        fn name(&self) -> &str {
            "test"
        }

        fn supported_entities(&self) -> &[EntityType] {
            &[EntityType::Person]
        }

        fn analyze(&self, _text: &str, _language: &str) -> Result<Vec<RecognizerResult>> {
            Ok(vec![])
        }
    }

    #[test]
    fn test_recognizer_trait() {
        let recognizer = TestRecognizer;
        assert_eq!(recognizer.name(), "test");
        assert_eq!(recognizer.supported_entities(), &[EntityType::Person]);
        assert!(recognizer.supports_language("en"));
        assert!(!recognizer.supports_language("es"));
    }
}
