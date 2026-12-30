// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

use super::{Recognizer, RecognizerResult};
use crate::types::EntityType;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::sync::Arc;

/// Registry for managing multiple recognizers
#[derive(Debug, Clone)]
pub struct RecognizerRegistry {
    recognizers: Vec<Arc<dyn Recognizer>>,
    entity_map: HashMap<EntityType, Vec<usize>>,
}

impl RecognizerRegistry {
    /// Create a new empty registry
    pub fn new() -> Self {
        Self {
            recognizers: Vec::new(),
            entity_map: HashMap::new(),
        }
    }

    /// Add a recognizer to the registry
    pub fn add_recognizer(&mut self, recognizer: Arc<dyn Recognizer>) {
        let index = self.recognizers.len();

        // Map entity types to recognizer index
        for entity_type in recognizer.supported_entities() {
            self.entity_map
                .entry(entity_type.clone())
                .or_default()
                .push(index);
        }

        self.recognizers.push(recognizer);
    }

    /// Get all recognizers
    pub fn recognizers(&self) -> &[Arc<dyn Recognizer>] {
        &self.recognizers
    }

    /// Get recognizers that support a specific entity type
    pub fn recognizers_for_entity(&self, entity_type: &EntityType) -> Vec<Arc<dyn Recognizer>> {
        if let Some(indices) = self.entity_map.get(entity_type) {
            indices
                .iter()
                .map(|&idx| self.recognizers[idx].clone())
                .collect()
        } else {
            Vec::new()
        }
    }

    /// Analyze text using all recognizers
    pub fn analyze(&self, text: &str, language: &str) -> Result<Vec<RecognizerResult>> {
        self.analyze_with_replacement_guard(text, language, &|_, _| true)
    }

    /// Analyze text, allowing the caller to veto a supplemental result's
    /// replacement of each original result it contains.
    ///
    /// # Errors
    /// Returns an error if a recognizer cannot analyze the text.
    pub(crate) fn analyze_with_replacement_guard(
        &self,
        text: &str,
        language: &str,
        can_replace: &impl Fn(&RecognizerResult, &RecognizerResult) -> bool,
    ) -> Result<Vec<RecognizerResult>> {
        let mut all_results = Vec::new();
        let mut supplemental = Vec::new();

        for recognizer in &self.recognizers {
            // Skip recognizers that don't support the language
            if !recognizer.supports_language(language) {
                continue;
            }

            let (results, extra) = recognizer
                .analyze_with_supplemental(text, language)
                .with_context(|| {
                    format!("Failed to analyze with recognizer: {}", recognizer.name())
                })?;
            all_results.extend(results);
            supplemental.extend(extra);
        }

        Ok(self.resolve_with_supplemental(all_results, supplemental, can_replace))
    }

    /// Analyze text using only specific entity types
    pub fn analyze_with_entities(
        &self,
        text: &str,
        language: &str,
        entity_types: &[EntityType],
    ) -> Result<Vec<RecognizerResult>> {
        let mut all_results = Vec::new();
        let mut supplemental = Vec::new();

        // Get unique recognizers that support the requested entities
        let mut used_recognizers = std::collections::HashSet::new();

        for entity_type in entity_types {
            if let Some(indices) = self.entity_map.get(entity_type) {
                used_recognizers.extend(indices.iter().copied());
            }
        }

        for idx in used_recognizers {
            let recognizer = &self.recognizers[idx];

            if !recognizer.supports_language(language) {
                continue;
            }

            let (results, extra) = recognizer
                .analyze_with_supplemental(text, language)
                .with_context(|| {
                    format!("Failed to analyze with recognizer: {}", recognizer.name())
                })?;

            // Filter to only requested entity types
            let filtered: Vec<_> = results
                .into_iter()
                .filter(|r| entity_types.contains(&r.entity_type))
                .collect();

            all_results.extend(filtered);
            supplemental.extend(
                extra
                    .into_iter()
                    .filter(|r| entity_types.contains(&r.entity_type)),
            );
        }

        Ok(self.resolve_with_supplemental(all_results, supplemental, &|_, _| true))
    }

    fn resolve_with_supplemental(
        &self,
        mut all_results: Vec<RecognizerResult>,
        mut supplemental: Vec<RecognizerResult>,
        can_replace: &impl Fn(&RecognizerResult, &RecognizerResult) -> bool,
    ) -> Vec<RecognizerResult> {
        all_results.sort();
        let mut resolved = self.resolve_overlaps(all_results);
        if !supplemental.is_empty() {
            supplemental.retain(|candidate| {
                !resolved.iter().any(|primary| {
                    primary.overlaps_with(candidate)
                        && !(strictly_contains(candidate, primary)
                            && candidate.entity_type != EntityType::Url
                            && Self::prefers(primary, candidate)
                            && can_replace(primary, candidate))
                })
            });
            supplemental.sort();
            let supplemental = self.resolve_overlaps(supplemental);
            resolved.retain(|primary| {
                !supplemental
                    .iter()
                    .any(|candidate| strictly_contains(candidate, primary))
            });
            resolved.extend(supplemental);
            resolved.sort();
        }
        resolved
    }

    /// Resolve overlapping detections using a multi-factor scoring approach.
    ///
    /// When multiple patterns match the same text span, we use the following
    /// priority order to determine which detection to keep:
    ///
    /// 1. **Suppression rules**: Specific entity types suppress generic ones
    ///    (e.g., UK_MOBILE_NUMBER suppresses PHONE_NUMBER)
    /// 2. **Combined score**: Weighted combination of confidence and specificity
    /// 3. **Span length**: Longer matches preferred (more context = more reliable)
    ///
    /// This approach reduces false positives by preferring:
    /// - Country/domain-specific patterns over generic ones
    /// - Validated patterns (checksums) over unvalidated
    /// - Higher confidence matches
    fn resolve_overlaps(&self, results: Vec<RecognizerResult>) -> Vec<RecognizerResult> {
        if results.is_empty() {
            return results;
        }

        let mut resolved = Vec::new();
        let mut consumed = vec![false; results.len()];

        for i in 0..results.len() {
            if consumed[i] {
                continue;
            }

            // Collect all overlapping results (including current)
            let mut group: Vec<usize> = vec![i];
            for j in (i + 1)..results.len() {
                if consumed[j] {
                    continue;
                }
                // Check if j overlaps with any result already in the group
                let overlaps_group = group.iter().any(|&g| results[g].overlaps_with(&results[j]));
                if overlaps_group {
                    group.push(j);
                }
            }

            // Find the best result in this overlapping group
            let mut best_idx = i;
            let mut best = &results[i];

            for &idx in &group[1..] {
                let candidate = &results[idx];
                if Self::prefers(best, candidate) {
                    best = candidate;
                    best_idx = idx;
                }
            }

            // Mark all in group as consumed
            for &idx in &group {
                consumed[idx] = true;
            }

            resolved.push(results[best_idx].clone());
        }

        resolved
    }

    fn prefers(best: &RecognizerResult, candidate: &RecognizerResult) -> bool {
        if best.entity_type.is_suppressed_by(&candidate.entity_type) {
            return true;
        }
        if candidate.entity_type.is_suppressed_by(&best.entity_type) {
            return false;
        }
        let best_combined = Self::combined_score(best);
        let candidate_combined = Self::combined_score(candidate);
        candidate_combined > best_combined
            || ((candidate_combined - best_combined).abs() < 0.05 && candidate.len() > best.len())
    }

    /// Calculate a combined score from confidence and entity specificity.
    ///
    /// Formula: 0.6 * confidence + 0.4 * (specificity / 100)
    ///
    /// This weights confidence higher but gives meaningful boost to
    /// more specific entity types.
    fn combined_score(result: &RecognizerResult) -> f32 {
        let specificity = result.entity_type.specificity_score() as f32 / 100.0;
        0.6 * result.score + 0.4 * specificity
    }

    /// Get statistics about the registry
    pub fn stats(&self) -> RegistryStats {
        let mut entity_coverage = HashMap::new();
        for (entity_type, indices) in &self.entity_map {
            entity_coverage.insert(entity_type.clone(), indices.len());
        }

        RegistryStats {
            recognizer_count: self.recognizers.len(),
            entity_coverage,
        }
    }
}

fn strictly_contains(outer: &RecognizerResult, inner: &RecognizerResult) -> bool {
    outer.contains(inner) && (outer.start < inner.start || outer.end > inner.end)
}

impl Default for RecognizerRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Statistics about a recognizer registry
#[derive(Debug, Clone)]
pub struct RegistryStats {
    /// Number of registered recognizers.
    pub recognizer_count: usize,
    /// Number of recognizers per entity type.
    pub entity_coverage: HashMap<EntityType, usize>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recognizers::pattern::PatternRecognizer;

    #[test]
    fn test_registry_add_recognizer() {
        let mut registry = RecognizerRegistry::new();
        let recognizer = Arc::new(PatternRecognizer::new());

        registry.add_recognizer(recognizer);

        assert_eq!(registry.recognizers().len(), 1);
    }

    #[test]
    fn test_registry_analyze() {
        let mut registry = RecognizerRegistry::new();
        let recognizer = Arc::new(PatternRecognizer::new());
        registry.add_recognizer(recognizer);

        let text = "Email: john@example.com, Phone: (555) 123-4567";
        let results = registry.analyze(text, "en").unwrap();

        assert!(results.len() >= 2);
    }

    #[test]
    fn test_registry_analyze_with_entities() {
        let mut registry = RecognizerRegistry::new();
        let recognizer = Arc::new(PatternRecognizer::new());
        registry.add_recognizer(recognizer);

        let text = "Email: john@example.com, Phone: (555) 123-4567";
        let results = registry
            .analyze_with_entities(text, "en", &[EntityType::EmailAddress])
            .unwrap();

        // Should only get email results
        assert!(results
            .iter()
            .all(|r| r.entity_type == EntityType::EmailAddress));
    }

    #[test]
    fn test_overlap_resolution() {
        let registry = RecognizerRegistry::new();

        // Create overlapping results with same entity type
        let mut results = vec![
            RecognizerResult::new(EntityType::Person, 0, 10, 0.8, "test1"),
            RecognizerResult::new(EntityType::Person, 5, 15, 0.9, "test2"),
        ];

        results.sort();
        let resolved = registry.resolve_overlaps(results);

        // Should keep only the higher combined score result
        // Both have same specificity (Person = 85), so higher confidence wins
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].score, 0.9);
    }

    #[test]
    fn supplemental_winners_only_replace_contained_primary_spans() {
        let registry = RecognizerRegistry::new();
        let hit = |start, end, score| {
            RecognizerResult::new(EntityType::PhoneNumber, start, end, score, "test")
        };
        let prior = hit(5, 10, 0.7);
        let second = hit(14, 16, 0.5);
        let full = hit(2, 11, 0.8);
        let other = hit(19, 26, 0.9);
        let result = registry.resolve_with_supplemental(
            vec![prior.clone(), second.clone()],
            vec![
                hit(5, 10, 1.0),
                hit(8, 17, 1.0),
                full.clone(),
                hit(12, 22, 0.5),
                other.clone(),
            ],
            &|_, _| true,
        );
        assert_eq!(result, [full.clone(), second, other]);
        let vetoed = registry.resolve_with_supplemental(
            vec![prior.clone()],
            vec![hit(5, 10, 1.0), hit(2, 11, 0.4), full],
            &|_, _| false,
        );
        assert_eq!(vetoed.as_slice(), std::slice::from_ref(&prior));
        assert_eq!(
            registry.resolve_with_supplemental(
                vec![prior.clone()],
                vec![RecognizerResult::new(EntityType::Url, 2, 11, 1.0, "test")],
                &|_, _| true,
            ),
            [prior],
        );
    }

    #[test]
    fn test_overlap_resolution_specificity() {
        let registry = RecognizerRegistry::new();

        // UK mobile (specificity 70) should win over generic phone (specificity 50)
        // even with slightly lower confidence
        let mut results = vec![
            RecognizerResult::new(EntityType::PhoneNumber, 0, 13, 0.75, "pattern"),
            RecognizerResult::new(EntityType::UkMobileNumber, 0, 13, 0.80, "pattern"),
        ];

        results.sort();
        let resolved = registry.resolve_overlaps(results);

        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].entity_type, EntityType::UkMobileNumber);
    }

    #[test]
    fn test_overlap_resolution_suppression() {
        let registry = RecognizerRegistry::new();

        // Generic phone should be suppressed by UK mobile at same location
        let mut results = vec![
            RecognizerResult::new(EntityType::PhoneNumber, 0, 13, 0.90, "pattern"),
            RecognizerResult::new(EntityType::UkMobileNumber, 0, 13, 0.80, "pattern"),
        ];

        results.sort();
        let resolved = registry.resolve_overlaps(results);

        // UK mobile wins due to suppression rule, even with lower confidence
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].entity_type, EntityType::UkMobileNumber);
    }

    #[test]
    fn test_recognizers_for_entity() {
        let mut registry = RecognizerRegistry::new();
        let recognizer = Arc::new(PatternRecognizer::new());
        registry.add_recognizer(recognizer);

        let recognizers = registry.recognizers_for_entity(&EntityType::EmailAddress);
        assert_eq!(recognizers.len(), 1);

        let recognizers = registry.recognizers_for_entity(&EntityType::Person);
        assert_eq!(recognizers.len(), 0); // Pattern recognizer doesn't support Person
    }

    #[test]
    fn test_registry_stats() {
        let mut registry = RecognizerRegistry::new();
        let recognizer = Arc::new(PatternRecognizer::new());
        registry.add_recognizer(recognizer);

        let stats = registry.stats();
        assert_eq!(stats.recognizer_count, 1);
        assert!(!stats.entity_coverage.is_empty());
    }
}
