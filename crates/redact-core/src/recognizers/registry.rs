// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

use super::{Recognizer, RecognizerResult};
use crate::types::EntityType;
use anyhow::{Context, Result};
use std::collections::{BTreeMap, HashMap};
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
        self.analyze_with_replacement_guard(text, language, &|_, _| true, true)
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
        preserve_coverage: bool,
    ) -> Result<Vec<RecognizerResult>> {
        self.analyze_with_replacement_guard_for(
            text,
            language,
            can_replace,
            preserve_coverage,
            &|_: &EntityType| true,
        )
    }

    /// Like [`Self::analyze_with_replacement_guard`], but skip a
    /// model-backed recognizer when `can_act` rejects every entity type it
    /// supports.
    ///
    /// `can_act` is only consulted for model-backed recognizers
    /// ([`Recognizer::is_model_backed`]): pattern recognizers always run, so
    /// detections that policy allows are still reported. A model-backed
    /// recognizer runs as soon as one of its entity types is accepted, so
    /// when in doubt it runs.
    ///
    /// # Errors
    /// Returns an error if a recognizer cannot analyze the text.
    pub(crate) fn analyze_with_replacement_guard_for(
        &self,
        text: &str,
        language: &str,
        can_replace: &impl Fn(&RecognizerResult, &RecognizerResult) -> bool,
        preserve_coverage: bool,
        can_act: &impl Fn(&EntityType) -> bool,
    ) -> Result<Vec<RecognizerResult>> {
        let mut all_results = Vec::new();
        let mut supplemental = Vec::new();
        let mut extensions = Vec::new();
        let mut fallback = Vec::new();

        for recognizer in &self.recognizers {
            // Skip recognizers that don't support the language
            if !recognizer.supports_language(language) {
                continue;
            }
            // Skip a model pass the caller has no use for.
            if recognizer.is_model_backed() && !recognizer.supported_entities().iter().any(can_act)
            {
                continue;
            }

            let (results, extra) = recognizer
                .analyze_with_supplemental(text, language)
                .with_context(|| {
                    format!("Failed to analyze with recognizer: {}", recognizer.name())
                })?;
            if preserve_coverage {
                fallback.extend(recognizer.analyze_uncovered(text, &results));
            }
            all_results.extend(results);
            if recognizer.supplemental_after_coverage() {
                extensions.extend(extra);
            } else {
                supplemental.extend(extra);
            }
        }

        let resolved = Self::resolve_with_supplemental(
            all_results,
            supplemental,
            can_replace,
            preserve_coverage,
        );
        if preserve_coverage {
            let extended = Self::extend_coverage(resolved, extensions, can_replace);
            Ok(Self::fill_fallback_gaps(extended, fallback))
        } else {
            Ok(resolved)
        }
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
        let mut extensions = Vec::new();
        let mut fallback = Vec::new();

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
            fallback.extend(
                recognizer
                    .analyze_uncovered(text, &results)
                    .into_iter()
                    .filter(|hit| entity_types.contains(&hit.entity_type)),
            );

            // Filter to only requested entity types
            let filtered: Vec<_> = results
                .into_iter()
                .filter(|r| entity_types.contains(&r.entity_type))
                .collect();

            all_results.extend(filtered);
            let supplements = extra
                .into_iter()
                .filter(|r| entity_types.contains(&r.entity_type));
            if recognizer.supplemental_after_coverage() {
                extensions.extend(supplements);
            } else {
                supplemental.extend(supplements);
            }
        }

        let allow = |_: &RecognizerResult, _: &RecognizerResult| true;
        let resolved = Self::resolve_with_supplemental(all_results, supplemental, &allow, true);
        let extended = Self::extend_coverage(resolved, extensions, &allow);
        Ok(Self::fill_fallback_gaps(extended, fallback))
    }

    fn extend_coverage(
        resolved: Vec<RecognizerResult>,
        extensions: Vec<RecognizerResult>,
        can_replace: &impl Fn(&RecognizerResult, &RecognizerResult) -> bool,
    ) -> Vec<RecognizerResult> {
        if extensions.is_empty() {
            return resolved;
        }
        Self::resolve_with_supplemental(
            resolved,
            extensions,
            &|previous, candidate| {
                previous.entity_type == candidate.entity_type
                    && previous.recognizer_name == candidate.recognizer_name
                    && can_replace(previous, candidate)
            },
            true,
        )
    }

    fn fill_fallback_gaps(
        resolved: Vec<RecognizerResult>,
        mut fallback: Vec<RecognizerResult>,
    ) -> Vec<RecognizerResult> {
        if fallback.is_empty() {
            return resolved;
        }
        fallback.sort();
        Self::fill_uncovered(resolved, &[], &fallback)
    }

    fn resolve_with_supplemental(
        mut all_results: Vec<RecognizerResult>,
        mut supplemental: Vec<RecognizerResult>,
        can_replace: &impl Fn(&RecognizerResult, &RecognizerResult) -> bool,
        preserve_coverage: bool,
    ) -> Vec<RecognizerResult> {
        all_results.sort();
        let mut resolved = Self::select_overlap_winners(&all_results);
        if !supplemental.is_empty() {
            supplemental.sort();
            let winners = Self::select_overlap_winners(supplemental.iter().filter(|candidate| {
                !resolved.iter().any(|primary| {
                    primary.overlaps_with(candidate)
                        && !(strictly_contains(candidate, primary)
                            && candidate.entity_type != EntityType::Url
                            && Self::prefers(primary, candidate)
                            && can_replace(primary, candidate))
                })
            }));
            resolved.retain(|primary| {
                !winners
                    .iter()
                    .any(|candidate| strictly_contains(candidate, primary))
            });
            resolved.extend(winners);
            resolved.sort();
        }
        if !preserve_coverage || resolved.len() == all_results.len() + supplemental.len() {
            return resolved;
        }

        Self::fill_uncovered(resolved, &all_results, &supplemental)
    }

    /// Preserve every winner unchanged, then prefer whole findings to fragments.
    fn fill_uncovered(
        winners: Vec<RecognizerResult>,
        primary: &[RecognizerResult],
        supplemental: &[RecognizerResult],
    ) -> Vec<RecognizerResult> {
        let findings = || primary.iter().chain(supplemental);
        let mut covered: BTreeMap<_, _> = winners.into_iter().map(|hit| (hit.start, hit)).collect();

        for hit in findings() {
            if covered
                .range(..hit.end)
                .next_back()
                .is_none_or(|(_, prior)| prior.end <= hit.start)
            {
                covered.insert(hit.start, hit.clone());
            }
        }

        let mut gaps = Vec::new();
        for hit in findings() {
            let mut start = hit.start;
            if let Some((_, prior)) = covered.range(..start).next_back() {
                start = start.max(prior.end);
            }
            if start >= hit.end {
                continue;
            }

            for (_, prior) in covered.range(start..hit.end) {
                if start < prior.start {
                    gaps.push((start, prior.start));
                }
                start = prior.end;
            }
            if start < hit.end {
                gaps.push((start, hit.end));
            }
            for (start, end) in gaps.drain(..) {
                let mut fragment = hit.clone();
                fragment.start = start;
                fragment.end = end;
                fragment.text = None;
                covered.insert(start, fragment);
            }
        }
        covered.into_values().collect()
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
    fn select_overlap_winners<'a>(
        results: impl IntoIterator<Item = &'a RecognizerResult>,
    ) -> Vec<RecognizerResult> {
        let mut resolved = Vec::new();
        let mut remaining = results.into_iter().peekable();
        while let Some(mut best) = remaining.next() {
            let mut end = best.end;
            while let Some(candidate) = remaining.next_if(|hit| hit.start < end) {
                end = end.max(candidate.end);
                if Self::prefers(best, candidate) {
                    best = candidate;
                }
            }
            resolved.push(best.clone());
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
        // Create overlapping results with same entity type
        let mut results = vec![
            RecognizerResult::new(EntityType::Person, 0, 10, 0.8, "test1"),
            RecognizerResult::new(EntityType::Person, 5, 15, 0.9, "test2"),
        ];

        results.sort();
        let resolved = RecognizerRegistry::select_overlap_winners(&results);

        // Should keep only the higher combined score result
        // Both have same specificity (Person = 85), so higher confidence wins
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].score, 0.9);
    }

    #[test]
    fn overlap_chain_preserves_both_values_and_the_winners_metadata() {
        let phone = RecognizerResult::new(EntityType::PhoneNumber, 0, 12, 0.9, "test");
        let bridge = RecognizerResult::new(EntityType::PhoneNumber, 8, 17, 0.6, "test");
        let ssn = RecognizerResult::new(EntityType::UsSsn, 13, 24, 1.0, "test");

        let resolved = RecognizerRegistry::resolve_with_supplemental(
            vec![phone.clone(), bridge, ssn.clone()],
            vec![],
            &|_, _| true,
            true,
        );

        assert_eq!(resolved.first(), Some(&phone));
        assert_eq!(resolved.last(), Some(&ssn));
        assert!(resolved.windows(2).all(|pair| pair[0].end == pair[1].start));
    }

    #[test]
    fn overlap_resolution_preserves_coverage_and_every_legacy_winner() {
        let spans = (0..5)
            .flat_map(|start| {
                (start + 1..=5).map(move |end| {
                    let kind = if end % 2 == 0 {
                        EntityType::PhoneNumber
                    } else {
                        EntityType::UkMobileNumber
                    };
                    RecognizerResult::new(kind, start, end, 0.9, "test")
                })
            })
            .collect::<Vec<_>>();

        for first in &spans {
            for second in &spans {
                for third in &spans {
                    let mut input = vec![first.clone(), second.clone(), third.clone()];
                    input.sort();
                    let winners = RecognizerRegistry::select_overlap_winners(&input);
                    let output = RecognizerRegistry::resolve_with_supplemental(
                        input.clone(),
                        vec![],
                        &|_, _| true,
                        true,
                    );
                    assert!(winners.iter().all(|winner| output.contains(winner)));
                    assert!(output.windows(2).all(|pair| pair[0].end <= pair[1].start));
                    for byte in 0..5 {
                        let covers = |hit: &RecognizerResult| (hit.start..hit.end).contains(&byte);
                        assert_eq!(input.iter().any(covers), output.iter().any(covers));
                    }
                }
            }
        }
    }

    #[test]
    fn supplemental_winners_only_replace_contained_primary_spans() {
        let hit = |start, end, score| {
            RecognizerResult::new(EntityType::PhoneNumber, start, end, score, "test")
        };
        let prior = hit(5, 10, 0.7);
        let second = hit(14, 16, 0.5);
        let full = hit(2, 11, 0.8);
        let other = hit(19, 26, 0.9);
        let result = RecognizerRegistry::resolve_with_supplemental(
            vec![prior.clone(), second.clone()],
            vec![
                hit(5, 10, 1.0),
                hit(8, 17, 1.0),
                full.clone(),
                hit(12, 22, 0.5),
                other.clone(),
            ],
            &|_, _| true,
            true,
        );
        assert_eq!(
            result,
            [
                full.clone(),
                hit(11, 14, 1.0),
                second,
                hit(16, 17, 1.0),
                hit(17, 19, 0.5),
                other
            ]
        );
        let vetoed = RecognizerRegistry::resolve_with_supplemental(
            vec![prior.clone()],
            vec![hit(5, 10, 1.0), hit(2, 11, 0.4), full.clone()],
            &|_, _| false,
            true,
        );
        assert_eq!(vetoed, [hit(2, 5, 0.8), prior.clone(), hit(10, 11, 0.8)]);
        let cut_winners = RecognizerRegistry::resolve_with_supplemental(
            vec![prior.clone()],
            vec![hit(5, 10, 1.0), hit(2, 11, 0.4), full],
            &|_, _| false,
            false,
        );
        assert_eq!(cut_winners.as_slice(), std::slice::from_ref(&prior));
        let url = |start, end| RecognizerResult::new(EntityType::Url, start, end, 1.0, "test");
        assert_eq!(
            RecognizerRegistry::resolve_with_supplemental(
                vec![prior.clone()],
                vec![url(2, 11)],
                &|_, _| true,
                true,
            ),
            [url(2, 5), prior, url(10, 11)],
        );
    }

    #[test]
    fn test_overlap_resolution_specificity() {
        // UK mobile (specificity 70) should win over generic phone (specificity 50)
        // even with slightly lower confidence
        let mut results = vec![
            RecognizerResult::new(EntityType::PhoneNumber, 0, 13, 0.75, "pattern"),
            RecognizerResult::new(EntityType::UkMobileNumber, 0, 13, 0.80, "pattern"),
        ];

        results.sort();
        let resolved = RecognizerRegistry::select_overlap_winners(&results);

        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].entity_type, EntityType::UkMobileNumber);
    }

    #[test]
    fn test_overlap_resolution_suppression() {
        // Generic phone should be suppressed by UK mobile at same location
        let mut results = vec![
            RecognizerResult::new(EntityType::PhoneNumber, 0, 13, 0.90, "pattern"),
            RecognizerResult::new(EntityType::UkMobileNumber, 0, 13, 0.80, "pattern"),
        ];

        results.sort();
        let resolved = RecognizerRegistry::select_overlap_winners(&results);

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
