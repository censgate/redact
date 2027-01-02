// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! Policy-driven redaction of text and OpenAI payloads.
//!
//! Detection comes from `redact-core`; the action taken for each detection
//! comes from the active [`Profile`]. A single pass over the detected spans
//! applies the per-entity action, so one payload can mask a card number,
//! tokenize a name, and refuse an API key at the same time.

pub mod json;
pub mod token;

use std::collections::BTreeMap;

use redact_core::anonymizers::apply_anonymization;
use redact_core::{AnalyzerEngine, EntityType, RecognizerResult};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::config::TraceLevel;
use crate::policy::{EntityAction, MaskOptions, Profile};
use crate::telemetry::spans;
use token::{TokenError, TokenSession};

/// Run engine analyze off the multi-thread tokio worker.
///
/// `block_in_place` parks the current worker in blocking mode; Tokio may
/// spawn a replacement worker. It is not the `spawn_blocking` thread pool.
/// Current-thread tests and non-tokio callers stay in-place.
fn analyze_off_async_worker<T>(
    analyze: impl FnOnce() -> anyhow::Result<T>,
) -> Result<T, RedactError> {
    let run = || {
        // The panic payload can quote request text, so it is never propagated.
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(analyze)) {
            Ok(result) => result.map_err(|e| RedactError::Detection(e.to_string())),
            Err(_) => Err(RedactError::Detection("recognizer panicked".to_string())),
        }
    };
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(run)
        }
        _ => run(),
    }
}

/// Redaction failures.
#[derive(Debug, thiserror::Error)]
pub enum RedactError {
    /// Detection failed inside the engine.
    #[error("detection failed: {0}")]
    Detection(String),

    /// A reversible token could not be minted.
    #[error(transparent)]
    Token(#[from] TokenError),

    /// The profile requires tokenization but no token map is configured.
    #[error("policy requires tokenization but no token map backend is available")]
    TokenizationUnavailable,
}

/// What a redaction pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RedactionOutcome {
    /// Number of spans rewritten.
    pub redactions_applied: usize,
    /// Rewrites per entity type.
    pub entity_counts: BTreeMap<String, usize>,
    /// Rewrites per action.
    pub action_counts: BTreeMap<String, usize>,
    /// Rewrites per entity type and action, so a payload that masks one value
    /// and tokenizes another is attributed exactly.
    pub entity_action_counts: BTreeMap<String, BTreeMap<String, usize>>,
    /// Entity types that triggered a block.
    pub blocked_entities: Vec<String>,
    /// Reversible tokens minted.
    pub tokens_issued: usize,
    /// Detections left untouched because policy allowed them.
    pub allowed: usize,
}

impl RedactionOutcome {
    /// Whether policy refused the payload.
    pub fn is_blocked(&self) -> bool {
        !self.blocked_entities.is_empty()
    }

    /// Entity types that were rewritten, in stable order.
    pub fn entity_types(&self) -> Vec<String> {
        self.entity_counts.keys().cloned().collect()
    }

    /// Fold another outcome into this one.
    pub fn merge(&mut self, other: &RedactionOutcome) {
        self.redactions_applied += other.redactions_applied;
        self.tokens_issued += other.tokens_issued;
        self.allowed += other.allowed;
        for (key, count) in &other.entity_counts {
            *self.entity_counts.entry(key.clone()).or_insert(0) += count;
        }
        for (key, count) in &other.action_counts {
            *self.action_counts.entry(key.clone()).or_insert(0) += count;
        }
        for (entity, actions) in &other.entity_action_counts {
            let target = self.entity_action_counts.entry(entity.clone()).or_default();
            for (action, count) in actions {
                *target.entry(action.clone()).or_insert(0) += count;
            }
        }
        for entity in &other.blocked_entities {
            if !self.blocked_entities.contains(entity) {
                self.blocked_entities.push(entity.clone());
            }
        }
    }

    fn record(&mut self, entity_type: &EntityType, action: EntityAction) {
        match action {
            EntityAction::Allow => self.allowed += 1,
            EntityAction::Block => {
                let label = entity_type.as_str().to_string();
                if !self.blocked_entities.contains(&label) {
                    self.blocked_entities.push(label);
                }
                *self
                    .action_counts
                    .entry(action.as_str().to_string())
                    .or_insert(0) += 1;
            }
            _ => {
                self.redactions_applied += 1;
                *self
                    .entity_counts
                    .entry(entity_type.as_str().to_string())
                    .or_insert(0) += 1;
                *self
                    .action_counts
                    .entry(action.as_str().to_string())
                    .or_insert(0) += 1;
                *self
                    .entity_action_counts
                    .entry(entity_type.as_str().to_string())
                    .or_default()
                    .entry(action.as_str().to_string())
                    .or_insert(0) += 1;
                if action == EntityAction::Tokenize {
                    self.tokens_issued += 1;
                }
            }
        }
    }
}

/// Everything a redaction pass needs, carried across a whole payload so token
/// numbering and counters stay consistent between fields.
pub struct RedactionContext<'a> {
    engine: &'a AnalyzerEngine,
    profile: &'a Profile,
    session: Option<&'a mut TokenSession>,
    tokenize_as_replace: bool,
    replace_blocked_text: bool,
    /// When set, emit detect/policy child spans (standalone `/v1/redact`).
    trace_level: Option<TraceLevel>,
    /// Accumulated result across every field touched by this context.
    pub outcome: RedactionOutcome,
}

impl<'a> RedactionContext<'a> {
    /// Create a context without tokenization support.
    ///
    /// A profile that asks to tokenize will fail here rather than quietly
    /// forwarding the value. Use [`RedactionContext::with_session`] to mint
    /// tokens or [`RedactionContext::for_response`] on the way back.
    pub fn new(engine: &'a AnalyzerEngine, profile: &'a Profile) -> Self {
        Self {
            engine,
            profile,
            session: None,
            tokenize_as_replace: false,
            replace_blocked_text: false,
            trace_level: None,
            outcome: RedactionOutcome::default(),
        }
    }

    /// Create a context for redacting a model answer.
    ///
    /// A reversible token has no meaning on the response path: nothing
    /// downstream can restore it, so the caller would receive a placeholder
    /// for a value the model produced. Tokenize rules therefore act as
    /// replace here, which removes the value just the same.
    pub fn for_response(engine: &'a AnalyzerEngine, profile: &'a Profile) -> Self {
        Self {
            engine,
            profile,
            session: None,
            tokenize_as_replace: true,
            replace_blocked_text: false,
            trace_level: None,
            outcome: RedactionOutcome::default(),
        }
    }

    pub(crate) fn for_incremental_response(
        engine: &'a AnalyzerEngine,
        profile: &'a Profile,
    ) -> Self {
        Self {
            replace_blocked_text: true,
            ..Self::for_response(engine, profile)
        }
    }

    /// Create a context that can mint reversible tokens.
    pub fn with_session(
        engine: &'a AnalyzerEngine,
        profile: &'a Profile,
        session: &'a mut TokenSession,
    ) -> Self {
        Self {
            engine,
            profile,
            session: Some(session),
            tokenize_as_replace: false,
            replace_blocked_text: false,
            trace_level: None,
            outcome: RedactionOutcome::default(),
        }
    }

    /// Enable detect/policy child spans for this pass.
    pub fn with_trace_level(mut self, level: TraceLevel) -> Self {
        self.trace_level = Some(level);
        self
    }

    /// The profile driving this pass.
    pub fn profile(&self) -> &Profile {
        self.profile
    }

    /// Whether tokenization is available in this context.
    pub fn can_tokenize(&self) -> bool {
        self.session.is_some()
    }

    /// Detect and rewrite a single string according to policy.
    pub fn redact(&mut self, text: &str) -> Result<String, RedactError> {
        if text.trim().is_empty() {
            return Ok(text.to_string());
        }

        let level = self.trace_level.unwrap_or(TraceLevel::Off);
        let detect = spans::detect(level, text.len());
        let analysis = {
            let _enter = detect.as_ref().map(|s| s.enter());
            redact_core::with_operation_spans(level.records_operations(), || {
                analyze_off_async_worker(|| {
                    self.engine.analyze_with_replacement_guard_for(
                        text,
                        None,
                        &|original, candidate| {
                            self.profile.preserves_redaction(original, candidate)
                        },
                        &|entity_type| self.profile.can_act_on(entity_type),
                    )
                })
            })
        };
        let analysis = match analysis {
            Ok(a) => {
                if let Some(span) = &detect {
                    spans::finish_detect(span, a.detected_entities.len(), level, None);
                }
                a
            }
            Err(err) => {
                if let Some(span) = &detect {
                    spans::finish_detect(span, 0, level, Some("detect_error"));
                }
                return Err(err);
            }
        };
        if analysis.detected_entities.is_empty() {
            return Ok(text.to_string());
        }

        let policy = spans::policy_evaluate(level, &self.profile.name);
        let _policy_enter = policy.as_ref().map(|s| s.enter());

        // Decide every span first: tokenization needs fallible work that
        // `apply_anonymization` cannot perform inside its closure.
        let mut decisions: Vec<(RecognizerResult, EntityAction, Option<String>)> =
            Vec::with_capacity(analysis.detected_entities.len());
        for entity in analysis.detected_entities {
            let mut action = self.profile.decide(&entity.entity_type, entity.score);
            if action == EntityAction::Tokenize && self.tokenize_as_replace {
                action = EntityAction::Replace;
            }
            self.outcome.record(&entity.entity_type, action);

            let replacement = match action {
                EntityAction::Tokenize => {
                    let original = slice(text, &entity);
                    match self.session.as_deref_mut() {
                        Some(session) => {
                            let without_leading = original.trim_start();
                            let value = without_leading.trim_end();
                            if value.is_empty() {
                                Some(original.to_owned())
                            } else {
                                let token = session.token_for(&entity.entity_type, value)?;
                                let leading = &original[..original.len() - without_leading.len()];
                                let trailing = &without_leading[value.len()..];
                                Some(if leading.is_empty() && trailing.is_empty() {
                                    token
                                } else {
                                    format!("{leading}{token}{trailing}")
                                })
                            }
                        }
                        None => {
                            if let Some(span) = &policy {
                                spans::finish_policy_evaluate(
                                    span,
                                    "error",
                                    Some("tokenization_unavailable"),
                                );
                            }
                            return Err(RedactError::TokenizationUnavailable);
                        }
                    }
                }
                _ => None,
            };
            decisions.push((entity, action, replacement));
        }

        if self.outcome.is_blocked() {
            if let Some(span) = &policy {
                spans::finish_policy_evaluate(span, "block", None);
            }
            return Ok(if self.replace_blocked_text {
                "[REDACTION_BLOCKED]".to_string()
            } else {
                text.to_string()
            });
        }

        let rewrites: Vec<RecognizerResult> = decisions
            .iter()
            .filter(|(_, action, _)| action.rewrites())
            .map(|(entity, _, _)| entity.clone())
            .collect();
        if rewrites.is_empty() {
            if let Some(span) = &policy {
                spans::finish_policy_evaluate(span, "allow", None);
            }
            return Ok(text.to_string());
        }

        let profile = self.profile;
        let lookup: BTreeMap<(usize, usize), (EntityAction, Option<String>)> = decisions
            .into_iter()
            .map(|(entity, action, replacement)| {
                ((entity.start, entity.end), (action, replacement))
            })
            .collect();

        let redacted = apply_anonymization(text, &rewrites, |entity, original| {
            match lookup.get(&(entity.start, entity.end)) {
                Some((EntityAction::Tokenize, Some(token))) => token.clone(),
                Some((EntityAction::Mask, _)) => mask_value(original, &profile.mask),
                Some((EntityAction::Hash, _)) => hash_value(original, profile.hash.salt.as_deref()),
                Some((EntityAction::Replace, _)) => profile
                    .replacement_for(&entity.entity_type)
                    .map(str::to_string)
                    .unwrap_or_else(|| entity.entity_type.default_replacement()),
                _ => original.to_string(),
            }
        });

        if let Some(span) = &policy {
            spans::finish_policy_evaluate(span, "allow", None);
        }
        Ok(redacted)
    }

    /// Redact the part of `text` that is safe to emit while a stream is still open.
    ///
    /// Returns the redacted prefix plus the tail that must be retained. The cut
    /// point starts at `text.len() - holdback` and moves back if it falls inside
    /// a ranked detection. Use buffered mode when detections or their context
    /// can cross the incremental boundary.
    pub fn redact_prefix(
        &mut self,
        text: &str,
        holdback: usize,
    ) -> Result<(String, String), RedactError> {
        let cut = analyze_off_async_worker(|| {
            self.engine.stream_prefix_len_for(
                text,
                holdback,
                &|original, candidate| self.profile.preserves_redaction(original, candidate),
                &|entity_type| self.profile.can_act_on(entity_type),
            )
        })?;
        if cut == 0 {
            return Ok((String::new(), text.to_string()));
        }

        let head = self.redact(&text[..cut])?;
        Ok((head, text[cut..].to_string()))
    }

    /// Consume the context and return what it did.
    pub fn finish(self) -> RedactionOutcome {
        self.outcome
    }
}

fn slice<'t>(text: &'t str, entity: &RecognizerResult) -> &'t str {
    let end = entity.end.min(text.len());
    if entity.start >= end || !text.is_char_boundary(entity.start) || !text.is_char_boundary(end) {
        return "";
    }
    &text[entity.start..end]
}

/// Mask a value, mirroring the semantics of the core mask anonymizer.
pub fn mask_value(original: &str, options: &MaskOptions) -> String {
    if options.preserve_format {
        return original
            .chars()
            .map(|c| {
                if c.is_alphanumeric() {
                    options.mask_char
                } else {
                    c
                }
            })
            .collect();
    }

    let chars: Vec<char> = original.chars().collect();
    let len = chars.len();
    if options.start_chars + options.end_chars >= len {
        return original.to_string();
    }

    let mut masked = String::with_capacity(len);
    masked.extend(chars.iter().take(options.start_chars));
    masked.extend(std::iter::repeat_n(
        options.mask_char,
        len - options.start_chars - options.end_chars,
    ));
    masked.extend(chars.iter().skip(len - options.end_chars));
    masked
}

/// Hash a value with an optional salt, returning a short stable digest.
pub fn hash_value(original: &str, salt: Option<&str>) -> String {
    let mut hasher = Sha256::new();
    if let Some(salt) = salt {
        hasher.update(salt.as_bytes());
    }
    hasher.update(original.as_bytes());
    let digest = hasher.finalize();
    let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("[HASH:{hex}]")
}

/// SHA-256 digest of a payload, used for audit correlation without content.
pub fn content_digest(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{EntityRule, PolicySet};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use token::Dek;

    fn engine() -> AnalyzerEngine {
        AnalyzerEngine::new()
    }

    fn engine_with_pii_packs() -> AnalyzerEngine {
        let mut engine = engine();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../patterns");
        let (pack, report) =
            crate::packs::load_packs(&[root.join("compliance"), root.join("pii")]).unwrap();
        assert!(report.errors.is_empty());
        engine
            .recognizer_registry_mut()
            .add_recognizer(Arc::new(pack.unwrap()));
        engine
    }

    fn profile_with(default_action: EntityAction) -> Profile {
        Profile {
            default_action,
            min_confidence: 0.4,
            ..Profile::default()
        }
    }

    #[test]
    fn replace_uses_entity_labels() {
        let engine = engine();
        let profile = profile_with(EntityAction::Replace);
        let mut ctx = RedactionContext::new(&engine, &profile);
        let out = ctx.redact("Reach me at alice@example.com").unwrap();
        assert_eq!(out, "Reach me at [EMAIL_ADDRESS]");
        assert_eq!(ctx.outcome.redactions_applied, 1);
        assert_eq!(ctx.outcome.entity_types(), vec!["EMAIL_ADDRESS"]);
    }

    #[test]
    fn default_policy_keeps_protection_inside_an_allowed_link() {
        let engine = engine();
        let profile = PolicySet::default().profile(None).unwrap();
        for value in ["123-45-6789", "4111111111111111", "test@example.invalid"] {
            let mut ctx = RedactionContext::new(&engine, &profile);
            let text = format!("参照https://example.invalid/p/{value}/x");
            assert!(!ctx.redact(&text).unwrap().contains(value));
        }
        let mut ctx = RedactionContext::new(&engine, &profile);
        let fake_key = format!("ghp_{}", "aB7".repeat(12));
        let text = format!("参照https://example.invalid/p/{fake_key}/x");
        ctx.redact(&text).unwrap();
        assert!(ctx.outcome.is_blocked());
    }

    #[test]
    fn default_policy_keeps_pack_protection_and_redacts_one_sided_values() {
        let engine = engine_with_pii_packs();
        let profile = PolicySet::default().profile(None).unwrap();
        for (text, forbidden) in [
            ("電話は202-555-0124。", "202-"),
            ("SSNは123-45-6789。", "123-"),
            ("参照01234567-1234-4567-89ab-0123456789ab", "1234-4567"),
        ] {
            let mut ctx = RedactionContext::new(&engine, &profile);
            assert!(!ctx.redact(text).unwrap().contains(forbidden));
        }
    }

    #[test]
    fn overlapping_number_pairs_are_redacted() {
        check_overlapping_number_pairs(|engine, profile, text| {
            RedactionContext::for_response(engine, profile)
                .redact(text)
                .unwrap()
        });
    }

    #[test]
    fn unicode_adjacent_numbers_keep_coverage_across_a_pack_overlap() {
        let engine = engine_with_pii_packs();
        let profile = PolicySet::default().profile(None).unwrap();
        let text = "電話は202-555-0124\n123-45-6789です。";
        let mut buffered = RedactionContext::for_response(&engine, &profile);
        let mut incremental = RedactionContext::for_incremental_response(&engine, &profile);
        let (head, tail) = incremental.redact_prefix(text, "です。".len()).unwrap();
        assert!(!head.is_empty());
        assert!(!tail.is_empty());
        for output in [
            buffered.redact(text).unwrap(),
            head + &incremental.redact(&tail).unwrap(),
        ] {
            assert!(output.starts_with("電話は"));
            assert!(output.ends_with("です。"));
            assert!(
                !output.bytes().any(|byte| byte.is_ascii_digit()),
                "{output}"
            );
        }
    }

    #[test]
    fn adjacent_card_fallback_does_not_weaken_existing_protection() {
        let engine = engine_with_pii_packs();
        let mut profile = (*PolicySet::default().default_profile()).clone();
        profile.mask.preserve_format = false;
        profile.mask.end_chars = 4;
        let text = "参照202-555-0124 4111 1111 1111 1111です。";
        let output = RedactionContext::for_response(&engine, &profile)
            .redact(text)
            .unwrap();
        assert!(
            !output.bytes().any(|byte| byte.is_ascii_digit()),
            "{output}"
        );
    }

    #[test]
    fn overlapping_number_pairs_are_redacted_in_stream_prefix_and_tail() {
        check_overlapping_number_pairs(|engine, profile, text| {
            let pending = format!("{text} Done.");
            for cut in ["Ref: ".len(), text.len()] {
                let mut ctx = RedactionContext::for_incremental_response(engine, profile);
                let (head, tail) = ctx.redact_prefix(&pending, pending.len() - cut).unwrap();
                let output = head + &ctx.redact(&tail).unwrap();
                assert!(
                    !output.bytes().any(|byte| byte.is_ascii_digit()),
                    "digits left at stream cut {cut}: {output}"
                );
            }
            RedactionContext::for_response(engine, profile)
                .redact(text)
                .unwrap()
        });
    }

    #[test]
    fn incremental_overlap_keeps_previous_partial_mask_protection() {
        let engine = engine_with_pii_packs();
        let mut profile = (*PolicySet::default().default_profile()).clone();
        profile.mask.preserve_format = false;
        profile.mask.end_chars = 4;
        let text = "Ref: 202-555-0124\n4111 1111 1111 1111.";
        let mut pending = String::new();
        let mut output = String::new();
        for chunk in text.as_bytes().chunks(7) {
            pending.push_str(std::str::from_utf8(chunk).unwrap());
            let mut ctx = RedactionContext::for_incremental_response(&engine, &profile);
            let (head, tail) = ctx.redact_prefix(&pending, 16).unwrap();
            output.push_str(&head);
            pending = tail;
        }
        let mut ctx = RedactionContext::for_incremental_response(&engine, &profile);
        output.push_str(&ctx.redact(&pending).unwrap());
        assert!(!output.contains('1'), "digits exposed: {output}");
    }

    #[test]
    fn incremental_overlap_block_never_emits_the_original_text() {
        let engine = engine_with_pii_packs();
        let mut profile = (*PolicySet::default().default_profile()).clone();
        profile.entities.insert(
            "PHONE_NUMBER".to_string(),
            EntityRule::new(EntityAction::Block),
        );
        let text = "Ref: 202-555-0124 123-45-6789.";
        let pending = format!("{text} Done.");
        let mut ctx = RedactionContext::for_incremental_response(&engine, &profile);
        let (head, tail) = ctx.redact_prefix(&pending, " Done.".len()).unwrap();
        assert_eq!(head, "[REDACTION_BLOCKED]");
        assert_eq!(tail, " Done.");
        assert!(ctx.finish().is_blocked());
        let mut ctx = RedactionContext::for_incremental_response(&engine, &profile);
        assert_eq!(ctx.redact(text).unwrap(), "[REDACTION_BLOCKED]");
    }

    fn check_overlapping_number_pairs(redact: impl Fn(&AnalyzerEngine, &Profile, &str) -> String) {
        let profile = PolicySet::default().profile(None).unwrap();
        let values = ["202-555-0124", "123-45-6789", "07700 900123"];
        for (with_packs, engine) in [(false, engine()), (true, engine_with_pii_packs())] {
            for (index, left) in values.iter().enumerate() {
                for right in values.iter().skip(index + 1) {
                    for (first, second) in [(left, right), (right, left)] {
                        let text = format!("Ref: {first} {second}.");
                        let output = redact(&engine, &profile, &text);
                        assert!(
                            !output.bytes().any(|byte| byte.is_ascii_digit()),
                            "digits left (packs={with_packs}): {text} -> {output}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn allow_leaves_content_untouched() {
        let engine = engine();
        let profile = profile_with(EntityAction::Allow);
        let mut ctx = RedactionContext::new(&engine, &profile);
        let text = "Reach me at alice@example.com";
        assert_eq!(ctx.redact(text).unwrap(), text);
        assert_eq!(ctx.outcome.redactions_applied, 0);
        assert_eq!(ctx.outcome.allowed, 1);
    }

    #[test]
    fn block_is_reported_without_rewriting() {
        let engine = engine();
        let profile = profile_with(EntityAction::Block);
        let mut ctx = RedactionContext::new(&engine, &profile);
        let text = "Reach me at alice@example.com";
        assert_eq!(ctx.redact(text).unwrap(), text);
        assert!(ctx.outcome.is_blocked());
        assert_eq!(ctx.outcome.blocked_entities, vec!["EMAIL_ADDRESS"]);
    }

    #[test]
    fn mixed_actions_apply_within_one_string() {
        let engine = engine();
        let mut entities = BTreeMap::new();
        entities.insert(
            "EMAIL_ADDRESS".to_string(),
            EntityRule::new(EntityAction::Mask),
        );
        let profile = Profile {
            default_action: EntityAction::Replace,
            min_confidence: 0.4,
            entities,
            mask: MaskOptions {
                mask_char: '*',
                preserve_format: true,
                ..MaskOptions::default()
            },
            ..Profile::default()
        };
        let mut ctx = RedactionContext::new(&engine, &profile);
        let out = ctx
            .redact("mail alice@example.com or call 555-867-5309")
            .unwrap();
        assert!(out.contains("*****@*******.***"), "got {out}");
        assert!(out.contains("[PHONE_NUMBER]"), "got {out}");
    }

    #[test]
    fn hash_action_is_stable_and_salted() {
        let unsalted = hash_value("alice@example.com", None);
        let salted = hash_value("alice@example.com", Some("pepper"));
        assert_eq!(unsalted, hash_value("alice@example.com", None));
        assert_ne!(unsalted, salted);
        assert!(salted.starts_with("[HASH:"));
    }

    #[test]
    fn tokenize_mints_reversible_placeholders() {
        let engine = engine();
        let profile = profile_with(EntityAction::Tokenize);
        let dek = Arc::new(Dek::generate().unwrap());
        let mut session = TokenSession::new("s", "t", dek.clone());
        let mut ctx = RedactionContext::with_session(&engine, &profile, &mut session);
        let out = ctx.redact("Email alice@example.com now").unwrap();
        assert_eq!(out, "Email [EMAIL_ADDRESS_1] now");
        let outcome = ctx.finish();
        assert_eq!(outcome.tokens_issued, 1);

        let mapping = &session.new_mappings()[0];
        assert_eq!(
            dek.open(&mapping.sealed_value).unwrap(),
            "alice@example.com"
        );
    }

    #[test]
    fn tokenize_restores_spacing_around_a_reused_surname() {
        use redact_core::recognizers::Recognizer;

        #[derive(Debug)]
        struct OverlappingName;

        impl Recognizer for OverlappingName {
            fn name(&self) -> &str {
                "synthetic_name"
            }

            fn supported_entities(&self) -> &[EntityType] {
                &[EntityType::Person]
            }

            fn analyze(&self, text: &str, _: &str) -> anyhow::Result<Vec<RecognizerResult>> {
                Ok(["Zynvar now", "Veyluma"]
                    .into_iter()
                    .zip(["Zynvar", "Veyluma"])
                    .map(|(marker, name)| {
                        let start = text.find(marker).unwrap();
                        RecognizerResult::new(
                            EntityType::Person,
                            start,
                            start + name.len(),
                            0.9,
                            self.name(),
                        )
                    })
                    .collect())
            }

            fn analyze_with_supplemental(
                &self,
                text: &str,
                language: &str,
            ) -> anyhow::Result<(Vec<RecognizerResult>, Vec<RecognizerResult>)> {
                let primary = self.analyze(text, language)?;
                let mut longer = primary[1].clone();
                longer.end = text.find('@').unwrap();
                Ok((primary, vec![longer]))
            }

            fn supplemental_after_coverage(&self) -> bool {
                true
            }
        }

        let mut engine = engine();
        engine
            .recognizer_registry_mut()
            .add_recognizer(Arc::new(OverlappingName));
        let profile = profile_with(EntityAction::Tokenize);
        let dek = Arc::new(Dek::generate().unwrap());
        let standalone = "ask Zynvar now";
        let with_email = "My name is Veyluma\u{2003}Zynvar \tzynvar@example.invalid";
        for input in [
            format!("{standalone}. {with_email}"),
            format!("{with_email}. {standalone}"),
        ] {
            let mut session = TokenSession::new("", "", dek.clone());
            let redacted = RedactionContext::with_session(&engine, &profile, &mut session)
                .redact(&input)
                .unwrap();
            assert!(!redacted.contains("Zynvar"));
            assert!(!redacted.contains("example.invalid"));
            let lookup = session
                .new_mappings()
                .iter()
                .map(|mapping| {
                    (
                        mapping.token.clone(),
                        dek.open(&mapping.sealed_value).unwrap(),
                    )
                })
                .collect();
            let (restored, outcome) = token::restore_text(&redacted, &lookup);
            assert_eq!(outcome.restored, 4);
            assert_eq!(lookup.len(), 3);
            assert_eq!(restored, input);
        }
    }

    #[test]
    fn response_mode_replaces_instead_of_tokenizing() {
        let engine = engine();
        let profile = profile_with(EntityAction::Tokenize);
        let mut ctx = RedactionContext::for_response(&engine, &profile);
        let out = ctx.redact("model wrote alice@example.com").unwrap();
        assert_eq!(out, "model wrote [EMAIL_ADDRESS]");
        let outcome = ctx.finish();
        assert_eq!(outcome.tokens_issued, 0);
        assert_eq!(outcome.action_counts["replace"], 1);
    }

    #[test]
    fn tokenize_without_a_session_is_an_error() {
        let engine = engine();
        let profile = profile_with(EntityAction::Tokenize);
        let mut ctx = RedactionContext::new(&engine, &profile);
        let err = ctx.redact("Email alice@example.com").unwrap_err();
        assert!(matches!(err, RedactError::TokenizationUnavailable));
    }

    #[test]
    fn bundled_default_policy_blocks_credentials() {
        let engine = engine();
        let policy = PolicySet::default();
        let profile = policy.default_profile();
        let mut ctx = RedactionContext::new(&engine, &profile);
        // Assemble at run time to avoid a contiguous secret-shaped literal in source.
        let aws_key = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        ctx.redact(&format!("key {aws_key} here")).unwrap();
        assert!(ctx.outcome.is_blocked());
        assert!(ctx
            .outcome
            .blocked_entities
            .iter()
            .any(|name| name == "AWS_ACCESS_KEY"));
    }

    #[test]
    fn clean_text_is_returned_unchanged() {
        let engine = engine();
        let profile = profile_with(EntityAction::Replace);
        let mut ctx = RedactionContext::new(&engine, &profile);
        assert_eq!(ctx.redact("nothing to see").unwrap(), "nothing to see");
        assert_eq!(ctx.redact("").unwrap(), "");
        assert_eq!(ctx.outcome.redactions_applied, 0);
    }

    #[test]
    fn outcomes_merge_across_fields() {
        let mut first = RedactionOutcome::default();
        first.record(&EntityType::EmailAddress, EntityAction::Replace);
        let mut second = RedactionOutcome::default();
        second.record(&EntityType::EmailAddress, EntityAction::Replace);
        second.record(&EntityType::UsSsn, EntityAction::Mask);
        first.merge(&second);
        assert_eq!(first.redactions_applied, 3);
        assert_eq!(first.entity_counts["EMAIL_ADDRESS"], 2);
        assert_eq!(first.entity_counts["US_SSN"], 1);
    }

    #[test]
    fn mask_options_control_visible_characters() {
        let options = MaskOptions {
            mask_char: '#',
            start_chars: 2,
            end_chars: 2,
            preserve_format: false,
        };
        assert_eq!(mask_value("1234567890", &options), "12######90");
        assert_eq!(mask_value("abc", &options), "abc", "too short to mask");
    }

    /// A stand-in for the ONNX NER pass: counts every call and reports the
    /// name, the city, and (optionally) an ORGANIZATION span that overlaps
    /// the email address a pattern recognizer also finds.
    #[derive(Debug)]
    struct CountingNer {
        calls: Arc<AtomicUsize>,
        overlap_email: bool,
    }

    impl CountingNer {
        fn install(engine: &mut AnalyzerEngine, overlap_email: bool) -> Arc<AtomicUsize> {
            let calls = Arc::new(AtomicUsize::new(0));
            engine
                .recognizer_registry_mut()
                .add_recognizer(Arc::new(Self {
                    calls: calls.clone(),
                    overlap_email,
                }));
            calls
        }
    }

    impl redact_core::recognizers::Recognizer for CountingNer {
        fn name(&self) -> &str {
            "counting_ner"
        }

        fn is_model_backed(&self) -> bool {
            true
        }

        fn supported_entities(&self) -> &[EntityType] {
            &[
                EntityType::Person,
                EntityType::Location,
                EntityType::Organization,
            ]
        }

        fn analyze(&self, text: &str, _: &str) -> anyhow::Result<Vec<RecognizerResult>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut found = Vec::new();
            for (marker, entity) in [
                ("Ada Lovelace", EntityType::Person),
                ("Paris", EntityType::Location),
            ] {
                if let Some(start) = text.find(marker) {
                    found.push(RecognizerResult::new(
                        entity,
                        start,
                        start + marker.len(),
                        0.9,
                        self.name(),
                    ));
                }
            }
            if self.overlap_email {
                if let Some(start) = text.find("ada@example.com") {
                    found.push(RecognizerResult::new(
                        EntityType::Organization,
                        start,
                        start + "ada@example.com".len(),
                        0.9,
                        self.name(),
                    ));
                }
            }
            Ok(found)
        }
    }

    fn policy_profile(
        default_action: EntityAction,
        rules: impl IntoIterator<Item = (&'static str, EntityAction)>,
    ) -> Profile {
        let mut entities = BTreeMap::new();
        for (name, action) in rules {
            entities.insert(name.to_string(), EntityRule::new(action));
        }
        Profile {
            default_action,
            min_confidence: 0.4,
            entities,
            ..Profile::default()
        }
    }

    #[test]
    fn ner_is_skipped_when_the_profile_allows_every_entity_type_it_emits() {
        let mut engine = engine();
        let calls = CountingNer::install(&mut engine, false);
        let profile = policy_profile(
            EntityAction::Allow,
            [("EMAIL_ADDRESS", EntityAction::Replace)],
        );
        let text = "Ada Lovelace wrote to ada@example.com from Paris";

        let mut ctx = RedactionContext::new(&engine, &profile);
        let out = ctx.redact(text).unwrap();
        assert_eq!(out, "Ada Lovelace wrote to [EMAIL_ADDRESS] from Paris");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "NER ran although the profile allows every entity type it emits"
        );
        assert_eq!(ctx.outcome.redactions_applied, 1);

        // The streaming cut point takes the same decision.
        let mut ctx = RedactionContext::for_incremental_response(&engine, &profile);
        let (head, tail) = ctx.redact_prefix(text, 0).unwrap();
        let out = head + &ctx.redact(&tail).unwrap();
        assert_eq!(out, "Ada Lovelace wrote to [EMAIL_ADDRESS] from Paris");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "the incremental cut point ran NER"
        );
    }

    #[test]
    fn ner_runs_when_a_rule_acts_on_a_ner_entity() {
        let mut engine = engine();
        let calls = CountingNer::install(&mut engine, false);
        let profile = policy_profile(EntityAction::Allow, [("PERSON", EntityAction::Replace)]);
        let mut ctx = RedactionContext::new(&engine, &profile);
        let out = ctx
            .redact("Ada Lovelace wrote to ada@example.com from Paris")
            .unwrap();
        assert!(calls.load(Ordering::SeqCst) > 0, "NER was skipped");
        assert_eq!(out, "[PERSON] wrote to ada@example.com from Paris");
    }

    #[test]
    fn ner_runs_when_the_default_action_acts_on_ner_entities() {
        let mut engine = engine();
        let calls = CountingNer::install(&mut engine, false);
        let profile = policy_profile(EntityAction::Replace, []);
        let mut ctx = RedactionContext::new(&engine, &profile);
        let out = ctx
            .redact("Ada Lovelace wrote to ada@example.com from Paris")
            .unwrap();
        assert!(calls.load(Ordering::SeqCst) > 0, "NER was skipped");
        assert_eq!(out, "[PERSON] wrote to [EMAIL_ADDRESS] from [LOCATION]");
    }

    #[test]
    fn one_actionable_ner_entity_is_enough_to_run_ner() {
        let mut engine = engine();
        let calls = CountingNer::install(&mut engine, false);
        let profile = policy_profile(EntityAction::Allow, [("LOCATION", EntityAction::Block)]);
        let mut ctx = RedactionContext::new(&engine, &profile);
        let text = "Ada Lovelace lives in Paris";
        let out = ctx.redact(text).unwrap();
        assert!(calls.load(Ordering::SeqCst) > 0, "NER was skipped");
        assert_eq!(out, text);
        assert_eq!(ctx.outcome.blocked_entities, vec!["LOCATION"]);
        assert_eq!(
            ctx.outcome.allowed, 1,
            "the PERSON detection is still reported as allowed"
        );
    }

    #[test]
    fn remaining_findings_are_unchanged_when_ner_is_skipped() {
        // With every NER entity type allowed, the recognizer is skipped, and
        // the detections that remain - and their overlaps - must match the
        // engine that never had a NER recognizer.
        let profile = policy_profile(
            EntityAction::Allow,
            [
                ("EMAIL_ADDRESS", EntityAction::Replace),
                ("PHONE_NUMBER", EntityAction::Mask),
            ],
        );
        let mut with_ner = engine();
        let calls = CountingNer::install(&mut with_ner, true);
        let plain = engine();
        for text in [
            "Ada Lovelace wrote to ada@example.com from Paris",
            "Ada Lovelace, who lives in Paris, called 555-867-5309",
            "Ada Lovelace ada@example.com 555-867-5309 Paris",
        ] {
            let mut expected = RedactionContext::new(&plain, &profile);
            let want = expected.redact(text).unwrap();
            let mut actual = RedactionContext::new(&with_ner, &profile);
            let got = actual.redact(text).unwrap();
            assert_eq!(got, want, "text: {text}");
            assert_eq!(actual.outcome, expected.outcome, "text: {text}");
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "the overlapping ORGANIZATION span means NER was called"
        );
    }

    #[test]
    fn content_digest_is_stable_and_not_reversible() {
        let digest = content_digest("alice@example.com");
        assert_eq!(digest.len(), 64);
        assert_eq!(digest, content_digest("alice@example.com"));
        assert!(!digest.contains("alice"));
    }
}
