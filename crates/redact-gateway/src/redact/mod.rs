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
fn analyze_off_async_worker(
    engine: &AnalyzerEngine,
    text: &str,
) -> Result<redact_core::AnalysisResult, RedactError> {
    let run = || {
        // The panic payload can quote request text, so it is never propagated.
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.analyze(text, None)))
        {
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

fn analyze_batch_off_async_worker(
    engine: &AnalyzerEngine,
    texts: &[&str],
) -> Result<Vec<redact_core::AnalysisResult>, RedactError> {
    let run = || match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        engine.analyze_batch(texts, None)
    })) {
        Ok(result) => result.map_err(|e| RedactError::Detection(e.to_string())),
        Err(_) => Err(RedactError::Detection("recognizer panicked".to_string())),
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
            trace_level: None,
            outcome: RedactionOutcome::default(),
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
                analyze_off_async_worker(self.engine, text)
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
        self.apply_detected(text, analysis.detected_entities)
    }

    /// Detect each text on its own. One span covers the call.
    ///
    /// Recognizers may pack model forwards inside this call. Texts are not
    /// concatenated, and the result stays aligned with `texts`.
    ///
    /// # Errors
    ///
    /// Returns [`RedactError::Detection`] if the engine fails or a recognizer
    /// panics.
    pub fn detect_many(&self, texts: &[&str]) -> Result<Vec<Vec<RecognizerResult>>, RedactError> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        let level = self.trace_level.unwrap_or(TraceLevel::Off);
        let bytes = texts.iter().map(|text| text.len()).sum();
        let detect = spans::detect(level, bytes);
        let analysis = {
            let _enter = detect.as_ref().map(|span| span.enter());
            redact_core::with_operation_spans(level.records_operations(), || {
                analyze_batch_off_async_worker(self.engine, texts)
            })
        };
        match analysis {
            Ok(rows) => {
                if let Some(span) = &detect {
                    let count = rows.iter().map(|row| row.detected_entities.len()).sum();
                    spans::finish_detect(span, count, level, None);
                }
                Ok(rows.into_iter().map(|row| row.detected_entities).collect())
            }
            Err(err) => {
                if let Some(span) = &detect {
                    spans::finish_detect(span, 0, level, Some("detect_error"));
                }
                Err(err)
            }
        }
    }

    /// Apply an already computed detection. Minting stays in call order.
    ///
    /// # Errors
    ///
    /// Returns [`RedactError::TokenizationUnavailable`] when policy requires
    /// tokens but no token map is configured, and [`RedactError::Token`] when
    /// minting a token fails.
    pub fn apply_detected(
        &mut self,
        text: &str,
        entities: Vec<RecognizerResult>,
    ) -> Result<String, RedactError> {
        if text.trim().is_empty() || entities.is_empty() {
            return Ok(text.to_string());
        }
        let level = self.trace_level.unwrap_or(TraceLevel::Off);
        let policy = spans::policy_evaluate(level, &self.profile.name);
        let _policy_enter = policy.as_ref().map(|s| s.enter());

        // Decide every span first: tokenization needs fallible work that
        // `apply_anonymization` cannot perform inside its closure.
        let mut decisions: Vec<(RecognizerResult, EntityAction, Option<String>)> =
            Vec::with_capacity(entities.len());
        for entity in entities {
            let mut action = self.profile.decide(&entity.entity_type, entity.score);
            if action == EntityAction::Tokenize && self.tokenize_as_replace {
                action = EntityAction::Replace;
            }
            self.outcome.record(&entity.entity_type, action);

            let replacement = match action {
                EntityAction::Tokenize => {
                    let original = slice(text, &entity);
                    match self.session.as_deref_mut() {
                        Some(session) => Some(session.token_for(&entity.entity_type, original)?),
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
            // The caller refuses the request, so the rewritten text is never used.
            return Ok(text.to_string());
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
    /// point starts at `text.len() - holdback` and moves back so it never falls
    /// inside a detected entity. Because an entity that is still arriving is by
    /// definition at the end of the buffer, this makes detection reliable for
    /// any entity shorter than `holdback`; longer ones need the buffered mode.
    pub fn redact_prefix(
        &mut self,
        text: &str,
        holdback: usize,
    ) -> Result<(String, String), RedactError> {
        if text.len() <= holdback {
            return Ok((String::new(), text.to_string()));
        }

        let analysis = analyze_off_async_worker(self.engine, text)?;

        let mut cut = text.len() - holdback;
        // Never split a detected entity: move the cut back to its start.
        loop {
            match analysis
                .detected_entities
                .iter()
                .filter(|entity| entity.start < cut && entity.end > cut)
                .map(|entity| entity.start)
                .min()
            {
                Some(start) if start < cut => cut = start,
                _ => break,
            }
        }
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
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
    use std::sync::Arc;
    use token::Dek;

    fn engine() -> AnalyzerEngine {
        AnalyzerEngine::new()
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
            .contains(&"AWS_ACCESS_KEY".to_string()));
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

    #[test]
    fn content_digest_is_stable_and_not_reversible() {
        let digest = content_digest("alice@example.com");
        assert_eq!(digest.len(), 64);
        assert_eq!(digest, content_digest("alice@example.com"));
        assert!(!digest.contains("alice"));
    }
}
