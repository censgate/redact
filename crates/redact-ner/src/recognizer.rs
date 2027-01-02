// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

use anyhow::{anyhow, Result};
use ort::session::builder::GraphOptimizationLevel;
use ort::session::Session;
use ort::value::Value;
use redact_core::{EntityType, Recognizer, RecognizerResult};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use tracing::{debug, info, warn};

#[derive(Default)]
pub(crate) struct NerFindings {
    pub(crate) primary: Vec<RecognizerResult>,
    pub(crate) person_extensions: Vec<RecognizerResult>,
}

/// Pad buckets used when the ONNX `input_ids` sequence dim is dynamic.
/// Fixed-length exports keep `max_seq_length` (default 512).
const PAD_BUCKETS: &[usize] = &[32, 64, 128, 256, 512];
/// Tokens two neighbouring windows share. An entity shorter than this is whole
/// in at least one of them.
const WINDOW_OVERLAP: usize = 64;
/// Longest text scanned, in tokens. Longer text is an error, never a partial scan.
const DEFAULT_MAX_TOKENS: usize = 32_768;
const DEFAULT_SESSION_POOL: usize = 2;
const MAX_SESSION_POOL: usize = 4;

/// Bounded ONNX session pool. `try_lock` round-robin, then block.
struct SessionPool {
    sessions: Vec<Mutex<Session>>,
    next: AtomicUsize,
}

impl SessionPool {
    fn lock(&self) -> Result<MutexGuard<'_, Session>> {
        let n = self.sessions.len();
        if n == 0 {
            return Err(anyhow!("ONNX session not loaded"));
        }
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        for i in 0..n {
            if let Ok(g) = self.sessions[(start + i) % n].try_lock() {
                return Ok(g);
            }
        }
        self.sessions[start % n]
            .lock()
            .map_err(|e| anyhow!("Failed to lock session: {}", e))
    }
}

/// Parse `CENSGATE_NER_INTRA_THREADS` (default 1, cap 8).
///
/// Default is 1 so `pool × intra` stays near pod CPUs. The old hardcoded 4
/// oversubscribed a 2-CPU sample and a 4-CPU Guaranteed pod with pool=2.
pub(crate) fn clamp_intra_threads(raw: Option<&str>) -> usize {
    match raw {
        None => 1,
        Some(s) => match s.trim().parse::<usize>() {
            Ok(n) if n >= 1 => n.min(8),
            _ => 1,
        },
    }
}

fn intra_threads() -> usize {
    clamp_intra_threads(std::env::var("CENSGATE_NER_INTRA_THREADS").ok().as_deref())
}

/// Parse `CENSGATE_NER_SESSION_POOL` (default 2, cap 4).
pub(crate) fn clamp_session_pool_size(raw: Option<&str>) -> usize {
    match raw {
        None => DEFAULT_SESSION_POOL,
        Some(s) => match s.trim().parse::<usize>() {
            Ok(n) if n >= 1 => n.min(MAX_SESSION_POOL),
            _ => DEFAULT_SESSION_POOL,
        },
    }
}

/// Parse `CENSGATE_NER_MAX_TOKENS` (default 32768).
pub(crate) fn parse_max_tokens(raw: Option<&str>) -> usize {
    raw.and_then(|s| s.trim().parse().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(DEFAULT_MAX_TOKENS)
}

/// Token ranges that together cover `len` tokens, each at most `size` long.
pub(crate) fn windows(len: usize, size: usize) -> Vec<std::ops::Range<usize>> {
    let size = size.max(1);
    let step = size - WINDOW_OVERLAP.min(size / 2);
    let mut out = Vec::new();
    let mut start = 0;
    loop {
        let end = (start + size).min(len);
        out.push(start..end);
        if end == len {
            return out;
        }
        start += step;
    }
}

fn session_pool_size() -> usize {
    clamp_session_pool_size(std::env::var("CENSGATE_NER_SESSION_POOL").ok().as_deref())
}

/// Target pad length: bucketed when the model seq dim is dynamic, else `max_seq`.
pub(crate) fn pad_length(token_len: usize, max_seq: usize, dynamic: bool) -> usize {
    if !dynamic {
        return max_seq;
    }
    let cap = max_seq;
    for &b in PAD_BUCKETS {
        if token_len <= b && b <= cap {
            return b;
        }
    }
    cap
}

fn input_seq_is_dynamic(session: &Session) -> bool {
    for input in session.inputs().iter() {
        if input.name() != "input_ids" {
            continue;
        }
        if let Some(shape) = input.dtype().tensor_shape() {
            let dims: &[i64] = shape.as_ref();
            if let Some(&seq) = dims.last() {
                return seq < 0;
            }
        }
    }
    false
}

use crate::tokenizer_wrapper::TokenizerWrapper;

/// Configuration for NER recognizer
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NerConfig {
    /// Path to ONNX model file
    pub model_path: String,

    /// Path to tokenizer file (optional - will use model_path directory)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokenizer_path: Option<String>,

    /// Minimum confidence threshold
    #[serde(default = "default_confidence")]
    pub min_confidence: f32,

    /// Maximum sequence length
    #[serde(default = "default_max_length")]
    pub max_seq_length: usize,

    /// Entity type mappings from NER labels
    #[serde(default)]
    pub label_mappings: HashMap<String, EntityType>,

    /// Label IDs to label strings mapping
    #[serde(default)]
    pub id2label: HashMap<usize, String>,
}

fn default_confidence() -> f32 {
    0.7
}

fn default_max_length() -> usize {
    512
}

impl Default for NerConfig {
    fn default() -> Self {
        let mut label_mappings = HashMap::new();
        let mut id2label = HashMap::new();

        // Default BIO tagging scheme mappings
        label_mappings.insert("B-PER".to_string(), EntityType::Person);
        label_mappings.insert("I-PER".to_string(), EntityType::Person);
        label_mappings.insert("B-ORG".to_string(), EntityType::Organization);
        label_mappings.insert("I-ORG".to_string(), EntityType::Organization);
        label_mappings.insert("B-LOC".to_string(), EntityType::Location);
        label_mappings.insert("I-LOC".to_string(), EntityType::Location);
        label_mappings.insert("B-DATE".to_string(), EntityType::DateTime);
        label_mappings.insert("I-DATE".to_string(), EntityType::DateTime);
        label_mappings.insert("B-TIME".to_string(), EntityType::DateTime);
        label_mappings.insert("I-TIME".to_string(), EntityType::DateTime);

        // Default id2label for CoNLL-2003 style models
        id2label.insert(0, "O".to_string());
        id2label.insert(1, "B-PER".to_string());
        id2label.insert(2, "I-PER".to_string());
        id2label.insert(3, "B-ORG".to_string());
        id2label.insert(4, "I-ORG".to_string());
        id2label.insert(5, "B-LOC".to_string());
        id2label.insert(6, "I-LOC".to_string());
        id2label.insert(7, "B-MISC".to_string());
        id2label.insert(8, "I-MISC".to_string());

        Self {
            model_path: String::new(),
            tokenizer_path: None,
            min_confidence: default_confidence(),
            max_seq_length: default_max_length(),
            label_mappings,
            id2label,
        }
    }
}

/// NER-based recognizer using ONNX Runtime
///
/// **Status**: ✅ Fully operational with complete ONNX Runtime integration
///
/// This recognizer uses transformer-based Named Entity Recognition models for contextual
/// PII detection. It automatically loads and runs ONNX models with:
/// - Tokenization with HuggingFace tokenizers
/// - ONNX Runtime inference with optimizations
/// - BIO tag parsing for entity span extraction
/// - Thread-safe session management
///
/// **To enable NER**:
/// 1. Export your NER model to ONNX format using `scripts/export_ner_model.py`
/// 2. Set `model_path` to point to your `.onnx` file
/// 3. Optionally provide `tokenizer_path` or place `tokenizer.json` in the same directory
///
/// Without a model, this recognizer gracefully returns empty results and the system
/// falls back to pattern-based detection (compiled entity types).
pub struct NerRecognizer {
    config: NerConfig,
    tokenizer: Option<TokenizerWrapper>,
    session: Option<SessionPool>,
    /// Whether the ONNX model accepts `token_type_ids` as an input.
    /// BERT-family models require it; DistilBERT and others do not.
    /// Determined at model-load time by inspecting `Session::inputs()`.
    needs_token_type_ids: bool,
    /// True when `input_ids` last dim is dynamic (`-1`). Enables bucketed pad.
    dynamic_seq: bool,
}

impl std::fmt::Debug for NerRecognizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NerRecognizer")
            .field("config", &self.config)
            .field("tokenizer", &self.tokenizer)
            .field(
                "session",
                &self
                    .session
                    .as_ref()
                    .map(|p| format!("SessionPool({})", p.sessions.len())),
            )
            .field("needs_token_type_ids", &self.needs_token_type_ids)
            .field("dynamic_seq", &self.dynamic_seq)
            .finish()
    }
}

impl NerRecognizer {
    /// Create a new NER recognizer from a model file.
    ///
    /// Automatically loads `config.json` from the model directory (if present)
    /// to get the correct `id2label` and `label_mappings` for the exported model.
    /// Falls back to default CoNLL-2003 mappings when no config is found.
    pub fn from_file<P: AsRef<Path>>(model_path: P) -> Result<Self> {
        let model_path_ref = model_path.as_ref();
        let model_path_str = model_path_ref.to_string_lossy().to_string();

        // Try loading config.json from model directory (written by export_ner_model.py)
        let config = if let Some(model_dir) = model_path_ref.parent() {
            let config_path = model_dir.join("config.json");
            if config_path.exists() {
                debug!(
                    component = "ner",
                    file = "config.json",
                    "loading NER config"
                );
                match Self::load_config_from_file(&config_path, &model_path_str) {
                    Ok(cfg) => cfg,
                    Err(err) => {
                        if let Some(parse) = err.downcast_ref::<serde_json::Error>() {
                            warn!(
                                component = "ner",
                                file = "config.json",
                                kind = "parse",
                                line = parse.line(),
                                column = parse.column(),
                                "could not parse NER config; using defaults"
                            );
                        } else {
                            warn!(
                                component = "ner",
                                file = "config.json",
                                kind = "read_failed",
                                "could not read NER config; using defaults"
                            );
                        }
                        NerConfig {
                            model_path: model_path_str,
                            ..Default::default()
                        }
                    }
                }
            } else {
                debug!("No config.json in model directory, using default label mappings");
                NerConfig {
                    model_path: model_path_str,
                    ..Default::default()
                }
            }
        } else {
            NerConfig {
                model_path: model_path_str,
                ..Default::default()
            }
        };

        Self::from_config(config)
    }

    /// Load NER config from a JSON file produced by `export_ner_model.py`.
    ///
    /// Handles format differences between the Python export (string keys, PascalCase
    /// entity names) and Rust types (usize keys, SCREAMING_SNAKE_CASE EntityType).
    fn load_config_from_file(config_path: &Path, model_path: &str) -> Result<NerConfig> {
        let json_str = std::fs::read_to_string(config_path)?;
        let raw: serde_json::Value = serde_json::from_str(&json_str)?;

        let defaults = NerConfig::default();

        // Parse id2label: JSON has string keys like {"0": "O", "1": "B-MISC", ...}
        let id2label = if let Some(obj) = raw.get("id2label").and_then(|v| v.as_object()) {
            let mut map = HashMap::new();
            for (k, v) in obj {
                if let (Ok(id), Some(label)) = (k.parse::<usize>(), v.as_str()) {
                    map.insert(id, label.to_string());
                }
            }
            map
        } else {
            defaults.id2label.clone()
        };

        // Parse label_mappings: JSON has {"B-PER": "Person", ...}
        // EntityType::from() handles case-insensitive conversion
        let label_mappings =
            if let Some(obj) = raw.get("label_mappings").and_then(|v| v.as_object()) {
                let mut map = HashMap::new();
                for (k, v) in obj {
                    if let Some(entity_str) = v.as_str() {
                        map.insert(k.clone(), EntityType::from(entity_str.to_string()));
                    }
                }
                map
            } else {
                // Build label_mappings purely from id2label (no stale defaults).
                let mut map = HashMap::new();
                for label in id2label.values() {
                    if label == "O" {
                        continue;
                    }
                    let entity_type = label.split('-').next_back().unwrap_or(label);
                    match entity_type {
                        "PER" | "PERSON" => {
                            map.insert(label.clone(), EntityType::Person);
                        }
                        "ORG" | "ORGANIZATION" => {
                            map.insert(label.clone(), EntityType::Organization);
                        }
                        "LOC" | "LOCATION" | "GPE" => {
                            map.insert(label.clone(), EntityType::Location);
                        }
                        "DATE" | "TIME" | "DATETIME" => {
                            map.insert(label.clone(), EntityType::DateTime);
                        }
                        _ => {
                            debug!(
                                component = "ner",
                                field = "id2label",
                                kind = "unmapped_label",
                                "NER label has no entity type mapping"
                            );
                        }
                    }
                }
                map
            };

        let min_confidence = raw
            .get("min_confidence")
            .and_then(|v| v.as_f64())
            .map(|v| v as f32)
            .unwrap_or(defaults.min_confidence);

        let max_seq_length = raw
            .get("max_seq_length")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize)
            .unwrap_or(defaults.max_seq_length);

        // Intentionally ignore tokenizer_path from config.json: the export script
        // writes a build-time path (e.g. /out/models/tokenizer.json) that won't exist
        // at runtime. from_config() auto-discovers tokenizer.json from the model directory.
        let tokenizer_path = None;

        info!(
            component = "ner",
            file = "config.json",
            label_mappings = label_mappings.len(),
            id2label_entries = id2label.len(),
            "loaded NER config"
        );

        Ok(NerConfig {
            model_path: model_path.to_string(),
            tokenizer_path,
            min_confidence,
            max_seq_length,
            label_mappings,
            id2label,
        })
    }

    /// Create a new NER recognizer from configuration
    pub fn from_config(config: NerConfig) -> Result<Self> {
        // Try to load tokenizer if available
        let tokenizer = if let Some(ref tokenizer_path) = config.tokenizer_path {
            debug!(
                component = "ner",
                setting = "tokenizer_path",
                "loading tokenizer"
            );
            match TokenizerWrapper::from_file(tokenizer_path) {
                Ok(t) => {
                    info!(
                        component = "ner",
                        setting = "tokenizer_path",
                        "tokenizer loaded"
                    );
                    Some(t)
                }
                Err(_) => {
                    warn!(
                        component = "ner",
                        setting = "tokenizer_path",
                        kind = "load_failed",
                        "could not load tokenizer; NER will not be available"
                    );
                    None
                }
            }
        } else if !config.model_path.is_empty() {
            // Try to find tokenizer in same directory as model
            let model_dir = Path::new(&config.model_path).parent();
            if let Some(dir) = model_dir {
                let tokenizer_json = dir.join("tokenizer.json");
                if tokenizer_json.exists() {
                    debug!(
                        component = "ner",
                        file = "tokenizer.json",
                        "loading tokenizer"
                    );
                    match TokenizerWrapper::from_file(&tokenizer_json) {
                        Ok(t) => {
                            info!(
                                component = "ner",
                                file = "tokenizer.json",
                                "tokenizer loaded"
                            );
                            Some(t)
                        }
                        Err(_) => {
                            warn!(
                                component = "ner",
                                file = "tokenizer.json",
                                kind = "load_failed",
                                "could not load tokenizer from model directory"
                            );
                            None
                        }
                    }
                } else {
                    debug!("No tokenizer.json found in model directory");
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        // Try to load a bounded ONNX session pool if a model path is provided.
        let session = if !config.model_path.is_empty() {
            let model_path = Path::new(&config.model_path);
            if model_path.exists() {
                debug!(
                    component = "ner",
                    setting = "ner.model_path",
                    "loading ONNX model"
                );
                load_session_pool(&config.model_path)
            } else {
                debug!(
                    component = "ner",
                    setting = "ner.model_path",
                    kind = "missing",
                    "configured ONNX model does not exist"
                );
                None
            }
        } else {
            debug!("No model path provided, NER will not be available");
            None
        };

        // Inspect model inputs at construction time to determine whether the
        // model expects token_type_ids (BERT-family) or not (DistilBERT, etc.),
        // and whether the sequence dim is dynamic (bucketed pad vs fixed 512).
        let (needs_token_type_ids, dynamic_seq) = session
            .as_ref()
            .and_then(|pool| pool.sessions.first())
            .map(|s| {
                let guard = s.lock().expect("session lock poisoned during init");
                let has_it = guard
                    .inputs()
                    .iter()
                    .any(|input| input.name() == "token_type_ids");
                if has_it {
                    debug!("Model declares token_type_ids input — will include in inference");
                } else {
                    debug!("Model does not declare token_type_ids — omitting from inference");
                }
                let dynamic = input_seq_is_dynamic(&guard);
                debug!(dynamic_seq = dynamic, "ONNX input_ids sequence dim");
                (has_it, dynamic)
            })
            .unwrap_or((false, false));

        let is_available = tokenizer.is_some() && session.is_some();
        if is_available {
            info!("✓ NER is fully operational with ONNX Runtime");
        } else {
            info!("⚠ NER not available - using pattern-based detection (compiled entity types)");
            if tokenizer.is_none() {
                debug!("  Missing: tokenizer");
            }
            if session.is_none() {
                debug!("  Missing: ONNX model");
            }
        }

        Ok(Self {
            config,
            tokenizer,
            session,
            needs_token_type_ids,
            dynamic_seq,
        })
    }

    fn load_one_session(model_path: &str) -> Result<Session> {
        Session::builder()?
            .with_optimization_level(GraphOptimizationLevel::Level3)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .with_intra_threads(intra_threads())
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .commit_from_file(model_path)
            .map_err(|e| anyhow::anyhow!("{e}"))
    }
}

fn load_session_pool(model_path: &str) -> Option<SessionPool> {
    let n = session_pool_size();
    let mut sessions = Vec::with_capacity(n);
    for i in 0..n {
        match NerRecognizer::load_one_session(model_path) {
            Ok(s) => sessions.push(Mutex::new(s)),
            Err(_) => {
                if sessions.is_empty() {
                    warn!(
                        component = "ner",
                        setting = "ner.model_path",
                        kind = "load_failed",
                        "could not load ONNX model; NER will not be available"
                    );
                    return None;
                }
                warn!(
                    component = "ner",
                    operation = "session_pool",
                    kind = "load_failed",
                    slot = i,
                    sessions = sessions.len(),
                    "ONNX session pool slot failed; using available sessions"
                );
                break;
            }
        }
    }
    info!(
        component = "ner",
        setting = "ner.model_path",
        sessions = sessions.len(),
        "ONNX model loaded"
    );
    Some(SessionPool {
        sessions,
        next: AtomicUsize::new(0),
    })
}

impl NerRecognizer {
    /// Get the configuration
    pub fn config(&self) -> &NerConfig {
        &self.config
    }

    /// Check if NER is available (model and tokenizer loaded)
    pub fn is_available(&self) -> bool {
        self.tokenizer.is_some() && self.session.is_some()
    }

    /// Map NER label to entity type
    fn map_label_to_entity(&self, label: &str) -> Option<EntityType> {
        self.config.label_mappings.get(label).cloned()
    }

    /// Run inference on tokenized input
    fn infer(&self, input_ids: &[u32], attention_mask: &[u32]) -> Result<Vec<Vec<f32>>> {
        let session_mutex = self
            .session
            .as_ref()
            .ok_or_else(|| anyhow!("ONNX session not loaded"))?;

        let mut session = {
            let _wait = redact_core::operations_enabled()
                .then(|| tracing::info_span!("redact.gateway.detect.onnx.lock_wait").entered());
            session_mutex.lock()?
        };

        // Create 2D arrays with shape [1, seq_len]
        let seq_len = input_ids.len();
        let input_ids_i64: Vec<i64> = input_ids.iter().map(|&x| x as i64).collect();
        let attention_mask_i64: Vec<i64> = attention_mask.iter().map(|&x| x as i64).collect();

        let input_ids_value = Value::from_array(([1, seq_len], input_ids_i64))?;
        let attention_mask_value = Value::from_array(([1, seq_len], attention_mask_i64))?;

        // Build inputs list — only include token_type_ids when the model expects it
        // (BERT-family needs it; DistilBERT and others do not).
        let mut inputs: Vec<(std::borrow::Cow<'_, str>, Value)> = vec![
            ("input_ids".into(), input_ids_value.into()),
            ("attention_mask".into(), attention_mask_value.into()),
        ];

        if self.needs_token_type_ids {
            let token_type_ids_i64: Vec<i64> = vec![0i64; seq_len];
            let token_type_ids_value = Value::from_array(([1, seq_len], token_type_ids_i64))?;
            inputs.push(("token_type_ids".into(), token_type_ids_value.into()));
        }

        let outputs = {
            let _exec = redact_core::operations_enabled()
                .then(|| tracing::info_span!("redact.gateway.detect.onnx.exec").entered());
            session.run(inputs)?
        };

        // Extract logits - shape should be [1, seq_len, num_labels]
        let (shape, logits_data) = outputs["logits"].try_extract_tensor::<f32>()?;
        let shape_dims: &[i64] = shape.as_ref();

        if shape_dims.len() != 3 || shape_dims[0] != 1 {
            return Err(anyhow!("Unexpected logits shape: {:?}", shape_dims));
        }

        let seq_len_out = shape_dims[1] as usize;
        let num_labels = shape_dims[2] as usize;

        // Convert to Vec<Vec<f32>> where outer vec is tokens, inner vec is label scores
        let mut result = Vec::new();
        for i in 0..seq_len_out {
            let mut token_logits = Vec::new();
            for j in 0..num_labels {
                let idx = i * num_labels + j;
                token_logits.push(logits_data[idx]);
            }
            result.push(token_logits);
        }

        Ok(result)
    }

    /// Apply softmax to convert logits to probabilities
    fn softmax(logits: &[f32]) -> Vec<f32> {
        let max_logit = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let exp_sum: f32 = logits.iter().map(|&x| (x - max_logit).exp()).sum();
        logits
            .iter()
            .map(|&x| (x - max_logit).exp() / exp_sum)
            .collect()
    }

    /// Parse BIO tags and extract entity spans
    fn parse_bio_tags(
        &self,
        text: &str,
        predictions: &[usize],
        probabilities: &[f32],
        offsets: &[(usize, usize)],
    ) -> NerFindings {
        let mut results = Vec::new();
        let mut person_extensions = Vec::new();
        let mut current_entity: Option<(EntityType, usize, usize, Vec<f32>)> = None;

        for (idx, (&pred_id, &prob)) in predictions.iter().zip(probabilities.iter()).enumerate() {
            // Skip padding tokens (offset (0,0))
            if offsets[idx] == (0, 0) {
                continue;
            }

            let label = self
                .config
                .id2label
                .get(&pred_id)
                .map(|s| s.as_str())
                .unwrap_or("O");

            if label.starts_with("B-") {
                // Begin new entity - save previous if exists
                if let Some((entity_type, start, end, probs)) = current_entity.take() {
                    let avg_confidence = probs.iter().sum::<f32>() / probs.len() as f32;
                    if avg_confidence >= self.config.min_confidence {
                        results.push(RecognizerResult::new(
                            entity_type,
                            start,
                            end,
                            avg_confidence,
                            self.name(),
                        ));
                    }
                }

                // Start new entity
                if let Some(entity_type) = self.map_label_to_entity(label) {
                    let start = offsets[idx].0;
                    let end = offsets[idx].1;
                    current_entity = Some((entity_type, start, end, vec![prob]));
                }
            } else if label.starts_with("I-") {
                // Continue current entity
                if let Some((ref entity_type, start, ref mut end, ref mut probs)) = current_entity {
                    // Check if label matches current entity type
                    if let Some(label_entity) = self.map_label_to_entity(label) {
                        if label_entity == *entity_type {
                            *end = offsets[idx].1;
                            probs.push(prob);
                        } else {
                            // Different entity type - save current and start new
                            let avg_confidence = probs.iter().sum::<f32>() / probs.len() as f32;
                            if avg_confidence >= self.config.min_confidence {
                                results.push(RecognizerResult::new(
                                    entity_type.clone(),
                                    start,
                                    *end,
                                    avg_confidence,
                                    self.name(),
                                ));
                            }
                            current_entity = None;
                        }
                    }
                }
            } else {
                // "O" tag or unknown - end current entity
                if let Some((entity_type, start, end, probs)) = current_entity.take() {
                    let avg_confidence = probs.iter().sum::<f32>() / probs.len() as f32;
                    if avg_confidence >= self.config.min_confidence {
                        if entity_type == EntityType::Person && label == "O" {
                            let joined_end = self.attached_person_continuation(
                                text,
                                end,
                                offsets[idx],
                                predictions[idx + 1..]
                                    .iter()
                                    .copied()
                                    .zip(probabilities[idx + 1..].iter().copied())
                                    .zip(offsets[idx + 1..].iter().copied()),
                            );
                            if joined_end > end {
                                let (start, end) = word_bounds(text, start, joined_end);
                                person_extensions.push(RecognizerResult::new(
                                    EntityType::Person,
                                    start,
                                    end,
                                    avg_confidence,
                                    self.name(),
                                ));
                            }
                        }
                        results.push(RecognizerResult::new(
                            entity_type,
                            start,
                            end,
                            avg_confidence,
                            self.name(),
                        ));
                    }
                }
            }
        }

        // Don't forget the last entity
        if let Some((entity_type, start, end, probs)) = current_entity {
            let avg_confidence = probs.iter().sum::<f32>() / probs.len() as f32;
            if avg_confidence >= self.config.min_confidence {
                results.push(RecognizerResult::new(
                    entity_type,
                    start,
                    end,
                    avg_confidence,
                    self.name(),
                ));
            }
        }

        NerFindings {
            primary: widen_to_words(text, results),
            person_extensions,
        }
    }

    fn attached_person_continuation(
        &self,
        text: &str,
        end: usize,
        (hyphen_start, hyphen_end): (usize, usize),
        following: impl Iterator<Item = ((usize, f32), (usize, usize))>,
    ) -> usize {
        if end != hyphen_start
            || !matches!(text.get(hyphen_start..hyphen_end), Some("-" | "‐" | "‑"))
            || !text
                .get(..end)
                .is_some_and(|prefix| prefix.ends_with(char::is_alphabetic))
        {
            return end;
        }
        let mut joined_end = hyphen_end;
        for ((prediction, confidence), (start, stop)) in following {
            if start != joined_end
                || confidence < self.config.min_confidence
                || !text
                    .get(start..stop)
                    .is_some_and(|piece| piece.starts_with(char::is_alphabetic))
                || !self.config.id2label.get(&prediction).is_some_and(|label| {
                    label.starts_with("I-")
                        && self.map_label_to_entity(label) == Some(EntityType::Person)
                })
            {
                break;
            }
            joined_end = stop;
        }
        if joined_end == hyphen_end {
            end
        } else {
            joined_end
        }
    }
}

/// WordPiece labels each subword piece on its own, so `Hoka` can come back as
/// B-ORG `Ho` + O `##ka`. Tokenizing only `Ho` mints a vault value for a
/// fragment and leaves `ka` in clear text. Entities cover whole words, and
/// spans that meet inside one word merge into the first.
fn widen_to_words(text: &str, results: Vec<RecognizerResult>) -> Vec<RecognizerResult> {
    let mut out: Vec<RecognizerResult> = Vec::with_capacity(results.len());
    for mut r in results {
        (r.start, r.end) = word_bounds(text, r.start, r.end);
        if let Some(prev) = out.last_mut() {
            if r.start < prev.end {
                prev.end = prev.end.max(r.end);
                prev.score = prev.score.max(r.score);
                continue;
            }
        }
        out.push(r);
    }
    out
}

/// Letters and digits of scripts that separate words with spaces. A run of
/// Han, kana or Thai is a clause, not a word, so spans there stay as labelled.
fn joins_word(c: char) -> bool {
    c.is_alphanumeric()
        && matches!(c as u32, 0x30..=0x39 | 0x41..=0x5A | 0x61..=0x7A | 0xC0..=0x24F | 0x370..=0x52F | 0x1E00..=0x1FFF)
}

/// Byte span widened to the enclosing word when either edge is inside one.
fn word_bounds(text: &str, start: usize, end: usize) -> (usize, usize) {
    let mut start = start.min(text.len());
    while !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = end.clamp(start, text.len());
    while !text.is_char_boundary(end) {
        end += 1;
    }
    if text[start..end].chars().next().is_some_and(joins_word) {
        while let Some(c) = text[..start].chars().next_back() {
            if !joins_word(c) {
                break;
            }
            start -= c.len_utf8();
        }
    }
    if text[start..end].chars().next_back().is_some_and(joins_word) {
        while let Some(c) = text[end..].chars().next() {
            if !joins_word(c) {
                break;
            }
            end += c.len_utf8();
        }
    }
    (start, end)
}

impl NerRecognizer {
    pub(crate) fn analyze_with_extensions(&self, text: &str) -> Result<NerFindings> {
        self.scan(text, |tokens| {
            pad_length(tokens, self.config.max_seq_length, self.dynamic_seq)
        })
    }

    /// Run NER with an explicit pad length. Used to prove bucketed pad matches
    /// fixed-512 detections on the same model.
    pub fn analyze_padded(&self, text: &str, pad: usize) -> Result<Vec<RecognizerResult>> {
        self.scan(text, |tokens| {
            pad.max(tokens).min(self.config.max_seq_length)
        })
        .map(|findings| finish_findings(text, findings))
    }

    /// Scan all of `text`. The model reads at most `max_seq_length` tokens at
    /// once, so longer text goes through in overlapping windows. An entity
    /// found in any window counts.
    fn scan(&self, text: &str, pad_to: impl Fn(usize) -> usize) -> Result<NerFindings> {
        if !self.is_available() {
            return Ok(NerFindings::default());
        }
        let tokenizer = self.tokenizer.as_ref().unwrap();
        let pad_id = tokenizer.get_padding_id().unwrap_or(0);
        let encoding = {
            let _tok = redact_core::operations_enabled()
                .then(|| tracing::info_span!("redact.gateway.detect.tokenizer").entered());
            tokenizer.encode(text, true)?
        };
        let limit = parse_max_tokens(std::env::var("CENSGATE_NER_MAX_TOKENS").ok().as_deref());
        if encoding.ids.len() > limit {
            return Err(anyhow!(
                "text has {} tokens; the limit is {limit} (CENSGATE_NER_MAX_TOKENS)",
                encoding.ids.len()
            ));
        }

        let mut results = NerFindings::default();
        for mut window in encoding.windows(self.config.max_seq_length) {
            window.pad_to_length(pad_to(window.ids.len()), pad_id);
            let logits = self.infer(&window.ids, &window.attention_mask)?;
            let _decode = redact_core::operations_enabled()
                .then(|| tracing::info_span!("redact.gateway.detect.decode").entered());
            let (predictions, probabilities): (Vec<usize>, Vec<f32>) = logits
                .iter()
                .map(|token_logits| {
                    let probs = Self::softmax(token_logits);
                    let (pred_id, &max_prob) = probs
                        .iter()
                        .enumerate()
                        .max_by(|(_, a), (_, b)| a.partial_cmp(b).unwrap())
                        .unwrap();
                    (pred_id, max_prob)
                })
                .unzip();
            let findings = self.parse_bio_tags(text, &predictions, &probabilities, &window.offsets);
            results.primary.extend(findings.primary);
            results.person_extensions.extend(findings.person_extensions);
        }
        results.primary = merge_windows(results.primary);
        Ok(results)
    }
}

pub(crate) fn extend_person_span(
    results: &mut [RecognizerResult],
    candidate: &RecognizerResult,
    sealed: &[(usize, usize)],
) {
    if sealed
        .iter()
        .any(|&(start, end)| candidate.start < end && start < candidate.end)
    {
        return;
    }
    let mut overlaps = results
        .iter_mut()
        .filter(|span| span.overlaps_with(candidate));
    if let Some(person) = overlaps.next() {
        if person.entity_type == EntityType::Person && overlaps.next().is_none() {
            person.start = person.start.min(candidate.start);
            person.end = person.end.max(candidate.end);
        }
    }
}

pub(crate) fn finish_findings(text: &str, mut findings: NerFindings) -> Vec<RecognizerResult> {
    if !findings.person_extensions.is_empty() {
        let sealed = crate::contextual_identity::vault_token_spans(text);
        for candidate in &findings.person_extensions {
            extend_person_span(&mut findings.primary, candidate, &sealed);
        }
    }
    findings.primary
}

pub(crate) fn prepare_extensions(
    text: &str,
    mut findings: NerFindings,
) -> (Vec<RecognizerResult>, Vec<RecognizerResult>) {
    if findings.person_extensions.is_empty() {
        return (findings.primary, Vec::new());
    }
    let widened = finish_findings(
        text,
        NerFindings {
            primary: findings.primary.clone(),
            person_extensions: std::mem::take(&mut findings.person_extensions),
        },
    );
    let extensions = widened
        .into_iter()
        .zip(&findings.primary)
        .filter_map(|(new, original)| {
            ((new.start, new.end) != (original.start, original.end)).then_some(new)
        })
        .collect();
    (findings.primary, extensions)
}

/// Neighbouring windows report the entities they share twice, and one of them
/// may have seen only part of an entity. Spans that overlap become one, with
/// the type of the longest.
fn merge_windows(mut results: Vec<RecognizerResult>) -> Vec<RecognizerResult> {
    results.sort_by_key(|r| (r.start, std::cmp::Reverse(r.end)));
    let mut out: Vec<RecognizerResult> = Vec::with_capacity(results.len());
    for r in results {
        match out.last_mut() {
            Some(prev) if r.start < prev.end => {
                if r.end - r.start > prev.end - prev.start {
                    prev.entity_type = r.entity_type;
                }
                prev.end = prev.end.max(r.end);
                prev.score = prev.score.max(r.score);
            }
            _ => out.push(r),
        }
    }
    out
}

impl Recognizer for NerRecognizer {
    fn name(&self) -> &str {
        "NerRecognizer"
    }

    fn is_model_backed(&self) -> bool {
        true
    }

    fn supported_entities(&self) -> &[EntityType] {
        &[
            EntityType::Person,
            EntityType::Organization,
            EntityType::Location,
            EntityType::DateTime,
        ]
    }

    fn analyze(&self, text: &str, _language: &str) -> Result<Vec<RecognizerResult>> {
        self.analyze_with_extensions(text)
            .map(|findings| finish_findings(text, findings))
    }

    fn analyze_with_supplemental(
        &self,
        text: &str,
        _language: &str,
    ) -> Result<(Vec<RecognizerResult>, Vec<RecognizerResult>)> {
        self.analyze_with_extensions(text)
            .map(|findings| prepare_extensions(text, findings))
    }

    fn supplemental_after_coverage(&self) -> bool {
        true
    }

    fn supports_language(&self, language: &str) -> bool {
        // Most multilingual NER models support these languages
        matches!(
            language,
            "en" | "es" | "fr" | "de" | "it" | "pt" | "nl" | "pl" | "ru" | "zh" | "ja" | "ko"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_default_config() {
        let config = NerConfig::default();
        assert_eq!(config.min_confidence, 0.7);
        assert_eq!(config.max_seq_length, 512);
        assert!(!config.label_mappings.is_empty());
    }

    #[test]
    fn test_label_mapping() {
        let config = NerConfig::default();
        let recognizer = NerRecognizer::from_config(config).unwrap();

        assert_eq!(
            recognizer.map_label_to_entity("B-PER"),
            Some(EntityType::Person)
        );
        assert_eq!(
            recognizer.map_label_to_entity("B-ORG"),
            Some(EntityType::Organization)
        );
        assert_eq!(recognizer.map_label_to_entity("O"), None);
    }

    #[test]
    fn test_recognizer_without_model() {
        let config = NerConfig::default();
        let recognizer = NerRecognizer::from_config(config).unwrap();

        // Should not be available without model
        assert!(!recognizer.is_available());

        // Should return empty results
        let results = recognizer.analyze("John Doe", "en").unwrap();
        assert_eq!(results.len(), 0);
    }

    const O: usize = 0;
    const B_PER: usize = 1;
    const I_PER: usize = 2;
    const B_ORG: usize = 3;
    const I_ORG: usize = 4;
    const B_LOC: usize = 5;
    const I_LOC: usize = 6;

    /// Offsets are byte spans of each piece; `(0, 0)` marks [CLS]/[SEP].
    fn spans(text: &str, tagged: &[(usize, (usize, usize))]) -> Vec<(EntityType, String)> {
        let recognizer = NerRecognizer::from_config(NerConfig::default()).unwrap();
        let (predictions, offsets): (Vec<usize>, Vec<(usize, usize)>) =
            tagged.iter().copied().unzip();
        let probabilities = vec![0.9; predictions.len()];
        finish_findings(
            text,
            recognizer.parse_bio_tags(text, &predictions, &probabilities, &offsets),
        )
        .into_iter()
        .map(|r| (r.entity_type, text[r.start..r.end].to_string()))
        .collect()
    }

    #[test]
    fn person_continues_across_an_attached_hyphen_tagged_outside() {
        let mut covered = 0;
        for hyphen in ['-', '‐', '‑'] {
            for first in ["Aelvori", "Belvori", "Celvori", "Delvori"] {
                let name = format!("{first} Velun{hyphen}Maravet");
                let hyphen_start = first.len() + " Velun".len();
                let continuation = hyphen_start + hyphen.len_utf8();
                let got = spans(
                    &name,
                    &[
                        (B_PER, (0, first.len())),
                        (I_PER, (first.len() + 1, hyphen_start)),
                        (O, (hyphen_start, continuation)),
                        (I_PER, (continuation, continuation + 3)),
                        (I_PER, (continuation + 3, name.len())),
                    ],
                );
                if got == [(EntityType::Person, name)] {
                    covered += 1;
                }
            }
        }
        assert_eq!(covered, 12, "complete synthetic hyphenated names covered");
    }

    #[test]
    fn person_hyphen_recovery_requires_an_attached_person_continuation() {
        for (text, tagged) in [
            (
                "Velun- Maravet",
                [(B_PER, (0, 5)), (O, (5, 6)), (I_PER, (7, 14))],
            ),
            (
                "Velun -Maravet",
                [(B_PER, (0, 5)), (O, (6, 7)), (I_PER, (7, 14))],
            ),
            (
                "Velun.Maravet",
                [(B_PER, (0, 5)), (O, (5, 6)), (I_PER, (6, 13))],
            ),
            (
                "Velun-Maravet",
                [(B_PER, (0, 5)), (O, (5, 6)), (I_LOC, (6, 13))],
            ),
        ] {
            assert_eq!(spans(text, &tagged), [(EntityType::Person, "Velun".into())]);
        }
        assert_eq!(
            spans(
                "Velun-Maravet",
                &[(B_PER, (0, 5)), (O, (5, 6)), (B_PER, (6, 13))]
            ),
            [
                (EntityType::Person, "Velun".into()),
                (EntityType::Person, "Maravet".into())
            ]
        );

        let recognizer = NerRecognizer::from_config(NerConfig::default()).unwrap();
        let result = recognizer.parse_bio_tags(
            "Velun-Maravet",
            &[B_PER, O, I_PER],
            &[0.9, 0.9, 0.1],
            &[(0, 5), (5, 6), (6, 13)],
        );
        assert_eq!(result.primary.len(), 1);
        assert_eq!((result.primary[0].start, result.primary[0].end), (0, 5));
        assert!(result.person_extensions.is_empty());
    }

    #[test]
    fn subword_entity_covers_the_whole_word() {
        // Ho ##ka sneakers
        let got = spans(
            "Hoka sneakers",
            &[
                (O, (0, 0)),
                (B_ORG, (0, 2)),
                (O, (2, 4)),
                (O, (5, 13)),
                (O, (0, 0)),
            ],
        );
        assert_eq!(got, vec![(EntityType::Organization, "Hoka".to_string())]);
    }

    #[test]
    fn entity_ending_on_a_subword_keeps_the_rest_of_the_word() {
        let text = "including Beyond Wow Plumbing & Drains, and";
        // Beyond Wow P ##lumbing & Drains
        let got = spans(
            text,
            &[
                (O, (0, 9)),
                (B_ORG, (10, 16)),
                (I_ORG, (17, 20)),
                (I_ORG, (21, 22)),
                (O, (22, 29)),
                (O, (30, 31)),
                (B_ORG, (32, 38)),
                (O, (38, 39)),
            ],
        );
        assert_eq!(
            got,
            vec![
                (EntityType::Organization, "Beyond Wow Plumbing".to_string()),
                (EntityType::Organization, "Drains".to_string()),
            ]
        );
    }

    #[test]
    fn pieces_of_one_word_merge_into_the_first_entity() {
        // H ##OKA labelled as two entities
        let got = spans(
            "Foot Locker’s HOKA selection",
            &[
                (B_ORG, (0, 4)),
                (I_ORG, (5, 11)),
                (O, (11, 14)),
                (O, (14, 15)),
                (B_ORG, (16, 17)),
                (B_PER, (17, 20)),
                (O, (21, 30)),
            ],
        );
        assert_eq!(
            got,
            vec![
                (EntityType::Organization, "Foot Locker".to_string()),
                (EntityType::Organization, "HOKA".to_string()),
            ]
        );
    }

    #[test]
    fn word_widening_stops_at_punctuation_and_multibyte_letters_count() {
        // Zoë ##s ’ s bike: the possessive stays outside the widened word.
        let text = "Zoës’s bike";
        let got = spans(
            text,
            &[
                (B_PER, (0, 4)),
                (O, (4, 5)),
                (O, (5, 8)),
                (O, (8, 9)),
                (O, (10, 14)),
            ],
        );
        assert_eq!(got, vec![(EntityType::Person, "Zoës".to_string())]);
    }

    #[test]
    fn unspaced_scripts_keep_the_labelled_span() {
        // 我 在 北 京 工 作: only 北京 is labelled.
        let text = "我在北京工作很开心";
        let tagged: Vec<(usize, (usize, usize))> = (0..9)
            .map(|i| {
                let label = match i {
                    2 => B_LOC,
                    3 => I_LOC,
                    _ => O,
                };
                (label, (i * 3, i * 3 + 3))
            })
            .collect();
        let got = spans(text, &tagged);
        assert_eq!(got, vec![(EntityType::Location, "北京".to_string())]);
    }

    #[test]
    fn test_recognizer_without_model_has_no_token_type_ids() {
        let config = NerConfig::default();
        let recognizer = NerRecognizer::from_config(config).unwrap();

        // No session loaded → flag defaults to false
        assert!(!recognizer.needs_token_type_ids);
        assert!(!recognizer.dynamic_seq);
    }

    #[test]
    fn test_pad_length_fixed_uses_max() {
        assert_eq!(pad_length(3, 512, false), 512);
        assert_eq!(pad_length(400, 512, false), 512);
    }

    #[test]
    fn test_pad_length_dynamic_buckets() {
        assert_eq!(pad_length(1, 512, true), 32);
        assert_eq!(pad_length(32, 512, true), 32);
        assert_eq!(pad_length(33, 512, true), 64);
        assert_eq!(pad_length(64, 512, true), 64);
        assert_eq!(pad_length(65, 512, true), 128);
        assert_eq!(pad_length(200, 512, true), 256);
        assert_eq!(pad_length(257, 512, true), 512);
        assert_eq!(pad_length(512, 512, true), 512);
        assert_eq!(pad_length(600, 512, true), 512);
        assert_eq!(pad_length(10, 64, true), 32);
        assert_eq!(pad_length(40, 64, true), 64);
        assert_eq!(pad_length(80, 64, true), 64);
    }

    #[test]
    fn windows_cover_everything_and_overlap() {
        assert_eq!(windows(0, 510), vec![0..0]);
        assert_eq!(windows(510, 510), vec![0..510]);
        for (len, size) in [(511, 510), (5_000, 510), (957, 510), (100, 8), (9, 1)] {
            let got = windows(len, size);
            assert_eq!((got[0].start, got[got.len() - 1].end), (0, len));
            for pair in got.windows(2) {
                assert!(pair[0].len() == size && pair[1].len() <= size);
                assert_eq!(
                    pair[0].end - pair[1].start,
                    WINDOW_OVERLAP.min(size / 2),
                    "{len} {size}"
                );
            }
        }
    }

    #[test]
    fn windows_report_a_shared_entity_once_and_whole() {
        let found = |entity: EntityType, start, end, score| {
            RecognizerResult::new(entity, start, end, score, "NerRecognizer")
        };
        // The first window ends inside "Ada Lovelace".
        let got = merge_windows(vec![
            found(EntityType::Location, 0, 5, 0.9),
            found(EntityType::Organization, 10, 13, 0.95),
            found(EntityType::Person, 10, 22, 0.8),
            found(EntityType::Person, 30, 35, 0.8),
        ]);
        let got: Vec<_> = got
            .into_iter()
            .map(|r| (r.entity_type, r.start, r.end))
            .collect();
        assert_eq!(
            got,
            vec![
                (EntityType::Location, 0, 5),
                (EntityType::Person, 10, 22),
                (EntityType::Person, 30, 35),
            ]
        );
    }

    #[test]
    fn test_max_tokens_default_and_override() {
        assert_eq!(parse_max_tokens(None), DEFAULT_MAX_TOKENS);
        assert_eq!(parse_max_tokens(Some("0")), DEFAULT_MAX_TOKENS);
        assert_eq!(parse_max_tokens(Some("nope")), DEFAULT_MAX_TOKENS);
        assert_eq!(parse_max_tokens(Some(" 1000 ")), 1000);
    }

    #[test]
    fn test_session_pool_size_default_and_cap() {
        assert_eq!(clamp_session_pool_size(None), 2);
        assert_eq!(clamp_session_pool_size(Some("")), 2);
        assert_eq!(clamp_session_pool_size(Some("0")), 2);
        assert_eq!(clamp_session_pool_size(Some("1")), 1);
        assert_eq!(clamp_session_pool_size(Some("2")), 2);
        assert_eq!(clamp_session_pool_size(Some("4")), 4);
        assert_eq!(clamp_session_pool_size(Some("8")), 4);
        assert_eq!(clamp_session_pool_size(Some("nope")), 2);
    }

    #[test]
    fn test_intra_threads_default_and_cap() {
        assert_eq!(clamp_intra_threads(None), 1);
        assert_eq!(clamp_intra_threads(Some("")), 1);
        assert_eq!(clamp_intra_threads(Some("0")), 1);
        assert_eq!(clamp_intra_threads(Some("1")), 1);
        assert_eq!(clamp_intra_threads(Some("4")), 4);
        assert_eq!(clamp_intra_threads(Some("8")), 8);
        assert_eq!(clamp_intra_threads(Some("16")), 8);
        assert_eq!(clamp_intra_threads(Some("nope")), 1);
    }

    // ---- load_config_from_file tests ----

    /// Helper: write `contents` to a temp file and return its path.
    fn write_temp_config(contents: &str) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(contents.as_bytes()).unwrap();
        f.flush().unwrap();
        f
    }

    #[test]
    fn test_load_config_valid_with_both_id2label_and_label_mappings() {
        let json = r#"{
            "id2label": {
                "0": "O",
                "1": "B-MISC",
                "2": "I-MISC",
                "3": "B-PER",
                "4": "I-PER",
                "5": "B-ORG",
                "6": "I-ORG",
                "7": "B-LOC",
                "8": "I-LOC"
            },
            "label_mappings": {
                "B-PER": "Person",
                "I-PER": "Person",
                "B-ORG": "Organization",
                "I-ORG": "Organization",
                "B-LOC": "Location",
                "I-LOC": "Location"
            },
            "min_confidence": 0.8,
            "max_seq_length": 256,
            "tokenizer_path": "/build/time/tokenizer.json"
        }"#;

        let f = write_temp_config(json);
        let cfg = NerRecognizer::load_config_from_file(f.path(), "/runtime/model.onnx").unwrap();

        // id2label parsed correctly
        assert_eq!(cfg.id2label.len(), 9);
        assert_eq!(cfg.id2label[&3], "B-PER");
        assert_eq!(cfg.id2label[&5], "B-ORG");

        // label_mappings parsed correctly (PascalCase → EntityType)
        assert_eq!(cfg.label_mappings.len(), 6);
        assert_eq!(cfg.label_mappings["B-PER"], EntityType::Person);
        assert_eq!(cfg.label_mappings["B-ORG"], EntityType::Organization);
        assert_eq!(cfg.label_mappings["B-LOC"], EntityType::Location);

        // Scalars honoured
        assert_eq!(cfg.min_confidence, 0.8);
        assert_eq!(cfg.max_seq_length, 256);

        // model_path overridden to runtime value
        assert_eq!(cfg.model_path, "/runtime/model.onnx");

        // tokenizer_path always suppressed regardless of config.json content
        assert!(cfg.tokenizer_path.is_none());
    }

    #[test]
    fn test_load_config_fallback_derives_label_mappings_from_id2label() {
        // config.json has id2label but no label_mappings → derived path
        let json = r#"{
            "id2label": {
                "0": "O",
                "1": "B-MISC",
                "2": "I-MISC",
                "3": "B-PER",
                "4": "I-PER",
                "5": "B-ORG",
                "6": "I-ORG",
                "7": "B-LOC",
                "8": "I-LOC"
            }
        }"#;

        let f = write_temp_config(json);
        let cfg = NerRecognizer::load_config_from_file(f.path(), "/m.onnx").unwrap();

        // Derived mappings should include PER, ORG, LOC but NOT MISC or stale defaults
        assert_eq!(cfg.label_mappings.get("B-PER"), Some(&EntityType::Person));
        assert_eq!(cfg.label_mappings.get("I-PER"), Some(&EntityType::Person));
        assert_eq!(
            cfg.label_mappings.get("B-ORG"),
            Some(&EntityType::Organization)
        );
        assert_eq!(cfg.label_mappings.get("B-LOC"), Some(&EntityType::Location));

        // MISC labels should NOT appear (no EntityType mapping exists)
        assert!(!cfg.label_mappings.contains_key("B-MISC"));
        assert!(!cfg.label_mappings.contains_key("I-MISC"));

        // No stale defaults: B-DATE / I-DATE should NOT leak in because
        // they are not present in the provided id2label
        assert!(!cfg.label_mappings.contains_key("B-DATE"));
        assert!(!cfg.label_mappings.contains_key("I-DATE"));
    }

    #[test]
    fn test_load_config_tokenizer_path_always_none() {
        // Even when config.json explicitly sets tokenizer_path, the loader
        // must suppress it (build-time path is stale at runtime).
        let json = r#"{
            "tokenizer_path": "/out/models/tokenizer.json",
            "id2label": { "0": "O", "1": "B-PER" }
        }"#;

        let f = write_temp_config(json);
        let cfg = NerRecognizer::load_config_from_file(f.path(), "/m.onnx").unwrap();
        assert!(cfg.tokenizer_path.is_none());
    }

    #[test]
    fn test_load_config_malformed_json_returns_err() {
        let f = write_temp_config("{ this is not valid json }}}");
        let result = NerRecognizer::load_config_from_file(f.path(), "/m.onnx");
        assert!(result.is_err());
    }

    #[test]
    fn test_load_config_empty_json_uses_defaults() {
        // An empty JSON object should fall back to defaults for every field
        let f = write_temp_config("{}");
        let cfg = NerRecognizer::load_config_from_file(f.path(), "/m.onnx").unwrap();

        let defaults = NerConfig::default();
        assert_eq!(cfg.min_confidence, defaults.min_confidence);
        assert_eq!(cfg.max_seq_length, defaults.max_seq_length);
        // id2label falls back to defaults (no "id2label" key in JSON)
        assert_eq!(cfg.id2label.len(), defaults.id2label.len());
    }
}
