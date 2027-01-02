// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! Runtime loading of YAML pattern packs into a [`Recognizer`](crate::Recognizer).
//!
//! Callers name files or directories: the gateway under `packs.paths`, the
//! command line with `--pattern-pack`. Each YAML document follows the public pattern-pack schema shipped in
//! `/patterns/**/*.yaml`. Patterns are compiled once at load time; a single
//! bad third-party regex is skipped (and reported) rather than taking the
//! process down.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;

use crate::recognizers::word_edges::{RelaxedWordEdges, WordEdgeRegex, SHARED_DELIMITER};
use crate::types::{EntityType, RecognizerResult};
use crate::{ceil_char_boundary, floor_char_boundary, Recognizer};

fn default_true() -> bool {
    true
}

fn default_confidence() -> f32 {
    0.5
}

/// Errors raised while discovering or parsing pattern packs.
#[derive(Debug, Error)]
pub enum PackError {
    /// A configured path does not exist on disk.
    #[error("pattern pack path does not exist: {0}")]
    PathNotFound(PathBuf),

    /// The path could not be read.
    #[error("failed to read pattern pack {path}: {source}")]
    Io {
        /// Path that failed.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// YAML contents could not be deserialized.
    #[error("failed to parse pattern pack {origin}: {message}")]
    Parse {
        /// File path or logical origin label.
        origin: String,
        /// Human-readable parse failure.
        message: String,
    },
}

/// The loader once lived in the gateway. Its warnings keep that name, so that a log
/// filter for the gateway still shows them.
const LOG_TARGET: &str = "redact_gateway::packs";

impl PackError {
    fn log(&self, path_index: Option<usize>, file_index: Option<usize>) {
        let (kind, message) = match self {
            Self::PathNotFound(_) => ("missing", "pattern pack path does not exist"),
            Self::Io { .. } => ("io", "could not read pattern pack"),
            Self::Parse { .. } => return,
        };
        tracing::warn!(
            target: LOG_TARGET,
            component = "pattern_pack",
            setting = "packs.paths",
            kind,
            path_index,
            file_index,
            "{message}"
        );
    }
}

/// Summary of a [`load_packs`] invocation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackLoadReport {
    /// Number of YAML pack documents successfully parsed.
    pub packs_loaded: usize,
    /// Number of enabled patterns whose regex compiled.
    pub patterns_loaded: usize,
    /// Number of patterns skipped (invalid regex, or similar).
    pub patterns_skipped: usize,
    /// Absolute or relative paths of pack files that contributed patterns.
    pub sources: Vec<PathBuf>,
    /// Non-fatal problems encountered while loading.
    pub errors: Vec<String>,
}

/// A deserialized YAML pattern pack document.
///
/// Unknown top-level fields are ignored so third-party packs can carry
/// extra metadata without breaking the loader.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct PatternPack {
    /// Optional logical name; when absent, loaders derive one from the
    /// file stem or the `origin` argument to [`load_pack_str`].
    #[serde(default)]
    pub name: Option<String>,
    /// Schema / pack format version.
    #[serde(default)]
    pub version: Option<String>,
    /// Framework label (for example `"UK-GDPR"`).
    #[serde(default)]
    pub framework: Option<String>,
    /// Jurisdiction label.
    #[serde(default)]
    pub jurisdiction: Option<String>,
    /// Human-readable description.
    #[serde(default)]
    pub description: Option<String>,
    /// Last-updated date string from the pack author.
    #[serde(default)]
    pub last_updated: Option<String>,
    /// Pattern entries in this pack.
    #[serde(default)]
    pub patterns: Vec<PatternDefinition>,
}

/// A single detection pattern inside a [`PatternPack`].
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct PatternDefinition {
    /// Stable pattern identifier (required).
    pub id: String,
    /// Regular expression source (required).
    pub regex: String,
    /// Display name.
    #[serde(default)]
    pub name: Option<String>,
    /// Coarse category from the pack author (for example `"contact"`).
    #[serde(default)]
    pub category: Option<String>,
    /// Explicit entity type override (for example `"EMAIL_ADDRESS"`).
    #[serde(default)]
    pub entity_type: Option<String>,
    /// Detection confidence in `[0.0, 1.0]`. Defaults to `0.5`.
    #[serde(default = "default_confidence")]
    pub confidence: f32,
    /// Human-readable description.
    #[serde(default)]
    pub description: Option<String>,
    /// Illustrative matches.
    #[serde(default)]
    pub examples: Vec<String>,
    /// Suggested replacement token.
    #[serde(default)]
    pub replacement: Option<String>,
    /// When `false`, the pattern is ignored at load time. Defaults to `true`.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional entropy gate. Only `"generic"` is accepted; those rules call
    /// [`crate::evaluate_generic_candidate`] and cannot skip the LHS
    /// keyword / denylist / exclusion checks.
    #[serde(default)]
    pub entropy: Option<String>,
    /// When set, the match span is capture group `n` instead of the full
    /// match. Use this for rules that consume a trailing delimiter in place
    /// of lookaround. Do not set it on patterns whose group 1 is structural
    /// (MAC, IBAN, phone area codes).
    #[serde(default)]
    pub value_group: Option<usize>,
}

/// Resolve the [`EntityType`] for a pattern definition.
///
/// Resolution order:
/// 1. Explicit `entity_type` field, passed through [`EntityType::from`].
/// 2. Heuristic derived from `id`: strip a known scope prefix
///    (`global_`, `sec_`, `uk_`, `us_`, `hipaa_`, `ccpa_`), apply the
///    alias table below, then [`EntityType::from`].
/// 3. Fallback: uppercase `id` (or `category` when `id` is empty) via
///    [`EntityType::from`], which yields a built-in variant when the name
///    matches and [`EntityType::Custom`] otherwise.
///
/// Alias highlights (stem → entity name): `email` → `EMAIL_ADDRESS`,
/// `phone*` → `PHONE_NUMBER` (or `UK_PHONE_NUMBER` when the id is
/// `uk_phone`), `credit_card` → `CREDIT_CARD`, `iban` → `IBAN_CODE`,
/// `ssn` → `US_SSN`, `ni_number` → `UK_NINO`, `nhs_number` → `UK_NHS`,
/// `aws_access_key` → `AWS_ACCESS_KEY`, `github_token` → `GITHUB_TOKEN`,
/// `slack_token` → `SLACK_TOKEN`, `stripe_key` → `STRIPE_API_KEY`,
/// `jwt_token` → `JWT_TOKEN`, `ssh_private_key` → `PRIVATE_KEY`,
/// `db_connection_string` / `jdbc_url` → `DATABASE_CONNECTION_STRING`.
pub fn entity_type_for_pattern(def: &PatternDefinition) -> EntityType {
    if let Some(ref explicit) = def.entity_type {
        return EntityType::from(explicit.clone());
    }

    let id = def.id.as_str();
    if id.is_empty() {
        if let Some(ref category) = def.category {
            return EntityType::from(category.to_ascii_uppercase());
        }
        return EntityType::from("UNKNOWN".to_string());
    }

    if let Some(name) = alias_for_id(id) {
        return EntityType::from(name.to_string());
    }

    let stem = strip_scope_prefix(id);
    if let Some(name) = alias_for_stem(stem, id) {
        return EntityType::from(name.to_string());
    }

    EntityType::from(stem.to_ascii_uppercase())
}

fn strip_scope_prefix(id: &str) -> &str {
    for prefix in ["global_", "sec_", "uk_", "us_", "hipaa_", "ccpa_"] {
        if let Some(rest) = id.strip_prefix(prefix) {
            if !rest.is_empty() {
                return rest;
            }
        }
    }
    id
}

fn alias_for_id(id: &str) -> Option<&'static str> {
    Some(match id {
        "uk_phone" => "UK_PHONE_NUMBER",
        "uk_ni_number" => "UK_NINO",
        "uk_nhs_number" => "UK_NHS",
        "uk_passport" => "UK_PASSPORT_NUMBER",
        "uk_driving_licence" => "UK_DRIVER_LICENSE",
        "uk_postcode" => "UK_POSTCODE",
        "uk_sort_code" => "UK_SORT_CODE",
        "uk_company_number" => "UK_COMPANY_NUMBER",
        "ccpa_drivers_license" | "hipaa_certificate_numbers" => "US_DRIVER_LICENSE",
        "ccpa_ssn" | "hipaa_ssn" => "US_SSN",
        "ccpa_zip_code" | "hipaa_zip_code" => "US_ZIP_CODE",
        "hipaa_mrn" | "ccpa_medical_record" => "MEDICAL_RECORD_NUMBER",
        "sec_webhook_url" => "SLACK_WEBHOOK",
        _ => return None,
    })
}

fn alias_for_stem(stem: &str, full_id: &str) -> Option<&'static str> {
    Some(match stem {
        "email" => "EMAIL_ADDRESS",
        "phone" | "phone_intl" | "phone_common" => {
            if full_id.starts_with("uk_") {
                "UK_PHONE_NUMBER"
            } else {
                "PHONE_NUMBER"
            }
        }
        "credit_card" => "CREDIT_CARD",
        "iban" => "IBAN_CODE",
        "ipv4" | "ipv6" | "ip_address" | "ip_addresses" => "IP_ADDRESS",
        "mac_address" => "MAC_ADDRESS",
        "url" | "web_urls" => "URL",
        "domain" => "DOMAIN_NAME",
        "full_name" | "name" => "PERSON",
        "uuid" => "GUID",
        "hash_md5" => "MD5_HASH",
        "hash_sha256" => "SHA256_HASH",
        "ssn" => "US_SSN",
        "aws_access_key" => "AWS_ACCESS_KEY",
        "github_token" => "GITHUB_TOKEN",
        "slack_token" => "SLACK_TOKEN",
        "stripe_key" => "STRIPE_API_KEY",
        "google_api_key" => "GOOGLE_API_KEY",
        "jwt_token" => "JWT_TOKEN",
        "ssh_private_key" => "PRIVATE_KEY",
        "db_connection_string" | "jdbc_url" => "DATABASE_CONNECTION_STRING",
        "ni_number" => "UK_NINO",
        "nhs_number" => "UK_NHS",
        "passport" => "PASSPORT_NUMBER",
        "driving_licence" | "drivers_license" => "US_DRIVER_LICENSE",
        "postcode" => "UK_POSTCODE",
        "sort_code" => "UK_SORT_CODE",
        "company_number" => "UK_COMPANY_NUMBER",
        "zip_code" => "US_ZIP_CODE",
        "medical_record" | "mrn" => "MEDICAL_RECORD_NUMBER",
        "bank_account" | "account_number" | "account_numbers" => "US_BANK_NUMBER",
        "dates" | "date_iso" | "date_common" => "DATE_TIME",
        "coordinates" | "address" => "LOCATION",
        _ => return None,
    })
}

/// Parse a YAML pattern pack from an in-memory string.
///
/// `origin` is used in error messages and, when the document has no
/// `name` field, becomes the pack's logical name.
///
/// Documents are parsed strictly. A pack that does not parse is reported
/// rather than repaired, because silently rewriting a pattern would change
/// what it matches.
///
/// # Errors
/// Returns a parse error when the YAML is invalid or does not match the pack schema.
pub fn load_pack_str(yaml: &str, origin: &str) -> Result<PatternPack, PackError> {
    load_pack_document(yaml, origin, None)
}

fn load_pack_document(
    yaml: &str,
    origin: &str,
    file_index: Option<usize>,
) -> Result<PatternPack, PackError> {
    let mut pack: PatternPack = serde_norway::from_str(yaml).map_err(|err| {
        let location = err.location();
        tracing::warn!(
            target: LOG_TARGET,
            component = "pattern_pack",
            setting = "packs.paths",
            kind = "parse",
            file_index,
            line = location.as_ref().map(serde_norway::Location::line),
            column = location.as_ref().map(serde_norway::Location::column),
            "could not parse pattern pack"
        );
        PackError::Parse {
            origin: origin.to_string(),
            message: err.to_string(),
        }
    })?;
    if pack.name.is_none() {
        pack.name = Some(pack_name_from_origin(origin));
    }
    Ok(pack)
}

fn pack_name_from_origin(origin: &str) -> String {
    let path = Path::new(origin);
    path.file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(origin)
        .to_string()
}

/// Load pattern packs from files and/or directories.
///
/// Each path may be a `*.yaml` / `*.yml` file or a directory (recursed in
/// sorted order). Non-YAML files inside directories are ignored. A missing
/// path is a hard [`PackError::PathNotFound`].
///
/// Returns [`None`] for the recognizer when zero patterns compiled
/// successfully.
///
/// Diagnostic indices start at one: `path_index` follows configuration order,
/// `file_index` follows the sorted, deduplicated YAML files, and `pattern_index`
/// follows the `patterns` list in that file, including disabled entries.
///
/// # Errors
/// Returns an error when a configured path is missing or discovery fails.
pub fn load_packs(
    paths: &[PathBuf],
) -> Result<(Option<PackRecognizer>, PackLoadReport), PackError> {
    let mut report = PackLoadReport::default();
    let mut compiled: Vec<CompiledPattern> = Vec::new();
    let mut pack_names: BTreeSet<String> = BTreeSet::new();

    let mut files = Vec::new();
    for (index, path) in paths.iter().enumerate() {
        collect_yaml_files(path, &mut files)
            .inspect_err(|error| error.log(Some(index + 1), None))?;
    }
    files.sort();
    files.dedup();

    for (index, file) in files.iter().enumerate() {
        let file_index = index + 1;
        match load_pack_file(
            file,
            file_index,
            &mut report,
            &mut compiled,
            &mut pack_names,
        ) {
            Ok(()) => {}
            Err(err) => {
                err.log(None, Some(file_index));
                report.errors.push(err.to_string());
            }
        }
    }

    if compiled.is_empty() {
        return Ok((None, report));
    }

    Ok((
        Some(PackRecognizer::from_compiled(
            pack_names.into_iter().collect(),
            compiled,
        )),
        report,
    ))
}

/// The settings a rule may have, as [`PatternDefinition`] reads them.
const RULE_SETTINGS: &[&str] = &[
    "id",
    "regex",
    "name",
    "category",
    "entity_type",
    "confidence",
    "description",
    "examples",
    "replacement",
    "enabled",
    "entropy",
    "value_group",
];

/// Load packs for a caller that has to know that every rule is there.
///
/// Like [`load_packs`], with one recognizer for each file, but no enabled rule
/// is silently skipped. An enabled rule that doesn't compile, unknown rule
/// settings, conflicting capture settings, possibly empty or repeated value
/// groups, files without enabled rules, and directories without packs are errors.
/// A consuming suffix after the value
/// requires a bounded regex and takes at most four bytes, unless the regex
/// requires a line or text start and no part of it can consume a line break.
/// Each file is read once, so what was checked is what runs.
///
/// These checks do not prove coverage or search cost. Keep a shared delimiter
/// outside the value group (`(?:^|%)([A-Z]{4}%)` can miss the next value), and bound
/// repetitions, including optional tails (`(X[^\n]*Z|X)` can rescan a long line).
///
/// # Errors
/// Returns the first problem found. It names the file and the rule.
pub fn load_packs_in_full(paths: &[PathBuf]) -> Result<Vec<PackRecognizer>, PackError> {
    let mut files = Vec::new();
    for path in paths {
        let before = files.len();
        collect_yaml_files(path, &mut files)?;
        if files.len() == before {
            return Err(unusable(path, "no pattern pack in it"));
        }
    }
    files.sort();
    files.dedup();
    let mut recognizers = Vec::with_capacity(files.len());
    for (index, file) in files.iter().enumerate() {
        let yaml = read_pack(file)?;
        check_rules(file, &yaml)?;
        let mut report = PackLoadReport::default();
        let mut compiled = Vec::new();
        let name = compile_pack(file, &yaml, index + 1, &mut report, &mut compiled)?;
        if let Some(problem) = report.errors.first() {
            return Err(unusable(file, problem));
        }
        if compiled.is_empty() {
            return Err(unusable(file, "no enabled pattern in it"));
        }
        recognizers.push(PackRecognizer::from_compiled(vec![name], compiled));
    }
    Ok(recognizers)
}

fn unusable(path: &Path, problem: &str) -> PackError {
    PackError::Parse {
        origin: path.display().to_string(),
        message: problem.to_string(),
    }
}

fn read_pack(file: &Path) -> Result<String, PackError> {
    fs::read_to_string(file).map_err(|source| PackError::Io {
        path: file.to_path_buf(),
        source,
    })
}

fn check_rules(file: &Path, yaml: &str) -> Result<(), PackError> {
    #[derive(Deserialize)]
    struct Rules {
        #[serde(default)]
        patterns: Vec<std::collections::BTreeMap<String, serde_norway::Value>>,
    }
    let pack: Rules = serde_norway::from_str(yaml).map_err(|e| unusable(file, &e.to_string()))?;
    for (index, rule) in pack.patterns.iter().enumerate() {
        let problem = |what: &str| unusable(file, &format!("rule {}: {what}", index + 1));
        if let Some(setting) = rule
            .keys()
            .find(|name| !RULE_SETTINGS.contains(&name.as_str()))
        {
            return Err(problem(&format!("unknown setting `{setting}`")));
        }
        let value_group = rule.get("value_group").filter(|v| !v.is_null());
        let entropy = rule
            .get("entropy")
            .filter(|v| !v.is_null() && v.as_str() != Some(""));
        // An entropy rule always takes the first group.
        let group = match (value_group, entropy) {
            (Some(_), Some(_)) => {
                return Err(problem("`value_group` and `entropy` exclude each other"))
            }
            (Some(group), None) => group.as_u64(),
            (None, Some(_)) => Some(1),
            (None, None) => Some(0),
        };
        let regex = rule.get("regex").and_then(serde_norway::Value::as_str);
        if let (Some(group), Some(regex)) = (group, regex) {
            if may_be_empty(regex, group) {
                return Err(problem("the value it takes may be empty"));
            }
            if may_hide_the_next(regex, group) {
                return Err(problem(
                    "a second value right behind the first could be missed: let at most 4 bytes \
                     follow the value, don't repeat its group, and give the rule a longest length, \
                     such as `{1,500}` instead of `+`",
                ));
            }
        }
    }
    Ok(())
}

/// Whether a match can leave `group` empty or unset, which would leave the value in
/// the text. Group 0 is the whole match. An expression that can't be read is
/// reported where it is compiled.
fn may_be_empty(regex: &str, group: u64) -> bool {
    use regex_syntax::hir::{Hir, HirKind};
    /// The least length of the group in any match, or `None` if one can lack it.
    fn least(hir: &Hir, group: u64) -> Option<usize> {
        match hir.kind() {
            HirKind::Capture(capture) if u64::from(capture.index) == group => {
                capture.sub.properties().minimum_len()
            }
            HirKind::Capture(capture) => least(&capture.sub, group),
            HirKind::Repetition(repeat) if repeat.min > 0 => least(&repeat.sub, group),
            HirKind::Concat(parts) => parts.iter().find_map(|part| least(part, group)),
            HirKind::Alternation(parts) => parts
                .iter()
                .map(|part| least(part, group))
                .collect::<Option<Vec<_>>>()
                .and_then(|lengths| lengths.into_iter().min()),
            _ => None,
        }
    }
    let Ok(hir) = regex_syntax::parse(regex) else {
        return false;
    };
    let least = if group == 0 {
        hir.properties().minimum_len()
    } else {
        least(&hir, group)
    };
    least.unwrap_or(0) == 0
}

/// Whether a match can take so much behind its value that the next value is missed.
/// The search starts again behind a value only if no more than a delimiter follows
/// it and the match has a longest length, and a repeated group gives its last value.
fn may_hide_the_next(regex: &str, group: u64) -> bool {
    use regex_syntax::hir::{Class, Hir, HirKind, Look};
    fn can_consume(hir: &Hir, ch: u8) -> bool {
        match hir.kind() {
            HirKind::Literal(literal) => literal.0.contains(&ch),
            HirKind::Class(Class::Bytes(class)) => class
                .iter()
                .any(|range| (range.start()..=range.end()).contains(&ch)),
            HirKind::Class(Class::Unicode(class)) => class
                .iter()
                .any(|range| (range.start()..=range.end()).contains(&char::from(ch))),
            kind => kind.subs().iter().any(|sub| can_consume(sub, ch)),
        }
    }
    /// The most bytes of a match behind the group: `None` if the group isn't in here,
    /// and `Some(None)` if there is no limit or the group can repeat.
    fn behind(hir: &Hir, group: u64, single_line: bool) -> Option<Option<usize>> {
        match hir.kind() {
            HirKind::Capture(capture) if u64::from(capture.index) == group => Some(Some(0)),
            HirKind::Capture(capture) => behind(&capture.sub, group, single_line),
            HirKind::Repetition(repeat) => behind(&repeat.sub, group, single_line)
                .map(|most| most.filter(|_| repeat.max == Some(1))),
            HirKind::Concat(parts) => parts.iter().enumerate().find_map(|(at, part)| {
                let inside = behind(part, group, single_line)?;
                if single_line {
                    return Some(inside);
                }
                Some(parts[at + 1..].iter().fold(inside, |sum, next| {
                    sum?.checked_add(next.properties().maximum_len()?)
                }))
            }),
            HirKind::Alternation(parts) => parts
                .iter()
                .filter_map(|part| behind(part, group, single_line))
                .reduce(|a, b| Some(a?.max(b?))),
            _ => None,
        }
    }
    if group == 0 {
        return false;
    }
    let Ok(hir) = regex_syntax::parse(regex) else {
        return false;
    };
    let prefix = hir.properties().look_set_prefix();
    let single_line = [Look::Start, Look::StartLF, Look::StartCRLF]
        .into_iter()
        .any(|anchor| {
            // A `\r` ends a line only for a rule in CRLF mode.
            prefix.contains(anchor)
                && !can_consume(&hir, b'\n')
                && (anchor != Look::StartCRLF || !can_consume(&hir, b'\r'))
        });
    match behind(&hir, group, single_line) {
        Some(Some(0)) | None => false,
        Some(Some(most)) => most > SHARED_DELIMITER || hir.properties().maximum_len().is_none(),
        Some(None) => true,
    }
}

fn collect_yaml_files(path: &Path, out: &mut Vec<PathBuf>) -> Result<(), PackError> {
    if !path.exists() {
        return Err(PackError::PathNotFound(path.to_path_buf()));
    }

    if path.is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }

    let mut entries = fs::read_dir(path)
        .map_err(|source| PackError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| PackError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let child = entry.path();
        if child.is_dir() {
            // Opt-in / quarantined trees are never auto-discovered, even when
            // the operator points CENSGATE_PATTERN_PACKS at the packs root.
            // An explicit file path still loads.
            if is_skipped_pack_dir(&child) {
                continue;
            }
            collect_yaml_files(&child, out)?;
        } else if is_yaml_path(&child) {
            out.push(child);
        }
    }
    Ok(())
}

fn is_yaml_path(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("yaml" | "yml")
    )
}

fn is_skipped_pack_dir(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some("optional" | "quarantine")
    )
}

fn load_pack_file(
    path: &Path,
    file_index: usize,
    report: &mut PackLoadReport,
    compiled: &mut Vec<CompiledPattern>,
    pack_names: &mut BTreeSet<String>,
) -> Result<(), PackError> {
    let yaml = read_pack(path)?;
    pack_names.insert(compile_pack(path, &yaml, file_index, report, compiled)?);
    report.packs_loaded += 1;
    report.sources.push(path.to_path_buf());
    Ok(())
}

/// Compile the rules of the pack in `yaml`, and return its name.
fn compile_pack(
    path: &Path,
    yaml: &str,
    file_index: usize,
    report: &mut PackLoadReport,
    compiled: &mut Vec<CompiledPattern>,
) -> Result<String, PackError> {
    let origin = path.display().to_string();
    let pack = load_pack_document(yaml, &origin, Some(file_index))?;
    let pack_name = pack
        .name
        .clone()
        .unwrap_or_else(|| pack_name_from_origin(&origin));
    compile_pack_patterns(&pack_name, &pack, file_index, report, compiled);
    Ok(pack_name)
}

fn compile_pack_patterns(
    pack_name: &str,
    pack: &PatternPack,
    file_index: usize,
    report: &mut PackLoadReport,
    compiled: &mut Vec<CompiledPattern>,
) {
    for (index, pattern) in pack.patterns.iter().enumerate() {
        let pattern_index = index + 1;
        if !pattern.enabled {
            continue;
        }
        let entropy_generic = match pattern.entropy.as_deref() {
            None | Some("") => false,
            Some("generic") => true,
            Some(other) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    component = "pattern_pack",
                    field = "entropy",
                    kind = "unsupported_mode",
                    file_index,
                    pattern_index,
                    "skipping pattern with unknown entropy mode"
                );
                report.patterns_skipped += 1;
                report.errors.push(format!(
                    "pack `{pack_name}` pattern `{}`: unknown entropy `{other}` (only `generic` is supported)",
                    pattern.id
                ));
                continue;
            }
        };
        match WordEdgeRegex::new(&pattern.regex) {
            Ok(regex) => {
                if entropy_generic && regex.original().captures_len() < 2 {
                    tracing::warn!(
                        target: LOG_TARGET,
                        component = "pattern_pack",
                        field = "regex",
                        kind = "missing_capture_group",
                        file_index,
                        pattern_index,
                        "skipping entropy:generic pattern without capture group 1"
                    );
                    report.patterns_skipped += 1;
                    report.errors.push(format!(
                        "pack `{pack_name}` pattern `{}`: entropy: generic requires a value-only capture group 1",
                        pattern.id
                    ));
                    continue;
                }
                if let Some(group) = pattern.value_group {
                    if group == 0 || group >= regex.original().captures_len() {
                        tracing::warn!(
                            target: LOG_TARGET,
                            component = "pattern_pack",
                            field = "value_group",
                            kind = "out_of_range",
                            file_index,
                            pattern_index,
                            "skipping pattern with invalid value_group"
                        );
                        report.patterns_skipped += 1;
                        report.errors.push(format!(
                            "pack `{pack_name}` pattern `{}`: value_group {group} is out of range",
                            pattern.id
                        ));
                        continue;
                    }
                }
                compiled.push(CompiledPattern {
                    pack_name: pack_name.to_string(),
                    pattern_id: pattern.id.clone(),
                    entity_type: entity_type_for_pattern(pattern),
                    regex,
                    confidence: pattern.confidence.clamp(0.0, 1.0),
                    entropy_generic,
                    value_group: pattern.value_group,
                });
                report.patterns_loaded += 1;
            }
            Err(err) => {
                tracing::warn!(
                    target: LOG_TARGET,
                    component = "pattern_pack",
                    field = "regex",
                    kind = "invalid_regex",
                    file_index,
                    pattern_index,
                    "skipping pattern with invalid regex"
                );
                report.patterns_skipped += 1;
                report.errors.push(format!(
                    "pack `{pack_name}` pattern `{}`: invalid regex: {err}",
                    pattern.id
                ));
            }
        }
    }
}

#[derive(Clone)]
struct CompiledPattern {
    pack_name: String,
    pattern_id: String,
    entity_type: EntityType,
    regex: WordEdgeRegex,
    confidence: f32,
    entropy_generic: bool,
    value_group: Option<usize>,
}

impl fmt::Debug for CompiledPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledPattern")
            .field("pack_name", &self.pack_name)
            .field("pattern_id", &self.pattern_id)
            .field("entity_type", &self.entity_type)
            .field("regex", &self.regex.original().as_str())
            .field("confidence", &self.confidence)
            .field("entropy_generic", &self.entropy_generic)
            .field("value_group", &self.value_group)
            .finish()
    }
}

/// Recognizer backed by one or more loaded YAML pattern packs.
#[derive(Debug, Clone)]
pub struct PackRecognizer {
    recognizer_name: String,
    pack_names: Vec<String>,
    patterns: Vec<CompiledPattern>,
    supported_entities: Vec<EntityType>,
    min_score: f32,
}

impl PackRecognizer {
    fn from_compiled(pack_names: Vec<String>, patterns: Vec<CompiledPattern>) -> Self {
        let supported_entities = unique_entities(&patterns);
        Self {
            recognizer_name: "pack_recognizer".to_string(),
            pack_names,
            patterns,
            supported_entities,
            min_score: 0.0,
        }
    }

    /// Logical names of packs currently included in this recognizer.
    pub fn pack_names(&self) -> &[String] {
        &self.pack_names
    }

    /// Keep only patterns that belong to the named packs.
    ///
    /// An empty `names` slice keeps every pack (no-op filter). Unknown names
    /// are ignored.
    pub fn with_only_packs(mut self, names: &[String]) -> Self {
        if names.is_empty() {
            return self;
        }
        let allowed: BTreeSet<&str> = names.iter().map(String::as_str).collect();
        self.patterns
            .retain(|p| allowed.contains(p.pack_name.as_str()));
        self.pack_names.retain(|n| allowed.contains(n.as_str()));
        self.supported_entities = unique_entities(&self.patterns);
        self
    }

    /// Override the minimum confidence score applied during analysis.
    pub fn with_min_score(mut self, min_score: f32) -> Self {
        self.min_score = min_score.clamp(0.0, 1.0);
        self
    }

    /// Number of compiled patterns currently active.
    pub fn pattern_count(&self) -> usize {
        self.patterns.len()
    }
}

fn unique_entities(patterns: &[CompiledPattern]) -> Vec<EntityType> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for pattern in patterns {
        let key = pattern.entity_type.as_str().to_string();
        if seen.insert(key) {
            out.push(pattern.entity_type.clone());
        }
    }
    out
}

impl Recognizer for PackRecognizer {
    fn name(&self) -> &str {
        &self.recognizer_name
    }

    fn supported_entities(&self) -> &[EntityType] {
        &self.supported_entities
    }

    fn analyze(&self, text: &str, language: &str) -> anyhow::Result<Vec<RecognizerResult>> {
        let (mut results, supplemental) = self.analyze_with_supplemental(text, language)?;
        results.extend(supplemental);
        Ok(results)
    }

    fn analyze_with_supplemental(
        &self,
        text: &str,
        _language: &str,
    ) -> anyhow::Result<(Vec<RecognizerResult>, Vec<RecognizerResult>)> {
        let mut primary = Vec::new();
        let mut supplemental = Vec::new();
        let edges = RelaxedWordEdges::new(text);
        for pattern in &self.patterns {
            if !pattern.entropy_generic && pattern.confidence < self.min_score {
                continue;
            }
            let group = if pattern.entropy_generic {
                1
            } else {
                pattern.value_group.unwrap_or(0)
            };
            let relaxed = !edges.is_empty()
                && !matches!(
                    pattern.entity_type.as_str(),
                    "US_ZIP_CODE" | "DOMAIN_NAME" | "PROCEDURE_CODES"
                );
            for (search_edges, results) in std::iter::once((None, &mut primary))
                .chain(relaxed.then_some((Some(&edges), &mut supplemental)))
            {
                for matched in pattern.regex.matches(text, group, false, search_edges) {
                    let score = if pattern.entropy_generic {
                        let lhs = lhs_from_prefix(&text[..matched.start()]);
                        let surrounding_start =
                            floor_char_boundary(text, matched.start().saturating_sub(24));
                        let surrounding_end =
                            ceil_char_boundary(text, (matched.end() + 24).min(text.len()));
                        let surrounding = &text[surrounding_start..surrounding_end];
                        let Some(score) =
                            crate::evaluate_generic_candidate(matched.as_str(), lhs, surrounding)
                        else {
                            continue;
                        };
                        score
                    } else {
                        pattern.confidence
                    };
                    if score < self.min_score {
                        continue;
                    }
                    results.push(
                        RecognizerResult::new(
                            pattern.entity_type.clone(),
                            matched.start(),
                            matched.end(),
                            score,
                            self.name(),
                        )
                        .with_text(text)
                        .with_context(serde_json::json!({
                            "pack": pattern.pack_name,
                            "pattern_id": pattern.pattern_id,
                        })),
                    );
                }
            }
        }
        Ok((primary, supplemental))
    }

    fn min_score(&self) -> f32 {
        self.min_score
    }

    fn supports_language(&self, _language: &str) -> bool {
        true
    }
}

/// Last identifier-like token in the text immediately before a captured value.
fn lhs_from_prefix(prefix: &str) -> &str {
    let trimmed = prefix
        .trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '=' | ':' | '"' | '\'' | ','));
    let bytes = trimmed.as_bytes();
    let mut i = bytes.len();
    while i > 0 {
        let b = bytes[i - 1];
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.') {
            i -= 1;
        } else {
            break;
        }
    }
    &trimmed[i..]
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PACK: &str = r#"
version: "1.0"
framework: "Test"
patterns:
  - id: "global_email"
    name: "Email"
    category: "contact"
    regex: '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'
    confidence: 0.95
    enabled: true
  - id: "disabled_thing"
    regex: 'DISABLED'
    enabled: false
  - id: "low_conf"
    regex: 'LOWCONF'
    confidence: 0.2
    enabled: true
"#;

    #[test]
    fn parses_schema_with_defaults() {
        let pack = load_pack_str(
            r#"
patterns:
  - id: "only_required"
    regex: 'abc'
"#,
            "inline",
        )
        .unwrap();
        assert_eq!(pack.name.as_deref(), Some("inline"));
        assert_eq!(pack.patterns.len(), 1);
        let p = &pack.patterns[0];
        assert!(p.enabled);
        assert!((p.confidence - 0.5).abs() < f32::EPSILON);
    }

    #[test]
    fn ignores_unknown_top_level_metadata() {
        let pack = load_pack_str(
            r#"
version: "1.0"
author: "third-party"
custom_meta: { foo: 1 }
patterns:
  - id: "x"
    regex: 'x'
"#,
            "custom.yaml",
        )
        .unwrap();
        assert_eq!(pack.patterns[0].id, "x");
    }

    #[test]
    fn disabled_patterns_are_not_compiled() {
        let pack = load_pack_str(SAMPLE_PACK, "sample").unwrap();
        let mut report = PackLoadReport::default();
        let mut compiled = Vec::new();
        compile_pack_patterns("sample", &pack, 1, &mut report, &mut compiled);
        assert_eq!(report.patterns_loaded, 2);
        assert!(compiled.iter().all(|p| p.pattern_id != "disabled_thing"));
        let recognizer = PackRecognizer::from_compiled(vec!["sample".into()], compiled);
        let hits = recognizer.analyze("DISABLED LOWCONF", "en").unwrap();
        assert!(hits.iter().all(|h| h.text.as_deref() != Some("DISABLED")));
        assert!(hits.iter().any(|h| h.text.as_deref() == Some("LOWCONF")));
    }

    #[test]
    fn invalid_regex_is_skipped_and_reported() {
        let pack = load_pack_str(
            r#"
patterns:
  - id: "bad"
    regex: '(unclosed'
  - id: "good"
    regex: 'ok'
"#,
            "badpack",
        )
        .unwrap();
        let mut report = PackLoadReport::default();
        let mut compiled = Vec::new();
        compile_pack_patterns("badpack", &pack, 1, &mut report, &mut compiled);
        assert_eq!(report.patterns_loaded, 1);
        assert_eq!(report.patterns_skipped, 1);
        assert_eq!(compiled.len(), 1);
        assert!(!report.errors.is_empty());
    }

    #[test]
    fn entity_type_mapping_uses_explicit_field() {
        let def = PatternDefinition {
            id: "global_email".into(),
            regex: "x".into(),
            name: None,
            category: Some("contact".into()),
            entity_type: Some("CREDIT_CARD".into()),
            confidence: 0.9,
            description: None,
            examples: vec![],
            replacement: None,
            enabled: true,
            entropy: None,
            value_group: None,
        };
        assert_eq!(entity_type_for_pattern(&def), EntityType::CreditCard);
    }

    #[test]
    fn entity_type_mapping_from_id_aliases() {
        let email = PatternDefinition {
            id: "global_email".into(),
            regex: "x".into(),
            name: None,
            category: Some("contact".into()),
            entity_type: None,
            confidence: 0.9,
            description: None,
            examples: vec![],
            replacement: None,
            enabled: true,
            entropy: None,
            value_group: None,
        };
        assert_eq!(entity_type_for_pattern(&email), EntityType::EmailAddress);

        let aws = PatternDefinition {
            id: "sec_aws_access_key".into(),
            regex: "x".into(),
            name: None,
            category: None,
            entity_type: None,
            confidence: 0.9,
            description: None,
            examples: vec![],
            replacement: None,
            enabled: true,
            entropy: None,
            value_group: None,
        };
        assert_eq!(entity_type_for_pattern(&aws), EntityType::AwsAccessKey);

        let nino = PatternDefinition {
            id: "uk_ni_number".into(),
            regex: "x".into(),
            name: None,
            category: None,
            entity_type: None,
            confidence: 0.9,
            description: None,
            examples: vec![],
            replacement: None,
            enabled: true,
            entropy: None,
            value_group: None,
        };
        assert_eq!(entity_type_for_pattern(&nino), EntityType::UkNino);

        let generic = PatternDefinition {
            id: "sec_generic_api_key".into(),
            regex: "x".into(),
            name: None,
            category: None,
            entity_type: None,
            confidence: 0.9,
            description: None,
            examples: vec![],
            replacement: None,
            enabled: true,
            entropy: None,
            value_group: None,
        };
        assert_ne!(
            entity_type_for_pattern(&generic),
            EntityType::PrivateKey,
            "generic api_key must not alias to PRIVATE_KEY"
        );
    }

    #[test]
    fn min_confidence_filters_low_scoring_patterns() {
        let pack = load_pack_str(SAMPLE_PACK, "sample").unwrap();
        let mut report = PackLoadReport::default();
        let mut compiled = Vec::new();
        compile_pack_patterns("sample", &pack, 1, &mut report, &mut compiled);
        let recognizer =
            PackRecognizer::from_compiled(vec!["sample".into()], compiled).with_min_score(0.5);
        let text = "user@example.com LOWCONF";
        let hits = recognizer.analyze(text, "en").unwrap();
        assert!(hits
            .iter()
            .any(|h| h.entity_type == EntityType::EmailAddress));
        assert!(hits.iter().all(|h| h.text.as_deref() != Some("LOWCONF")));
        assert!((recognizer.min_score() - 0.5).abs() < f32::EPSILON);
    }

    #[test]
    fn with_only_packs_filters_by_pack_name() {
        let mut report = PackLoadReport::default();
        let mut compiled = Vec::new();
        let a = load_pack_str(
            r#"
patterns:
  - id: "global_email"
    regex: 'A_ONLY'
"#,
            "pack_a",
        )
        .unwrap();
        let b = load_pack_str(
            r#"
patterns:
  - id: "global_email"
    regex: 'B_ONLY'
"#,
            "pack_b",
        )
        .unwrap();
        compile_pack_patterns("pack_a", &a, 1, &mut report, &mut compiled);
        compile_pack_patterns("pack_b", &b, 2, &mut report, &mut compiled);
        let recognizer =
            PackRecognizer::from_compiled(vec!["pack_a".into(), "pack_b".into()], compiled)
                .with_only_packs(&["pack_a".to_string()]);
        assert_eq!(recognizer.pack_names(), &["pack_a".to_string()]);
        let hits = recognizer.analyze("A_ONLY B_ONLY", "en").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].text.as_deref(), Some("A_ONLY"));

        let keep_all = PackRecognizer::from_compiled(vec!["pack_a".into(), "pack_b".into()], {
            let mut report = PackLoadReport::default();
            let mut compiled = Vec::new();
            compile_pack_patterns("pack_a", &a, 1, &mut report, &mut compiled);
            compile_pack_patterns("pack_b", &b, 2, &mut report, &mut compiled);
            compiled
        })
        .with_only_packs(&[]);
        assert_eq!(keep_all.pack_names().len(), 2);
    }

    #[test]
    fn requires_id_and_regex() {
        let err = load_pack_str(
            r#"
patterns:
  - name: "missing id"
    regex: 'x'
"#,
            "bad",
        )
        .unwrap_err();
        assert!(matches!(err, PackError::Parse { .. }));
    }

    #[test]
    fn a_quote_inside_a_single_quoted_regex_is_doubled_per_yaml() {
        let pack = load_pack_str(
            r#"
patterns:
  - id: "sec_password_field"
    regex: '\b(?:password|secret)["\s:=]+([^\s"'']{8,})\b'
"#,
            "creds",
        )
        .unwrap();
        assert_eq!(pack.patterns.len(), 1);
        assert!(pack.patterns[0].regex.contains(r#"[^\s"']"#));
        WordEdgeRegex::new(&pack.patterns[0].regex).expect("regex compiles");
    }

    #[test]
    fn a_malformed_document_is_reported_rather_than_repaired() {
        // A stray `'` inside a single-quoted scalar is invalid YAML. Repairing
        // it in the loader would silently change what the pattern matches.
        let err = load_pack_str(
            r#"
patterns:
  - id: "broken"
    regex: '([^\s"\']{8,})'
"#,
            "creds",
        )
        .unwrap_err();
        assert!(matches!(err, PackError::Parse { .. }));
    }

    #[test]
    fn entropy_generic_requires_capture_group_and_runs_the_shared_gate() {
        let pack = load_pack_str(
            r#"
patterns:
  - id: "opt_generic_assignment"
    entity_type: "GENERIC_SECRET"
    entropy: generic
    regex: '(?i)(?:api_key|client_secret|access_token|checksum)\s*[:=]\s*([A-Za-z0-9+/=_-]{20,128})'
    confidence: 0.7
  - id: "opt_named_prefix"
    entity_type: "SHOPIFY_ACCESS_TOKEN"
    regex: '\bshpat_[a-fA-F0-9]{32}\b'
    confidence: 0.95
"#,
            "providers",
        )
        .unwrap();
        let mut report = PackLoadReport::default();
        let mut compiled = Vec::new();
        compile_pack_patterns("providers", &pack, 1, &mut report, &mut compiled);
        assert_eq!(report.patterns_loaded, 2);
        let recognizer = PackRecognizer::from_compiled(vec!["providers".into()], compiled);

        let body = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let secret = format!("api_key={body}");
        let hits = recognizer.analyze(&secret, "en").unwrap();
        assert!(
            hits.iter()
                .any(|h| h.entity_type == EntityType::GenericSecret),
            "secret-LHS assignment must pass the generic gate: {hits:?}"
        );

        let digest = format!("checksum={body}");
        let digest_hits = recognizer.analyze(&digest, "en").unwrap();
        assert!(
            digest_hits
                .iter()
                .all(|h| h.entity_type != EntityType::GenericSecret),
            "digest-LHS must not emit via entropy:generic: {digest_hits:?}"
        );

        let named = format!("shpat_{}", "a".repeat(32));
        let named_hits = recognizer.analyze(&named, "en").unwrap();
        assert!(
            named_hits
                .iter()
                .any(|h| matches!(h.entity_type, EntityType::Custom(ref n) if n == "SHOPIFY_ACCESS_TOKEN")),
            "named-prefix pack rules must not go through the generic scorer: {named_hits:?}"
        );
    }

    #[test]
    fn non_entropy_keeps_full_match_unless_value_group_is_set() {
        let pack = load_pack_str(
            r#"
patterns:
  - id: "mac"
    regex: '\b([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})\b'
    confidence: 0.95
  - id: "grafana"
    regex: '\b(glc_[A-Za-z0-9+/]{32,400}={0,2})(?:\s|$|[^A-Za-z0-9+/=])'
    value_group: 1
    confidence: 0.90
"#,
            "spans",
        )
        .unwrap();
        let mut report = PackLoadReport::default();
        let mut compiled = Vec::new();
        compile_pack_patterns("spans", &pack, 1, &mut report, &mut compiled);
        assert_eq!(report.patterns_loaded, 2);
        let recognizer = PackRecognizer::from_compiled(vec!["spans".into()], compiled);

        let mac = "00:1B:44:11:3A:B7";
        let mac_hits = recognizer.analyze(mac, "en").unwrap();
        assert_eq!(mac_hits.len(), 1);
        assert_eq!(&mac[mac_hits[0].start..mac_hits[0].end], mac);

        let grafana = format!("glc_{},", "A".repeat(40));
        let grafana_hits = recognizer.analyze(&grafana, "en").unwrap();
        assert_eq!(grafana_hits.len(), 1);
        assert_eq!(
            &grafana[grafana_hits[0].start..grafana_hits[0].end],
            grafana.trim_end_matches(',')
        );
    }

    #[test]
    fn entropy_generic_analyze_requires_capture_group_1() {
        let compiled = vec![CompiledPattern {
            pack_name: "providers".into(),
            pattern_id: "no_group".into(),
            entity_type: EntityType::GenericSecret,
            regex: WordEdgeRegex::new(r"(?i)api_key\s*[:=]\s*[A-Za-z0-9+/=_-]{20,128}").unwrap(),
            confidence: 0.7,
            entropy_generic: true,
            value_group: None,
        }];
        let recognizer = PackRecognizer::from_compiled(vec!["providers".into()], compiled);
        let body = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let hits = recognizer
            .analyze(&format!("api_key={body}"), "en")
            .unwrap();
        assert!(
            hits.is_empty(),
            "entropy:generic must not fall back to group 0: {hits:?}"
        );
    }

    #[test]
    fn entropy_generic_without_capture_group_is_skipped() {
        let pack = load_pack_str(
            r#"
patterns:
  - id: "no_group"
    entropy: generic
    regex: '[A-Za-z0-9]{20,}'
  - id: "unknown_mode"
    entropy: shannon
    regex: '([A-Za-z0-9]{20,})'
"#,
            "bad-entropy",
        )
        .unwrap();
        let mut report = PackLoadReport::default();
        let mut compiled = Vec::new();
        compile_pack_patterns("bad-entropy", &pack, 1, &mut report, &mut compiled);
        assert_eq!(report.patterns_loaded, 0);
        assert_eq!(report.patterns_skipped, 2);
        assert!(report.errors.iter().any(|e| e.contains("capture group 1")));
        assert!(report.errors.iter().any(|e| e.contains("unknown entropy")));
    }
}
