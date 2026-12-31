// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

use super::word_edges::{RelaxedWordEdges, WordEdgeRegex};
use super::{validation::validate_entity, Recognizer, RecognizerResult};
use crate::types::EntityType;
use anyhow::Result;
use lazy_static::lazy_static;
use std::collections::HashMap;
use std::ops::Range;

const CREDIT_CARD_SCORE: f32 = 0.9;
const CARD_GROUP_TAILS: &[&[usize]] = &[&[4, 4, 4, 3], &[4, 4, 4], &[6, 5]];

/// A built-in detection pattern expressed as data.
///
/// Secrets are kept in a flat table rather than as imperative registration
/// calls so the full set can be reviewed at a glance and mirrored by an
/// external pattern pack without touching detection logic.
struct SecretPattern {
    entity_type: EntityType,
    regex: &'static str,
    score: f32,
}

/// Built-in secret/credential detection patterns.
///
/// These are anchored/prefixed patterns only (e.g. `AKIA...`, `ghp_...`,
/// `sk-ant-...`) chosen for high precision. Generic catch-alls like
/// `api_key=...` or `password=...` are deliberately excluded here;
/// those go through `GenericSecretRecognizer` (entropy-gated).
const SECRET_PATTERNS: &[SecretPattern] = &[
    SecretPattern {
        entity_type: EntityType::PrivateKey,
        regex: r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----",
        score: 0.98,
    },
    SecretPattern {
        entity_type: EntityType::JwtToken,
        regex: r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*",
        score: 0.90,
    },
    SecretPattern {
        entity_type: EntityType::AwsAccessKey,
        regex: r"\b(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[0-9A-Z]{16}\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::AwsAccessKey,
        // Padding `=` is not a word character, so a trailing `\b` drops the
        // pad and can emit a truncated token. Capture the full key; the
        // trailing delimiter is not part of the span.
        regex: r"\b(ABSK[A-Za-z0-9+/]{109,269}={0,2})(?:\s|$|[^A-Za-z0-9+/=])",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::AwsAccessKey,
        regex: r"\bbedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::GithubToken,
        regex: r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::GitlabToken,
        regex: r"\bglpat-[A-Za-z0-9_-]{20}\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::GitlabToken,
        regex: r"\bglpat-[0-9a-zA-Z_-]{27,300}\.[0-9a-z]{2}[0-9a-z]{7}\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::GitlabToken,
        regex: r"\bglcbt-[0-9a-zA-Z]{1,5}_[0-9a-zA-Z_-]{20}\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::GitlabToken,
        regex: r"\bglagent-[A-Za-z0-9_-]{50}\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::GitlabToken,
        regex: r"\bgloas-[A-Za-z0-9_-]{64}\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::GitlabToken,
        regex: r"\bgldt-[A-Za-z0-9_-]{20}\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::GitlabToken,
        regex: r"\bglft-[A-Za-z0-9_-]{20}\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::GitlabToken,
        regex: r"\bglptt-[0-9a-fA-F]{40}\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::SlackToken,
        regex: r"\bxox[baprs]-[A-Za-z0-9-]{10,72}\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::SlackWebhook,
        regex: r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]{20,}",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::StripeApiKey,
        // Secret (`sk_`) and restricted (`rk_`) keys only. Publishable `pk_`
        // keys are designed to be embedded in client-side code and are not
        // secret, so redacting them is noise rather than protection.
        regex: r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,99}\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::GoogleApiKey,
        regex: r"\bAIza[0-9A-Za-z_-]{35}",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::OpenAiApiKey,
        // Two shapes, kept separate so neither has to be loose. Classic keys
        // are pure alphanumeric, so requiring that rules out ordinary
        // hyphenated identifiers (`sk-feature-branch-name`) that a combined
        // `[A-Za-z0-9_-]{20,}` would otherwise match. Project keys do contain
        // `-`/`_`, so they carry a longer minimum length instead.
        regex: r"\bsk-(?:proj-[A-Za-z0-9_-]{40,}|[A-Za-z0-9]{32,})",
        score: 0.90,
    },
    SecretPattern {
        entity_type: EntityType::AnthropicApiKey,
        regex: r"\bsk-ant-(?:api03-)?[A-Za-z0-9_-]{24,}",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::NpmToken,
        regex: r"\bnpm_[A-Za-z0-9]{36}\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::PyPiToken,
        regex: r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::SendGridApiKey,
        regex: r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::TwilioApiKey,
        regex: r"\bSK[0-9a-fA-F]{32}\b",
        score: 0.85,
    },
    SecretPattern {
        entity_type: EntityType::TelegramBotToken,
        regex: r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::HashicorpVaultToken,
        regex: r"\bhv[sbr]\.[A-Za-z0-9_-]{24,}",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::DatabaseConnectionString,
        // The trailing path/query are part of the connection string, so they
        // are captured too. Without them a redaction leaves `/dbname` and any
        // query parameters dangling after the placeholder.
        regex: r"\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|amqp|mssql)://[^:@/\s]+:[^@/\s]+@[^\s/]+(?:/[^\s?#]*)?(?:\?[^\s#]*)?",
        score: 0.90,
    },
    SecretPattern {
        entity_type: EntityType::HuggingFaceToken,
        regex: r"\b(?:hf_|api_org_)[A-Za-z]{34}\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::DatabricksToken,
        regex: r"\bdapi[0-9a-fA-F]{32}(?:-\d)?\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::DigitalOceanToken,
        regex: r"\bdo[por]_v1_[0-9a-fA-F]{64}\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::NotionApiKey,
        regex: r"\bntn_[0-9]{11}[A-Za-z0-9]{35}\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::PerplexityApiKey,
        regex: r"\bpplx-[A-Za-z0-9]{48}\b",
        score: 0.95,
    },
    SecretPattern {
        entity_type: EntityType::HttpBasicAuth,
        // The rust `regex` crate has no lookaround. Padding `=` is not a word
        // character, so a trailing `\b` misses canonically padded tokens.
        regex: r"(?i)\bBasic\s+([A-Za-z0-9+/]+={0,2})(?:\s|$|[^A-Za-z0-9+/=])",
        score: 0.95,
    },
];

/// Pattern-based recognizer using regex
#[derive(Debug, Clone)]
pub struct PatternRecognizer {
    name: String,
    patterns: HashMap<EntityType, Vec<CompiledPattern>>,
    min_score: f32,
}

#[derive(Debug, Clone)]
struct CompiledPattern {
    regex: WordEdgeRegex,
    score: f32,
    context_words: Vec<String>,
}

impl PatternRecognizer {
    /// Create a new pattern recognizer with default patterns
    pub fn new() -> Self {
        let mut recognizer = Self {
            name: "PatternRecognizer".to_string(),
            patterns: HashMap::new(),
            min_score: 0.5,
        };
        recognizer.load_default_patterns();
        recognizer
    }

    /// Create a new pattern recognizer with custom name
    pub fn with_name(name: impl Into<String>) -> Self {
        let mut recognizer = Self::new();
        recognizer.name = name.into();
        recognizer
    }

    /// Set minimum confidence score
    pub fn with_min_score(mut self, min_score: f32) -> Self {
        self.min_score = min_score;
        self
    }

    /// Add a custom pattern for an entity type
    pub fn add_pattern(
        &mut self,
        entity_type: EntityType,
        pattern: &str,
        score: f32,
    ) -> Result<()> {
        let regex = WordEdgeRegex::new(pattern)?;
        let compiled = CompiledPattern {
            regex,
            score,
            context_words: vec![],
        };
        self.patterns.entry(entity_type).or_default().push(compiled);
        Ok(())
    }

    /// Add a pattern with context words for score boosting
    pub fn add_pattern_with_context(
        &mut self,
        entity_type: EntityType,
        pattern: &str,
        score: f32,
        context_words: Vec<String>,
    ) -> Result<()> {
        let regex = WordEdgeRegex::new(pattern)?;
        let compiled = CompiledPattern {
            regex,
            score,
            context_words,
        };
        self.patterns.entry(entity_type).or_default().push(compiled);
        Ok(())
    }

    /// Load default patterns for common PII types
    fn load_default_patterns(&mut self) {
        // Email addresses. Explicit start/end classes instead of `\b`: CJK
        // letters are Unicode word characters, so `\b` does not fire between
        // 邮箱 and the local part. Group 1 is the address only. Check its right
        // boundary below without consuming the next address's separator.
        let _ = self.add_pattern(
            EntityType::EmailAddress,
            r"(?:^|[^A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})",
            0.8,
        );

        // Phone numbers (US/international format with separators)
        // Requires at least one separator or parentheses to avoid matching
        // consecutive digits in credit cards, ISBNs, etc.
        // Matches: (555) 123-4567, 555-123-4567, 555.123.4567, 555 123 4567
        // Does NOT match: 5551234567 (no separators - too prone to false positives)
        let _ = self.add_pattern(
            EntityType::PhoneNumber,
            r"\(\d{3}\)[-.\s]?\d{3}[-.\s]?\d{4}\b|\b\d{3}[-.\s]\d{3}[-.\s]?\d{4}\b",
            0.7,
        );

        // Credit cards: 13–19 digits, including space- or dash-separated
        // groups (Visa 4-4-4-4, Amex 4-6-5). Luhn runs on the stripped
        // digits. The start class excludes ASCII letters so a compact IBAN
        // body is not taken as a card; CJK still starts a match.
        let _ = self.add_pattern(
            EntityType::CreditCard,
            r"(?:^|[^0-9A-Za-z])((?:\d[ \-]?){12,18}\d)(?:[^0-9]|$)",
            CREDIT_CARD_SCORE,
        );

        // US SSN (simplified pattern - Rust regex doesn't support lookahead)
        // Pattern matches XXX-XX-XXXX format
        let _ = self.add_pattern(EntityType::UsSsn, r"\b\d{3}-\d{2}-\d{4}\b", 0.9);

        // IP Address (IPv4)
        let _ = self.add_pattern(
            EntityType::IpAddress,
            r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b",
            0.8,
        );

        // URL
        let _ = self.add_pattern(
            EntityType::Url,
            r"\b(?:https?://|www\.)[a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*)+(?:/[^\s]*)?\b",
            0.7,
        );

        // Domain name (standalone, without protocol - avoid overlapping URL)
        let _ = self.add_pattern(
            EntityType::DomainName,
            r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}\b",
            0.7,
        );

        // GUID/UUID
        let _ = self.add_pattern(
            EntityType::Guid,
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
            0.9,
        );

        // MAC Address
        let _ = self.add_pattern(
            EntityType::MacAddress,
            r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b",
            0.9,
        );

        // UK NHS Number
        let _ = self.add_pattern_with_context(
            EntityType::UkNhs,
            r"\b(?:\d{3}\s?\d{3}\s?\d{4}|\d{10})\b",
            0.6,
            vec![
                "NHS".to_string(),
                "patient".to_string(),
                "health".to_string(),
            ],
        );

        // UK National Insurance Number
        let _ = self.add_pattern(
            EntityType::UkNino,
            r"\b[A-CEGHJ-PR-TW-Z]{1}[A-CEGHJ-NPR-TW-Z]{1}\d{6}[A-D]{1}\b",
            0.85,
        );

        // UK Postcode
        let _ = self.add_pattern(
            EntityType::UkPostcode,
            r"\b[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}\b",
            0.75,
        );

        // UK Sort Code
        let _ = self.add_pattern(EntityType::UkSortCode, r"\b\d{2}-\d{2}-\d{2}\b", 0.7);

        // IBAN, compact or spaced in groups of 4. Checksum uses stripped
        // alphanumerics. Group 1 is the IBAN only.
        let _ = self.add_pattern(
            EntityType::IbanCode,
            r"(?:^|[^A-Z0-9])([A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30})(?:[^A-Z0-9]|$)",
            0.75,
        );

        // Bitcoin Address
        let _ = self.add_pattern(
            EntityType::BtcAddress,
            r"\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}\b",
            0.85,
        );

        // Ethereum Address
        let _ = self.add_pattern(EntityType::EthAddress, r"\b0x[a-fA-F0-9]{40}\b", 0.9);

        // MD5 Hash
        let _ = self.add_pattern(EntityType::Md5Hash, r"\b[a-fA-F0-9]{32}\b", 0.6);

        // SHA1 Hash
        let _ = self.add_pattern(EntityType::Sha1Hash, r"\b[a-fA-F0-9]{40}\b", 0.6);

        // SHA256 Hash
        let _ = self.add_pattern(EntityType::Sha256Hash, r"\b[a-fA-F0-9]{64}\b", 0.6);

        // US ZIP Code (5 digits or ZIP+4 format)
        let _ = self.add_pattern(
            EntityType::UsZipCode,
            r"\b\d{5}(?:-\d{4})?\b",
            0.6, // Lower confidence as could be other 5-digit numbers
        );

        // PO Box
        let _ = self.add_pattern_with_context(
            EntityType::PoBox,
            r"\b(?:P\.?\s?O\.?|POST\s+OFFICE)\s*BOX\s+\d+\b",
            0.85,
            vec![
                "address".to_string(),
                "mail".to_string(),
                "ship".to_string(),
            ],
        );

        // ISBN (10 or 13 digit formats)
        let _ = self.add_pattern(
            EntityType::Isbn,
            r"\b(?:ISBN(?:-1[03])?:?\s*)?(?:\d{9}[\dX]|\d{13})\b",
            0.8,
        );

        // Generic Passport Number (alphanumeric, 6-9 characters)
        let _ = self.add_pattern_with_context(
            EntityType::PassportNumber,
            r"\b[A-Z]{1,2}\d{6,9}\b",
            0.7,
            vec!["passport".to_string(), "travel".to_string()],
        );

        // Medical Record Number (various formats with MRN context)
        let _ = self.add_pattern_with_context(
            EntityType::MedicalRecordNumber,
            r"\b(?:MRN|Medical\s*Record|Patient\s*ID):?\s*[A-Z0-9]{6,12}\b",
            0.85,
            vec![
                "patient".to_string(),
                "medical".to_string(),
                "hospital".to_string(),
            ],
        );

        // Age (with context)
        let _ = self.add_pattern_with_context(
            EntityType::Age,
            r"\b(?:age|aged|years old):?\s*(\d{1,3})\b",
            0.8,
            vec!["years".to_string(), "old".to_string(), "age".to_string()],
        );

        // Date/Time (ISO format and common variants)
        let _ = self.add_pattern(
            EntityType::DateTime,
            r"\b\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}(?::\d{2})?)?\b",
            0.5,
        );

        // US Driver's License (varies by state, common formats)
        // More specific patterns to avoid false positives:
        // - Letter prefix followed by 6-8 digits (most states)
        // - State-specific format with dashes
        // Base score is low (0.4) - requires context to reach min_score
        let _ = self.add_pattern_with_context(
            EntityType::UsDriverLicense,
            r"\b[A-Z]\d{6,8}\b|\b[A-Z]\d{3}-\d{4}-\d{4}\b",
            0.4,
            vec![
                "driver".to_string(),
                "license".to_string(),
                "DL".to_string(),
                "DMV".to_string(),
            ],
        );

        // US Passport Number (9 digits, sometimes with letter prefix)
        // Base score is low - requires context
        let _ = self.add_pattern_with_context(
            EntityType::UsPassport,
            r"\b[A-Z]?\d{9}\b",
            0.4,
            vec![
                "passport".to_string(),
                "travel".to_string(),
                "state department".to_string(),
            ],
        );

        // US Bank Account Number. Strong account phrases only; a single
        // weak word (bank, routing, order) must not reach min_score.
        // 8–19 digits so a 16–19 digit value is consumed whole.
        let _ = self.add_pattern_with_context(
            EntityType::UsBankNumber,
            r"(?:^|[^0-9A-Za-z])(\d{8,19})(?:[^0-9]|$)",
            0.3,
            vec![
                "account number".to_string(),
                "acct".to_string(),
                "account no".to_string(),
                "kontonummer".to_string(),
                "número de cuenta".to_string(),
                "số tài khoản".to_string(),
                "账号".to_string(),
                "口座番号".to_string(),
            ],
        );

        // UK Driver's License (DVLA format: 5 letters + 6 digits + 2 letters + 3 digits + 2 letters)
        // Example: MORGA753116SM9IJ 35
        let _ = self.add_pattern(
            EntityType::UkDriverLicense,
            r"\b[A-Z]{5}\d{6}[A-Z0-9]{2}\d[A-Z]{2}\s?\d{2}\b",
            0.85,
        );

        // UK Passport Number (9 digits)
        // Low base score - requires context to avoid matching random 9-digit numbers
        let _ = self.add_pattern_with_context(
            EntityType::UkPassportNumber,
            r"\b\d{9}\b",
            0.3,
            vec![
                "passport".to_string(),
                "travel".to_string(),
                "HMPO".to_string(),
            ],
        );

        // UK Phone Number (landline: 01/02/03 prefix)
        let _ = self.add_pattern(
            EntityType::UkPhoneNumber,
            r"\b(?:0[1-3]\d{2,3}\s?\d{3}\s?\d{4}|0[1-3]\d{2,3}\s?\d{6,7})\b",
            0.75,
        );

        // UK Mobile Number (07 prefix)
        let _ = self.add_pattern(
            EntityType::UkMobileNumber,
            r"\b07\d{3}\s?\d{3}\s?\d{3}\b",
            0.8,
        );

        // UK Company Number (Companies House: 8 digits or 2 letters + 6 digits)
        // Low base score - requires context to avoid matching random 8-digit numbers
        let _ = self.add_pattern_with_context(
            EntityType::UkCompanyNumber,
            r"\b(?:\d{8}|[A-Z]{2}\d{6})\b",
            0.3,
            vec![
                "company".to_string(),
                "companies house".to_string(),
                "registration".to_string(),
                "CRN".to_string(),
            ],
        );

        // Medical License Number (various formats with context)
        let _ = self.add_pattern_with_context(
            EntityType::MedicalLicense,
            r"\b(?:MD|DO|NP|PA|RN|LPN)[-\s]?\d{5,10}\b",
            0.8,
            vec![
                "license".to_string(),
                "medical".to_string(),
                "physician".to_string(),
                "doctor".to_string(),
                "nurse".to_string(),
            ],
        );

        // Generic Crypto Wallet (covers various formats beyond BTC/ETH)
        // Matches Litecoin (L/M/3), Ripple (r), etc.
        let _ = self.add_pattern_with_context(
            EntityType::CryptoWallet,
            r"\b[LMr3][a-km-zA-HJ-NP-Z1-9]{25,34}\b",
            0.75,
            vec![
                "wallet".to_string(),
                "crypto".to_string(),
                "address".to_string(),
                "coin".to_string(),
            ],
        );

        // Secrets and credentials - loaded from the flat data table above.
        // Panic on compile failure: `let _ = add_pattern` previously swallowed
        // invalid regexes (the rust `regex` crate has no lookaround).
        #[allow(
            clippy::panic,
            reason = "SECRET_PATTERNS is a fixed table; a bad regex must fail loudly at startup"
        )]
        for p in SECRET_PATTERNS {
            self.add_pattern(p.entity_type.clone(), p.regex, p.score)
                .unwrap_or_else(|e| {
                    panic!(
                        "SECRET_PATTERNS regex failed to compile for {:?}: {e}",
                        p.entity_type
                    )
                });
        }
    }

    /// Check context words around a match to boost confidence
    fn check_context(&self, text: &str, start: usize, end: usize, context_words: &[String]) -> f32 {
        if context_words.is_empty() {
            return 0.0;
        }

        let (context_start, context_end) = context_window(text, start, end, CONTEXT_CHARS);
        let context = text
            .get(context_start..context_end)
            .unwrap_or("")
            .to_lowercase();

        // Count matching context words
        let matches = context_words
            .iter()
            .filter(|word| context.contains(&word.to_lowercase()))
            .count();

        // Boost score based on context matches (up to +0.3)
        (matches as f32 / context_words.len() as f32) * 0.3
    }
}

fn adjacent_card_spans(text: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let bytes = text.as_bytes();
    let mut offset = 0;
    bytes
        .chunk_by(|left, right| left.is_ascii_digit() == right.is_ascii_digit())
        .filter_map(move |run| {
            let start = offset;
            offset += run.len();
            if !run[0].is_ascii_digit()
                || text[..start]
                    .chars()
                    .next_back()
                    .is_some_and(|chr| chr.is_ascii_alphanumeric() || chr.is_numeric())
            {
                return None;
            }

            let left = (start >= 2).then(|| (bytes[start - 1], bytes[start - 2]));
            if left.is_some_and(|(separator, byte)| separator == b'-' && byte.is_ascii_digit()) {
                return None;
            }
            let preceded_by_number =
                left.is_some_and(|(separator, byte)| separator == b' ' && byte.is_ascii_digit());
            let valid_end = |&end: &usize| {
                let followed_by_number = match bytes.get(end..end + 2) {
                    Some([b'-', digit]) if digit.is_ascii_digit() => return false,
                    Some([b' ', digit]) if digit.is_ascii_digit() => true,
                    _ => false,
                };
                (preceded_by_number || followed_by_number)
                    && !text[end..].chars().next().is_some_and(char::is_numeric)
                    && validate_entity(&EntityType::CreditCard, &text[start..end]) > 0.0
            };

            let end = match run.len() {
                13..=19 => Some(offset).filter(valid_end),
                4 => CARD_GROUP_TAILS
                    .iter()
                    .filter_map(|groups| grouped_card_end(bytes, offset, groups))
                    .find(valid_end),
                _ => None,
            }?;
            Some(start..end)
        })
}

fn grouped_card_end(bytes: &[u8], mut end: usize, groups: &[usize]) -> Option<usize> {
    let separator = *bytes.get(end)?;
    if !matches!(separator, b' ' | b'-') {
        return None;
    }
    for &width in groups {
        let group = bytes.get(end..end + width + 1)?;
        if group[0] != separator || !group[1..].iter().all(u8::is_ascii_digit) {
            return None;
        }
        end += width + 1;
    }
    Some(end)
}

fn is_regular_card(value: &[u8]) -> bool {
    let first_width = value
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    match first_width {
        13..=19 => first_width == value.len(),
        4 => CARD_GROUP_TAILS
            .iter()
            .any(|groups| grouped_card_end(value, first_width, groups) == Some(value.len())),
        _ => false,
    }
}

/// Context radius in Unicode scalar values, so non-ASCII text gets the same reach as ASCII.
const CONTEXT_CHARS: usize = 50;

/// Byte range covering `radius` chars before `start` and after `end`.
///
/// Both ends are char boundaries. On ASCII text this is identical to
/// `start.saturating_sub(radius)..(end + radius).min(text.len())`.
fn context_window(text: &str, start: usize, end: usize, radius: usize) -> (usize, usize) {
    let start = crate::floor_char_boundary(text, start);
    let end = crate::ceil_char_boundary(text, end.max(start));
    let window_start = text[..start]
        .char_indices()
        .rev()
        .take(radius)
        .last()
        .map_or(start, |(index, _)| index);
    let window_end = text[end..]
        .char_indices()
        .nth(radius)
        .map_or(text.len(), |(index, _)| end + index);
    (window_start, window_end)
}

impl Default for PatternRecognizer {
    fn default() -> Self {
        Self::new()
    }
}

impl Recognizer for PatternRecognizer {
    fn name(&self) -> &str {
        &self.name
    }

    fn supported_entities(&self) -> &[EntityType] {
        lazy_static! {
            static ref SUPPORTED: Vec<EntityType> = vec![
                // Contact information
                EntityType::EmailAddress,
                EntityType::PhoneNumber,
                EntityType::IpAddress,
                EntityType::Url,
                EntityType::DomainName,
                // Financial
                EntityType::CreditCard,
                EntityType::IbanCode,
                EntityType::UsBankNumber,
                // US-specific
                EntityType::UsSsn,
                EntityType::UsDriverLicense,
                EntityType::UsPassport,
                EntityType::UsZipCode,
                // UK-specific
                EntityType::UkNhs,
                EntityType::UkNino,
                EntityType::UkPostcode,
                EntityType::UkSortCode,
                EntityType::UkDriverLicense,
                EntityType::UkPassportNumber,
                EntityType::UkPhoneNumber,
                EntityType::UkMobileNumber,
                EntityType::UkCompanyNumber,
                // Healthcare
                EntityType::MedicalLicense,
                EntityType::MedicalRecordNumber,
                // Generic identifiers
                EntityType::PassportNumber,
                EntityType::Age,
                EntityType::Isbn,
                EntityType::PoBox,
                EntityType::DateTime,
                // Crypto
                EntityType::CryptoWallet,
                EntityType::BtcAddress,
                EntityType::EthAddress,
                // Technical
                EntityType::Guid,
                EntityType::MacAddress,
                EntityType::Md5Hash,
                EntityType::Sha1Hash,
                EntityType::Sha256Hash,
                // Secrets and credentials
                EntityType::PrivateKey,
                EntityType::JwtToken,
                EntityType::AwsAccessKey,
                EntityType::GithubToken,
                EntityType::GitlabToken,
                EntityType::SlackToken,
                EntityType::SlackWebhook,
                EntityType::StripeApiKey,
                EntityType::GoogleApiKey,
                EntityType::OpenAiApiKey,
                EntityType::AnthropicApiKey,
                EntityType::NpmToken,
                EntityType::PyPiToken,
                EntityType::SendGridApiKey,
                EntityType::TwilioApiKey,
                EntityType::TelegramBotToken,
                EntityType::HashicorpVaultToken,
                EntityType::DatabaseConnectionString,
                EntityType::HuggingFaceToken,
                EntityType::DatabricksToken,
                EntityType::DigitalOceanToken,
                EntityType::NotionApiKey,
                EntityType::PerplexityApiKey,
                EntityType::HttpBasicAuth,
            ];
        }
        &SUPPORTED
    }

    fn analyze(&self, text: &str, language: &str) -> Result<Vec<RecognizerResult>> {
        let (mut results, supplemental) = self.analyze_with_supplemental(text, language)?;
        let fallback = self.analyze_uncovered(text, &results);
        results.extend(supplemental);
        results.extend(fallback);
        Ok(results)
    }

    fn analyze_with_supplemental(
        &self,
        text: &str,
        _language: &str,
    ) -> Result<(Vec<RecognizerResult>, Vec<RecognizerResult>)> {
        let _span = crate::operations_enabled()
            .then(|| tracing::info_span!("redact.gateway.detect.patterns").entered());
        let mut primary = Vec::new();
        let mut supplemental = Vec::new();
        let edges = RelaxedWordEdges::new(text);

        for (entity_type, patterns) in &self.patterns {
            // Prefer group 1 only for patterns that capture a value-only
            // span (HTTP Basic credentials; padded AWS Bedrock keys).
            // PII patterns such as AGE also have a group 1 — using it
            // globally would shrink those spans to the digits alone.
            let group = match entity_type {
                EntityType::HttpBasicAuth
                | EntityType::AwsAccessKey
                | EntityType::EmailAddress
                | EntityType::CreditCard
                | EntityType::IbanCode
                | EntityType::UsBankNumber => 1,
                _ => 0,
            };
            let relaxed = !edges.is_empty()
                && !matches!(entity_type, EntityType::UsZipCode | EntityType::DomainName);
            for pattern in patterns {
                for (search_edges, results) in std::iter::once((None, &mut primary))
                    .chain(relaxed.then_some((Some(&edges), &mut supplemental)))
                {
                    for matched in pattern.regex.matches(text, group, true, search_edges) {
                        let start = matched.start();
                        let end = matched.end();
                        let matched_text = matched.as_str();

                        if *entity_type == EntityType::EmailAddress
                            && text
                                .as_bytes()
                                .get(end)
                                .is_some_and(u8::is_ascii_alphanumeric)
                        {
                            continue;
                        }

                        // Base score from pattern
                        let mut score = pattern.score;

                        if *entity_type == EntityType::UsBankNumber {
                            // Require a strong account phrase. The proportional
                            // boost is too small across the phrase list, and a
                            // weak word must stay below min_score.
                            if self.check_context(text, start, end, &pattern.context_words) == 0.0 {
                                continue;
                            }
                            score = 0.6;
                        } else if !pattern.context_words.is_empty() {
                            score += self.check_context(text, start, end, &pattern.context_words);
                            score = score.min(1.0);
                        }

                        // Apply validation (checksum, format validation)
                        // This can reduce or zero out the score for invalid matches
                        let validation_factor = validate_entity(entity_type, matched_text);
                        score *= validation_factor;

                        if score >= self.min_score {
                            results.push(
                                RecognizerResult::new(
                                    entity_type.clone(),
                                    start,
                                    end,
                                    score,
                                    self.name(),
                                )
                                .with_text(text),
                            );
                        }
                    }
                }
            }
        }

        Ok((primary, supplemental))
    }

    fn analyze_uncovered(&self, text: &str, primary: &[RecognizerResult]) -> Vec<RecognizerResult> {
        let mut spans = adjacent_card_spans(text).peekable();
        if !(CREDIT_CARD_SCORE >= self.min_score && spans.peek().is_some()) {
            return Vec::new();
        }
        let mut existing: Vec<_> = primary
            .iter()
            .filter(|hit| {
                hit.entity_type == EntityType::CreditCard
                    && text
                        .as_bytes()
                        .get(hit.start..hit.end)
                        .is_some_and(is_regular_card)
            })
            .collect();
        existing.sort_unstable_by_key(|hit| hit.start);
        let mut existing = existing.into_iter().peekable();
        let mut covered_until = 0;
        let mut fallback = Vec::new();
        for span in spans {
            while let Some(hit) = existing.next_if(|hit| hit.start <= span.start) {
                covered_until = covered_until.max(hit.end);
            }
            if span.start < covered_until || existing.peek().is_some_and(|hit| hit.start < span.end)
            {
                continue;
            }
            covered_until = span.end;
            fallback.push(
                RecognizerResult::new(
                    EntityType::CreditCard,
                    span.start,
                    span.end,
                    CREDIT_CARD_SCORE,
                    self.name(),
                )
                .with_text(text),
            );
        }
        fallback
    }

    fn min_score(&self) -> f32 {
        self.min_score
    }

    fn supports_language(&self, _language: &str) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_window_matches_legacy_byte_window_on_ascii() {
        let text: String = (0..300).map(|i| (b'a' + (i % 26) as u8) as char).collect();
        for start in 0..text.len() {
            for end in start..(start + 20).min(text.len()) {
                assert_eq!(
                    context_window(&text, start, end, 50),
                    (start.saturating_sub(50), (end + 50).min(text.len())),
                    "{start}..{end}"
                );
            }
        }
    }

    #[test]
    fn context_window_counts_vietnamese_chars_not_bytes() {
        let text = format!("bank {}841234567890", "ạ ".repeat(20));
        let start = text.find('8').unwrap();
        let (window_start, window_end) = context_window(&text, start, start + 12, 50);
        assert_eq!(text[window_start..start].chars().count(), 45);
        assert_eq!(window_end, text.len());
        assert!(text[window_start..window_end].contains("bank"));
    }

    #[test]
    fn check_context_does_not_panic_on_multibyte_boundaries() {
        let recognizer = PatternRecognizer::new();
        for text in [
            format!("841234567890{}ó", " ".repeat(49)),
            format!("ử{}841234567890", " ".repeat(49)),
            format!("841234567890{}📄", " ".repeat(48)),
            "Mã đơn hàng 20260916 đã được xử lý thành công. Tổng cộng: 1.250.000 đồng.".to_string(),
        ] {
            recognizer.analyze(&text, "en").expect("analyze");
        }
    }

    #[test]
    fn test_age_span_includes_label() {
        let recognizer = PatternRecognizer::new();
        let text = "age: 42";
        let results = recognizer.analyze(text, "en").unwrap();
        let age = results
            .iter()
            .find(|r| r.entity_type == EntityType::Age)
            .expect("AGE");
        assert_eq!(&text[age.start..age.end], "age: 42");
    }

    #[test]
    fn pattern_recognizer_supports_any_language() {
        let recognizer = PatternRecognizer::new();
        for language in ["en", "es", "vi", "zh", "de", "fr"] {
            assert!(
                recognizer.supports_language(language),
                "{language} should run pattern detection"
            );
        }
    }

    #[test]
    fn test_email_detection() {
        let recognizer = PatternRecognizer::new();
        let text = "Contact me at john.doe@example.com for details";
        let results = recognizer.analyze(text, "en").unwrap();

        let email_results: Vec<_> = results
            .iter()
            .filter(|r| r.entity_type == EntityType::EmailAddress)
            .collect();
        assert_eq!(email_results.len(), 1);
        assert_eq!(
            email_results[0].text,
            Some("john.doe@example.com".to_string())
        );
        assert!(email_results[0].score >= 0.8);
    }

    #[test]
    fn adjacent_emails_do_not_consume_each_others_boundary() {
        let recognizer = PatternRecognizer::new();
        let addresses = [
            "one@fixture.invalid",
            "two@fixture.invalid",
            "three@fixture.invalid",
        ];
        for separator in [" ", ",", ";", "\n", "，", "中"] {
            let text = addresses.join(separator);
            let found: Vec<_> = recognizer
                .analyze(&text, "en")
                .unwrap()
                .into_iter()
                .filter(|r| r.entity_type == EntityType::EmailAddress)
                .map(|r| r.text.unwrap())
                .collect();
            assert_eq!(found, addresses, "separator {separator:?}");
        }
        let invalid = recognizer.analyze("one@fixture.invalid1", "en").unwrap();
        assert!(!invalid
            .iter()
            .any(|r| r.entity_type == EntityType::EmailAddress));
    }

    #[test]
    fn test_phone_detection() {
        let recognizer = PatternRecognizer::new();
        let text = "Call me at (555) 123-4567";
        let results = recognizer.analyze(text, "en").unwrap();

        assert!(!results.is_empty());
        let phone_result = results
            .iter()
            .find(|r| r.entity_type == EntityType::PhoneNumber);
        assert!(phone_result.is_some());
    }

    #[test]
    fn test_credit_card_detection() {
        let recognizer = PatternRecognizer::new();
        let text = "Card number: 4532015112830366";
        let results = recognizer.analyze(text, "en").unwrap();

        assert!(!results.is_empty());
        let cc_result = results
            .iter()
            .find(|r| r.entity_type == EntityType::CreditCard);
        assert!(cc_result.is_some());
    }

    #[test]
    fn cards_are_detected_beside_other_numbers() {
        let recognizer = PatternRecognizer::new();
        for card in [
            "4111111111111111",
            "4111 1111 1111 1111",
            "4111-1111-1111-1111",
            "3782 822463 10005",
            "4111 1111 1111 1111 110",
        ] {
            for neighbor in ["202-555-0124", "123-45-6789", "07700 900123"] {
                for text in [
                    format!("Ref: {card} {neighbor}."),
                    format!("参照{neighbor} {card}です。"),
                ] {
                    let start = text.find(card).unwrap();
                    let results = recognizer.analyze(&text, "en").unwrap();
                    assert!(
                        results.iter().any(|hit| {
                            hit.entity_type == EntityType::CreditCard
                                && hit.start == start
                                && hit.end == start + card.len()
                        }),
                        "expected exact card span in {text}"
                    );
                }
            }
        }
    }

    #[test]
    fn adjacent_card_fallback_keeps_checksum_and_digit_boundaries() {
        for text in [
            "Ref: 202-555-0124 4111 1111 1111 1112.",
            "Ref: 202-555-0124 41111111111111111100.",
            "Ref: 202-555-0124 123-45-6789.",
            "Ref: 202-555-0124 ９4111111111111111.",
        ] {
            assert!(adjacent_card_spans(text).next().is_none(), "{text}");
        }
        let text = "Ref: 4111 1111 1111 1111 5555 5555 5555 4444.";
        let recognizer = PatternRecognizer::new();
        let found: Vec<_> = recognizer
            .analyze(text, "en")
            .unwrap()
            .into_iter()
            .filter(|hit| hit.entity_type == EntityType::CreditCard)
            .map(|hit| &text[hit.start..hit.end])
            .collect();
        assert_eq!(found, ["4111 1111 1111 1111", "5555 5555 5555 4444"]);
    }

    #[test]
    fn adjacent_card_fallback_works_with_entity_filtering() {
        let engine = crate::AnalyzerEngine::new();
        let text = "Ref: 4111111111111111 202-555-0124.";
        let result = engine
            .analyze_with_entities(text, &[EntityType::CreditCard], None)
            .unwrap();
        assert_eq!(result.detected_entities.len(), 1);
        let card = &result.detected_entities[0];
        assert_eq!(&text[card.start..card.end], "4111111111111111");
    }

    #[test]
    fn test_spaced_amex_4_6_5_uses_full_span() {
        let recognizer = PatternRecognizer::new();
        let text = "Amex 3782 822463 10005";
        let results = recognizer.analyze(text, "es").unwrap();
        let card = results
            .iter()
            .find(|r| r.entity_type == EntityType::CreditCard)
            .expect("spaced Amex");
        assert_eq!(card.text.as_deref(), Some("3782 822463 10005"));
    }

    #[test]
    fn test_email_and_card_after_cjk() {
        let recognizer = PatternRecognizer::new();
        let text = "邮箱maria@example.com卡4532015112830366";
        let results = recognizer.analyze(text, "zh").unwrap();
        let email = results
            .iter()
            .find(|r| r.entity_type == EntityType::EmailAddress)
            .expect("CJK-adjacent email");
        assert_eq!(email.text.as_deref(), Some("maria@example.com"));
        let card = results
            .iter()
            .find(|r| r.entity_type == EntityType::CreditCard)
            .expect("CJK-adjacent card");
        assert_eq!(card.text.as_deref(), Some("4532015112830366"));
    }

    #[test]
    fn non_ascii_iban_check_digit_is_rejected_without_panicking() {
        let engine = crate::AnalyzerEngine::new();
        let result = engine
            .analyze_with_entities(
                "Reference: ZZ1\u{0661}012345678901",
                &[EntityType::IbanCode],
                None,
            )
            .unwrap();
        assert!(result.detected_entities.is_empty());
    }

    #[test]
    fn test_spaced_iban_full_span() {
        let recognizer = PatternRecognizer::new();
        let text = "IBAN DE89 3704 0044 0532 0130 00";
        let results = recognizer.analyze(text, "de").unwrap();
        let iban = results
            .iter()
            .find(|r| r.entity_type == EntityType::IbanCode)
            .expect("spaced IBAN");
        assert_eq!(iban.text.as_deref(), Some("DE89 3704 0044 0532 0130 00"));
    }

    #[test]
    fn test_ssn_detection() {
        let recognizer = PatternRecognizer::new();
        let text = "SSN: 123-45-6789";
        let results = recognizer.analyze(text, "en").unwrap();

        assert!(!results.is_empty());
        let ssn_result = results.iter().find(|r| r.entity_type == EntityType::UsSsn);
        assert!(ssn_result.is_some());
    }

    #[test]
    fn test_uk_nhs_with_context() {
        let recognizer = PatternRecognizer::new();
        // Use a valid NHS number that passes mod-11 checksum: 943 476 5919
        // Checksum: 9*10 + 4*9 + 3*8 + 4*7 + 7*6 + 6*5 + 5*4 + 9*3 + 1*2 = 220
        // 11 - (220 % 11) = 11 - 0 = 11 -> 0, but last digit is 9, so let's use a known valid one
        // Valid NHS: 401 023 2137 (checksum verified)
        let text = "NHS patient number is 401 023 2137";
        let results = recognizer.analyze(text, "en").unwrap();

        assert!(!results.is_empty());
        let nhs_result = results.iter().find(|r| r.entity_type == EntityType::UkNhs);
        assert!(
            nhs_result.is_some(),
            "Should detect NHS number with context"
        );
        // Score should be boosted due to "NHS" context
        if let Some(result) = nhs_result {
            assert!(result.score > 0.6);
        }
    }

    #[test]
    fn test_uk_nino_detection() {
        let recognizer = PatternRecognizer::new();
        let text = "NINO: AB123456C";
        let results = recognizer.analyze(text, "en").unwrap();

        assert!(!results.is_empty());
        let nino_result = results.iter().find(|r| r.entity_type == EntityType::UkNino);
        assert!(nino_result.is_some());
    }

    #[test]
    fn test_multiple_entities() {
        let recognizer = PatternRecognizer::new();
        let text = "Email john@example.com, phone (555) 123-4567, SSN 123-45-6789";
        let results = recognizer.analyze(text, "en").unwrap();

        assert!(results.len() >= 3);
        assert!(results
            .iter()
            .any(|r| r.entity_type == EntityType::EmailAddress));
        assert!(results
            .iter()
            .any(|r| r.entity_type == EntityType::PhoneNumber));
        assert!(results.iter().any(|r| r.entity_type == EntityType::UsSsn));
    }

    #[test]
    fn test_custom_pattern() {
        let mut recognizer = PatternRecognizer::new();
        recognizer
            .add_pattern(
                EntityType::Custom("CUSTOM_ID".to_string()),
                r"\bCID-\d{6}\b",
                0.9,
            )
            .unwrap();

        let text = "Your customer ID is CID-123456";
        let results = recognizer.analyze(text, "en").unwrap();

        let custom_result = results
            .iter()
            .find(|r| matches!(r.entity_type, EntityType::Custom(_)));
        assert!(custom_result.is_some());
    }

    #[test]
    fn test_min_score_filtering() {
        let recognizer = PatternRecognizer::new().with_min_score(0.9);
        let text = "Date: 2024-01-15"; // Date has score 0.5
        let results = recognizer.analyze(text, "en").unwrap();

        // Date should be filtered out due to min_score
        let date_results = results
            .iter()
            .filter(|r| r.entity_type == EntityType::DateTime)
            .count();
        assert_eq!(date_results, 0);
    }

    #[test]
    fn test_uk_driver_license_detection() {
        let recognizer = PatternRecognizer::new();
        let text = "UK DL: MORGA753116SM9IJ 35";
        let results = recognizer.analyze(text, "en").unwrap();

        let dl_result = results
            .iter()
            .find(|r| r.entity_type == EntityType::UkDriverLicense);
        assert!(dl_result.is_some(), "Should detect UK driver's license");
    }

    #[test]
    fn test_uk_mobile_detection() {
        let recognizer = PatternRecognizer::new();
        let text = "Call me on 07700 900123";
        let results = recognizer.analyze(text, "en").unwrap();

        let mobile_result = results
            .iter()
            .find(|r| r.entity_type == EntityType::UkMobileNumber);
        assert!(mobile_result.is_some(), "Should detect UK mobile number");
    }

    #[test]
    fn test_uk_phone_detection() {
        let recognizer = PatternRecognizer::new();
        let text = "Office: 0207 123 4567";
        let results = recognizer.analyze(text, "en").unwrap();

        let phone_result = results
            .iter()
            .find(|r| r.entity_type == EntityType::UkPhoneNumber);
        assert!(phone_result.is_some(), "Should detect UK phone number");
    }

    #[test]
    fn test_medical_license_detection() {
        let recognizer = PatternRecognizer::new();
        let text = "Medical license: MD-123456789";
        let results = recognizer.analyze(text, "en").unwrap();

        let license_result = results
            .iter()
            .find(|r| r.entity_type == EntityType::MedicalLicense);
        assert!(license_result.is_some(), "Should detect medical license");
    }

    #[test]
    fn test_supported_entities_count() {
        let recognizer = PatternRecognizer::new();
        let supported = recognizer.supported_entities();
        // 36 original PII + 18 Phase 1 secrets + 6 Phase 2 named types
        assert_eq!(
            supported.len(),
            60,
            "Should support 60 pattern-based entity types, got {}",
            supported.len()
        );
    }
}
