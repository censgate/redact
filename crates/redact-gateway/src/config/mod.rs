// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! Resolved gateway configuration and the sources that produce it.
//!
//! Configuration reaches the request path through exactly one type,
//! [`ResolvedConfig`]. File documents and environment variables are mapped
//! into it by adapters in [`schema`] and [`env`], so parser types never leak
//! onto the hot path. Handlers read an immutable snapshot through
//! [`ConfigHandle`], which can be swapped atomically on reload.

pub mod env;
pub mod schema;
pub(crate) mod yaml_diagnostic;

use std::path::PathBuf;
use std::sync::Arc;

use arc_swap::ArcSwap;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::policy::{PolicyError, PolicySet};

/// Configuration load failures.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A value could not be parsed from its textual form.
    #[error("invalid value for {key}: {message}")]
    InvalidValue {
        /// Environment variable or YAML field.
        key: &'static str,
        /// What was wrong with it.
        message: &'static str,
    },

    /// A referenced file could not be read.
    #[error("could not read {path}: {source}")]
    Io {
        /// Setting that specifies the file.
        field: &'static str,
        /// Path that failed.
        path: String,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },

    /// A YAML document could not be parsed.
    #[error("could not parse {path}: {message}")]
    Parse {
        /// Path that failed.
        path: String,
        /// Parser message.
        message: String,
        /// One-based line and column, if reported by the parser.
        position: Option<(usize, usize)>,
        /// Whether a field was repeated in the same mapping.
        duplicate_field: bool,
    },

    /// The resulting configuration is not internally consistent.
    #[error("invalid configuration: {field}: {message}")]
    Invalid {
        /// Setting that failed validation.
        field: &'static str,
        /// Fixed reason for the failure.
        message: &'static str,
    },

    /// The policy embedded in or referenced by the configuration is invalid.
    #[error(transparent)]
    Policy(#[from] PolicyError),
}

impl ConfigError {
    fn invalid(field: &'static str, message: &'static str) -> Self {
        Self::Invalid { field, message }
    }

    /// Describe the startup failure without formatting input values or paths.
    pub fn startup_diagnostic(&self) -> String {
        let (kind, field, message, position) = match self {
            Self::InvalidValue { key, message } => ("invalid_value", *key, *message, None),
            Self::Io { field, source, .. } => {
                let message = match source.kind() {
                    std::io::ErrorKind::NotFound => "The file was not found.",
                    std::io::ErrorKind::PermissionDenied => {
                        "Permission to read the file was denied."
                    }
                    std::io::ErrorKind::InvalidData => "The file is not valid UTF-8.",
                    _ => "The file could not be read.",
                };
                ("io", *field, message, None)
            }
            Self::Parse {
                position,
                duplicate_field,
                ..
            } => (
                "parse",
                "config",
                yaml_diagnostic::reason(*duplicate_field),
                *position,
            ),
            Self::Invalid { field, message } => ("invalid_configuration", *field, *message, None),
            Self::Policy(error) => {
                let (field, message, position) = match error {
                    PolicyError::Parse {
                        position,
                        duplicate_field,
                        ..
                    } => (
                        "policy_file",
                        yaml_diagnostic::reason(*duplicate_field),
                        *position,
                    ),
                    PolicyError::UnknownAction(_) => {
                        ("policy.profiles", "Unsupported action.", None)
                    }
                    PolicyError::UnknownProfile(_) => (
                        "policy.default_profile",
                        "The profile is not defined.",
                        None,
                    ),
                    PolicyError::Invalid { field, message } => (*field, *message, None),
                };
                ("invalid_policy", field, message, position)
            }
        };
        let position = position.map_or_else(String::new, |(line, column)| {
            format!(", line {line}, column {column}")
        });
        format!("(kind: {kind}) {field}{position}: {message}")
    }
}

/// Where configuration is read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigSourceKind {
    /// Environment variables and CLI flags only.
    Env,
    /// A YAML file only.
    File,
    /// A YAML file overlaid with environment variables.
    Layered,
}

impl ConfigSourceKind {
    /// Stable name for telemetry attributes.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::File => "file",
            Self::Layered => "layered",
        }
    }
}

impl std::str::FromStr for ConfigSourceKind {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "env" | "environment" => Ok(Self::Env),
            "file" | "local" | "yaml" => Ok(Self::File),
            "layered" => Ok(Self::Layered),
            _ => Err(ConfigError::InvalidValue {
                key: env::CONFIG_SOURCE,
                message: "Expected env, file or layered.",
            }),
        }
    }
}

/// How streamed responses are redacted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamMode {
    /// Buffer the whole upstream stream, redact once, then emit.
    Buffered,
    /// Emit redacted text as it becomes safe, holding back a trailing window.
    Incremental,
}

impl StreamMode {
    /// Stable name for telemetry attributes.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Buffered => "buffered",
            Self::Incremental => "incremental",
        }
    }
}

impl std::str::FromStr for StreamMode {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "buffered" | "buffer" => Ok(Self::Buffered),
            "incremental" | "stream" => Ok(Self::Incremental),
            _ => Err(ConfigError::InvalidValue {
                key: env::STREAM_MODE,
                message: "Expected buffered or incremental.",
            }),
        }
    }
}

/// Token map backend selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultBackend {
    /// Tokenization disabled.
    Off,
    /// Process-local map. Suitable for development and single-node testing.
    Memory,
    /// KV version 2 secrets engine (HashiCorp Vault or OpenBao).
    VaultKv2,
    /// Standalone indexed PostgreSQL token map.
    Postgres,
}

impl VaultBackend {
    /// Stable name for telemetry attributes.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Memory => "memory",
            Self::VaultKv2 => "vault_kv2",
            Self::Postgres => "postgres",
        }
    }
}

impl std::str::FromStr for VaultBackend {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" => Ok(Self::Off),
            "memory" | "inmemory" | "in_memory" => Ok(Self::Memory),
            "vault_kv2" | "vault" | "kv2" | "openbao" => Ok(Self::VaultKv2),
            "postgres" => Ok(Self::Postgres),
            _ => Err(ConfigError::InvalidValue {
                key: env::VAULT_BACKEND,
                message: "Expected off, memory, vault_kv2 or postgres.",
            }),
        }
    }
}

/// How the gateway authenticates to a KV v2 server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultAuthMethod {
    /// Static `X-Vault-Token`. Local-dev and compose only.
    Token,
    /// Kubernetes auth against a dedicated token-map service. Required for HPA.
    Kubernetes,
}

impl VaultAuthMethod {
    /// Stable name for telemetry and `print-config`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::Kubernetes => "kubernetes",
        }
    }
}

impl std::str::FromStr for VaultAuthMethod {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "token" | "static" => Ok(Self::Token),
            "kubernetes" | "k8s" => Ok(Self::Kubernetes),
            _ => Err(ConfigError::InvalidValue {
                key: env::VAULT_AUTH,
                message: "Expected token or kubernetes.",
            }),
        }
    }
}

/// Inbound authentication mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    /// No inbound authentication. Only appropriate on a trusted network.
    None,
    /// Static bearer keys compared in constant time.
    ApiKey,
    /// OIDC/OAuth 2.0 resource server validating bearer JWTs.
    Oidc,
}

impl AuthMode {
    /// Stable name for telemetry attributes.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ApiKey => "api_key",
            Self::Oidc => "oidc",
        }
    }
}

impl std::str::FromStr for AuthMode {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "off" | "disabled" => Ok(Self::None),
            "api_key" | "apikey" | "key" => Ok(Self::ApiKey),
            "oidc" | "jwt" | "oauth2" => Ok(Self::Oidc),
            _ => Err(ConfigError::InvalidValue {
                key: env::AUTH_MODE,
                message: "Expected none, api_key or oidc.",
            }),
        }
    }
}

/// Where audit records are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditExport {
    /// Audit emission disabled.
    Off,
    /// One JSON object per line on standard output.
    Stdout,
    /// One JSON object per line appended to a file.
    File,
    /// OpenTelemetry log records exported over OTLP.
    Otlp,
    /// Redact CBOR records over JetStream.
    Ledger,
}

impl AuditExport {
    /// Stable name for telemetry attributes.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Stdout => "stdout",
            Self::File => "file",
            Self::Otlp => "otlp",
            Self::Ledger => "ledger",
        }
    }
}

impl std::str::FromStr for AuditExport {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" => Ok(Self::Off),
            "stdout" | "console" => Ok(Self::Stdout),
            "file" => Ok(Self::File),
            "otlp" | "otel" => Ok(Self::Otlp),
            "ledger" => Ok(Self::Ledger),
            _ => Err(ConfigError::InvalidValue {
                key: env::AUDIT_EXPORT,
                message: "Expected off, stdout, file, otlp or ledger.",
            }),
        }
    }
}

/// How much operation detail the gateway records as spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TraceLevel {
    /// Only HTTP server and client spans.
    Off,
    /// One span per pipeline stage.
    Basic,
    /// Pipeline spans plus per-entity-type and per-chunk detail.
    Detailed,
}

impl TraceLevel {
    /// Stable name for telemetry attributes.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Basic => "basic",
            Self::Detailed => "detailed",
        }
    }

    /// Whether pipeline stage spans should be created.
    pub fn records_operations(&self) -> bool {
        !matches!(self, Self::Off)
    }

    /// Whether high-detail attributes should be attached.
    pub fn is_detailed(&self) -> bool {
        matches!(self, Self::Detailed)
    }
}

impl std::str::FromStr for TraceLevel {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "false" => Ok(Self::Off),
            "basic" | "on" | "true" => Ok(Self::Basic),
            "detailed" | "debug" | "verbose" => Ok(Self::Detailed),
            _ => Err(ConfigError::InvalidValue {
                key: env::TRACE_OPERATIONS,
                message: "Expected off, basic or detailed.",
            }),
        }
    }
}

/// Listener and HTTP surface settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerSettings {
    /// Bind address.
    pub host: String,
    /// Bind port.
    pub port: u16,
    /// Emit `tower-http` request tracing.
    pub enable_http_trace: bool,
    /// Serve a pull-based metrics endpoint at `/metrics`.
    pub metrics_endpoint: bool,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            host: "0.0.0.0".to_string(),
            port: 8080,
            enable_http_trace: true,
            metrics_endpoint: true,
        }
    }
}

/// Inference provider settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderSettings {
    /// Provider identity reported as `gen_ai.provider.name`.
    ///
    /// The OpenTelemetry GenAI conventions define well-known values such as
    /// `openai`, `anthropic`, `azure.ai.openai`, `aws.bedrock`, `gcp.gemini`,
    /// `mistral_ai` and `groq`. The default is `openai` because the gateway
    /// speaks the OpenAI wire format; set it to the value that matches who
    /// actually serves the request.
    pub name: String,
    /// Base URL of the OpenAI-compatible provider.
    pub base_url: String,
    /// Bearer token sent to the provider. Never logged or exported.
    #[serde(skip_serializing)]
    pub api_key: Option<String>,
    /// TCP connect timeout in seconds.
    pub connect_timeout_secs: u64,
    /// Overall provider request timeout in seconds.
    pub request_timeout_secs: u64,
    /// Cap on buffered provider response bodies.
    pub max_body_bytes: usize,
    /// Forward the caller's `Authorization` header instead of the configured key.
    pub forward_client_authorization: bool,
}

impl Default for ProviderSettings {
    fn default() -> Self {
        Self {
            name: "openai".to_string(),
            base_url: "http://127.0.0.1:11434".to_string(),
            api_key: None,
            connect_timeout_secs: 10,
            request_timeout_secs: 600,
            max_body_bytes: 33_554_432,
            forward_client_authorization: false,
        }
    }
}

/// Request-path redaction behavior that is not part of a policy profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionSettings {
    /// Streaming redaction strategy.
    pub stream_mode: StreamMode,
    /// Bytes held back from the client in incremental mode so entities that
    /// straddle chunk boundaries are still detected before emission.
    pub stream_holdback_bytes: usize,
    /// Header carrying the caller's session identifier for token reuse.
    pub session_header: String,
    /// Header allowing a caller to select a policy profile.
    pub profile_header: String,
    /// Honor the profile header.
    ///
    /// Off by default: an unauthenticated caller who can set a header must not
    /// be able to choose a weaker profile than the operator configured. Enable
    /// it only when callers are trusted, or when authentication is on and the
    /// set of reachable profiles is acceptable for every caller.
    pub allow_profile_header: bool,
}

impl Default for RedactionSettings {
    fn default() -> Self {
        Self {
            stream_mode: StreamMode::Buffered,
            stream_holdback_bytes: 256,
            session_header: "x-censgate-session-id".to_string(),
            profile_header: "x-censgate-profile".to_string(),
            allow_profile_header: false,
        }
    }
}

/// Pattern pack loading.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PackSettings {
    /// Directories or files scanned for pattern pack YAML documents.
    pub paths: Vec<PathBuf>,
    /// Skip the pattern packs compiled into `redact-core`.
    pub disable_builtin: bool,
}

/// ONNX named-entity recognition loaded at startup.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NerSettings {
    /// Path to `model.onnx`. Tokenizer is discovered in the same directory.
    pub model_path: Option<PathBuf>,
    /// Fail startup when the model is missing or cannot be loaded.
    pub required: bool,
}

/// Token map backend settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSettings {
    /// Indexed target and optional KV v2 migration configuration.
    #[serde(default)]
    pub indexed: Option<IndexedTokenSettings>,
    /// Selected backend.
    pub backend: VaultBackend,
    /// Base address of the KV v2 server.
    pub address: Option<String>,
    /// Authentication token. Never logged or exported.
    #[serde(skip_serializing)]
    pub token: Option<String>,
    /// How to obtain the KV v2 token. `token` is local-dev only.
    pub auth: VaultAuthMethod,
    /// Kubernetes auth role on the tokens cluster (never `external-secrets`).
    pub kubernetes_role: Option<String>,
    /// Kubernetes auth mount (default `kubernetes`).
    pub kubernetes_mount: String,
    /// Projected ServiceAccount JWT path.
    pub jwt_path: PathBuf,
    /// KV v2 mount point.
    pub mount: String,
    /// Path prefix under the mount.
    pub path_prefix: String,
    /// Optional enterprise namespace header.
    pub namespace: Option<String>,
    /// Lifetime of stored mappings in seconds.
    pub ttl_secs: u64,
    /// Base64 encoded 32-byte data encryption key used to seal mappings.
    #[serde(skip_serializing)]
    pub data_encryption_key: Option<String>,
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            indexed: None,
            backend: VaultBackend::Off,
            address: None,
            token: None,
            auth: VaultAuthMethod::Token,
            kubernetes_role: None,
            kubernetes_mount: "kubernetes".to_string(),
            jwt_path: PathBuf::from("/var/run/secrets/kubernetes.io/serviceaccount/token"),
            mount: "secret".to_string(),
            path_prefix: "redact-gateway".to_string(),
            namespace: None,
            ttl_secs: 3600,
            data_encryption_key: None,
        }
    }
}

/// Startup-only indexed-token configuration. Connection
/// secrets live in named environment variables and are never serialized here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexedTokenSettings {
    /// Stable logical shard names, in the same order as connection_env.
    pub shard_ids: Vec<String>,
    /// Environment variable names holding PostgreSQL runtime URLs.
    pub connection_env: Vec<String>,
    /// Immutable ownership of all 256 routing buckets; each value is a shard index.
    pub ownership: Vec<usize>,
    /// Explicit acknowledgement that old binaries and in-flight mutations were drained.
    #[serde(default)]
    pub legacy_writers_drained: bool,
}

/// OIDC resource-server settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OidcSettings {
    /// Issuer URL used for discovery and `iss` validation.
    pub issuer: Option<String>,
    /// Expected `aud` value.
    pub audience: Option<String>,
    /// Explicit JWKS URL, bypassing discovery.
    pub jwks_url: Option<String>,
    /// Scopes that must all be present.
    pub required_scopes: Vec<String>,
    /// Claim carrying the tenant identifier.
    pub tenant_claim: Option<String>,
    /// Claim carrying the policy profile name.
    pub profile_claim: Option<String>,
    /// How often the JWKS document is refreshed, in seconds.
    pub jwks_refresh_secs: u64,
    /// Allowed clock skew when validating time-based claims, in seconds.
    pub leeway_secs: u64,
    /// Allow omitting `audience` (disables `aud` validation). Unsafe: any JWT
    /// from the configured issuer then authenticates, including tokens minted
    /// for other applications. Prefer setting `audience`.
    #[serde(default)]
    pub allow_missing_audience: bool,
}

/// Inbound authentication settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSettings {
    /// Selected mode.
    pub mode: AuthMode,
    /// Accepted static keys. Never logged or exported.
    #[serde(skip_serializing)]
    pub api_keys: Vec<String>,
    /// Mounted per-tenant inbound keys, one key per line. Never mixed with `api_keys`.
    #[serde(default)]
    pub tenant_key_files: std::collections::BTreeMap<String, PathBuf>,
    /// OIDC settings, used when `mode` is `oidc`.
    pub oidc: OidcSettings,
}

impl Default for AuthSettings {
    fn default() -> Self {
        Self {
            mode: AuthMode::None,
            api_keys: Vec::new(),
            tenant_key_files: Default::default(),
            oidc: OidcSettings {
                jwks_refresh_secs: 300,
                leeway_secs: 60,
                ..OidcSettings::default()
            },
        }
    }
}

/// One JetStream workload identity with an explicit tenant allowlist.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LedgerSettings {
    /// TLS endpoint, mesh-protected service or loopback development server.
    pub url: String,
    /// Authorized tenant tokens, matching the workload's broker grants.
    pub tenants: std::collections::BTreeSet<String>,
    /// Admit every tenant the OIDC `tenant_claim` names, instead of a fixed list.
    /// The issuer decides who is a tenant and the broker which subjects are open.
    pub tenants_from_token: bool,
    /// Read-only file holding the Redact workload's NATS user seed.
    pub nkey_file: Option<PathBuf>,
    /// Require an external service mesh to secure a plain NATS connection.
    pub mesh_mtls: bool,
    /// Optional private root certificate bundle.
    pub ca_file: Option<PathBuf>,
}

pub(crate) struct LedgerAddress {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) tls: bool,
}

impl LedgerSettings {
    /// Whether an authenticated `tenant` may use this gateway.
    pub(crate) fn admits(&self, tenant: &str) -> bool {
        self.tenants.contains(tenant) || (self.tenants_from_token && Self::subject_token(tenant))
    }

    /// The tenant becomes one NATS subject token, so it must not hold a
    /// separator or a wildcard.
    fn subject_token(tenant: &str) -> bool {
        (1..=64).contains(&tenant.len())
            && !tenant.starts_with(['-', '_'])
            && tenant.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
            })
    }

    fn mesh_service(host: &str) -> bool {
        let Some(names) = host.strip_suffix(".svc.cluster.local") else {
            return false;
        };
        let Some((service, namespace)) = names.split_once('.') else {
            return false;
        };
        [service, namespace].into_iter().all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
    }

    pub(crate) fn address(&self) -> Result<LedgerAddress, ConfigError> {
        let invalid = || {
            ConfigError::invalid(
                "audit.ledger",
                "The broker URL, TLS settings, tenant selection or workload key is invalid.",
            )
        };
        let addr = reqwest::Url::parse(&self.url)
            .map_err(|_| ConfigError::invalid("audit.ledger.url", "Expected a broker URL."))?;
        let host = addr
            .host_str()
            .ok_or_else(invalid)?
            .trim_matches(['[', ']']);
        let local = host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
        let tls = self.url.starts_with("tls://");
        let plain = self.url.starts_with("nats://");
        let development = local && plain && !self.mesh_mtls;
        if self.tenants.is_empty() != self.tenants_from_token
            || self
                .tenants
                .iter()
                .any(|tenant| !Self::subject_token(tenant))
            || host.is_empty()
            || addr.port() == Some(0)
            || (self.mesh_mtls && !Self::mesh_service(host))
            || !addr.username().is_empty()
            || addr.password().is_some()
            || self.url.chars().any(char::is_whitespace)
            || self.url.contains(['?', '#', '@', '\\'])
            || self
                .url
                .split_once("://")
                .is_none_or(|(_, host)| host.contains('/'))
            || !(development || tls && !self.mesh_mtls || plain && self.mesh_mtls)
            || (!tls && self.ca_file.is_some())
            || (!development && self.nkey_file.is_none())
            || self
                .nkey_file
                .as_ref()
                .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err(invalid());
        }
        Ok(LedgerAddress {
            host: host.to_owned(),
            port: addr.port().unwrap_or(4222),
            tls,
        })
    }
}

/// Audit emission settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditSettings {
    /// Selected sink.
    pub export: AuditExport,
    /// JetStream settings required for indexed storage or explicit tenant mappings.
    #[serde(default)]
    pub ledger: LedgerSettings,
    /// Destination path when the sink is `file`.
    pub file_path: Option<PathBuf>,
    /// Bounded queue capacity before records are dropped.
    pub queue_capacity: usize,
    /// Include the list of detected entity types in each record.
    pub include_entity_types: bool,
}

impl Default for AuditSettings {
    fn default() -> Self {
        Self {
            export: AuditExport::Off,
            ledger: LedgerSettings::default(),
            file_path: None,
            queue_capacity: 4096,
            include_entity_types: true,
        }
    }
}

/// Telemetry settings that are not covered by the OpenTelemetry environment
/// variables. Exporter selection, endpoints, protocol, sampling and resource
/// attributes are all configured through the standard `OTEL_*` variables.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySettings {
    /// How much pipeline detail is recorded as spans.
    pub operations: TraceLevel,
    /// Optional `EnvFilter` directive scoped to gateway span targets.
    pub filter: Option<String>,
    /// Emit `gen_ai.*` attributes, which are still in development upstream.
    pub genai_attributes: bool,
}

impl Default for TelemetrySettings {
    fn default() -> Self {
        Self {
            operations: TraceLevel::Basic,
            filter: None,
            genai_attributes: false,
        }
    }
}

/// The single configuration view used by the request path.
#[derive(Debug, Clone, Serialize)]
pub struct ResolvedConfig {
    /// Which source produced this snapshot.
    pub source: ConfigSourceKind,
    /// Listener settings.
    pub server: ServerSettings,
    /// Inference provider settings.
    pub provider: ProviderSettings,
    /// Redaction behavior outside of policy profiles.
    pub redaction: RedactionSettings,
    /// Pattern pack loading.
    pub packs: PackSettings,
    /// ONNX NER (optional locally; required in production images).
    pub ner: NerSettings,
    /// Token map backend.
    pub vault: VaultSettings,
    /// Inbound authentication.
    pub auth: AuthSettings,
    /// Audit emission.
    pub audit: AuditSettings,
    /// Telemetry detail.
    pub telemetry: TelemetrySettings,
    /// Redaction policy profiles.
    pub policy: Arc<PolicySet>,
    /// Path of the configuration file, when one was used.
    pub config_path: Option<PathBuf>,
    /// Path of a standalone policy file, when one was used.
    pub policy_path: Option<PathBuf>,
}

impl Default for ResolvedConfig {
    fn default() -> Self {
        Self {
            source: ConfigSourceKind::Env,
            server: ServerSettings::default(),
            provider: ProviderSettings::default(),
            redaction: RedactionSettings::default(),
            packs: PackSettings::default(),
            ner: NerSettings::default(),
            vault: VaultSettings::default(),
            auth: AuthSettings::default(),
            audit: AuditSettings::default(),
            telemetry: TelemetrySettings::default(),
            policy: Arc::new(PolicySet::default()),
            config_path: None,
            policy_path: None,
        }
    }
}

impl ResolvedConfig {
    /// Load configuration according to `CENSGATE_CONFIG_SOURCE`.
    pub fn load() -> Result<Self, ConfigError> {
        env::load()
    }

    /// Bind address in `host:port` form.
    pub fn bind_address(&self) -> String {
        format!("{}:{}", self.server.host, self.server.port)
    }

    /// Reject combinations that would silently weaken protection.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.provider.base_url.trim().is_empty() {
            return Err(ConfigError::invalid(
                "provider.base_url",
                "The URL is missing.",
            ));
        }
        if !self.provider.base_url.starts_with("http://")
            && !self.provider.base_url.starts_with("https://")
        {
            return Err(ConfigError::invalid(
                "provider.base_url",
                "The URL must start with http:// or https://.",
            ));
        }
        if !self.auth.tenant_key_files.is_empty() {
            if self.auth.mode != AuthMode::ApiKey
                || !self.auth.api_keys.is_empty()
                || self.audit.export != AuditExport::Ledger
                || !self
                    .auth
                    .tenant_key_files
                    .keys()
                    .eq(self.audit.ledger.tenants.iter())
            {
                return Err(ConfigError::invalid(
                    "auth.tenant_key_files",
                    "Requires api_key mode, no shared keys, and matching ledger tenants.",
                ));
            }
        } else if self.auth.mode == AuthMode::ApiKey && self.auth.api_keys.is_empty() {
            return Err(ConfigError::invalid(
                "auth.api_keys",
                "At least one API key is required in api_key mode.",
            ));
        }
        if self.auth.mode == AuthMode::Oidc && self.auth.oidc.issuer.is_none() {
            return Err(ConfigError::invalid(
                "auth.oidc.issuer",
                "The issuer is required in OIDC mode.",
            ));
        }
        if self.auth.mode == AuthMode::Oidc
            && self
                .auth
                .oidc
                .audience
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            && !self.auth.oidc.allow_missing_audience
        {
            return Err(ConfigError::invalid(
                "auth.oidc.audience",
                "The audience is required in OIDC mode.",
            ));
        }
        if self.vault.backend == VaultBackend::Postgres && self.vault.indexed.is_none() {
            return Err(ConfigError::invalid(
                "vault.indexed",
                "Indexed storage is required with the postgres backend.",
            ));
        }
        if let Some(indexed) = &self.vault.indexed {
            if self.auth.mode == AuthMode::None
                || !matches!(
                    self.vault.backend,
                    VaultBackend::VaultKv2 | VaultBackend::Postgres
                )
                || self.vault.data_encryption_key.is_none()
                || self.vault.ttl_secs == 0
                || (self.vault.backend == VaultBackend::VaultKv2 && !indexed.legacy_writers_drained)
                || (self.vault.backend == VaultBackend::Postgres && indexed.legacy_writers_drained)
                || indexed.shard_ids.is_empty()
                || indexed.shard_ids.len() != indexed.connection_env.len()
                || indexed.ownership.len() != 256
                || indexed
                    .ownership
                    .iter()
                    .any(|n| *n >= indexed.shard_ids.len())
                || indexed.shard_ids.iter().any(|s| s.is_empty())
                || indexed
                    .shard_ids
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    != indexed.shard_ids.len()
            {
                return Err(ConfigError::invalid("vault.indexed", "Requires authentication, a durable key, a positive TTL, a complete shard map, and compatible backend and legacy writer settings."));
            }
        }
        if self.vault.backend == VaultBackend::VaultKv2 && self.vault.address.is_none() {
            return Err(ConfigError::invalid(
                "vault.address",
                "The address is required with the vault_kv2 backend.",
            ));
        }
        if self.vault.backend == VaultBackend::VaultKv2
            && self.vault.auth == VaultAuthMethod::Kubernetes
            && self
                .vault
                .kubernetes_role
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
        {
            return Err(ConfigError::invalid(
                "vault.kubernetes_role",
                "A dedicated gateway role is required with Kubernetes authentication.",
            ));
        }
        if self.audit.export == AuditExport::Ledger {
            self.audit.ledger.address()?;
            let named = self
                .audit
                .ledger
                .tenants
                .iter()
                .any(|tenant| tenant != "default");
            let scoped_oidc = self.auth.mode == AuthMode::Oidc
                && self
                    .auth
                    .oidc
                    .tenant_claim
                    .as_deref()
                    .is_some_and(|name| !name.trim().is_empty())
                && !self.auth.oidc.allow_missing_audience;
            if self.audit.ledger.tenants_from_token && !scoped_oidc {
                return Err(ConfigError::invalid(
                    "audit.ledger.tenants_from_token",
                    "Requires OIDC with an audience and an explicit tenant claim.",
                ));
            }
            if named && self.auth.tenant_key_files.is_empty() && !scoped_oidc {
                return Err(ConfigError::invalid("audit.ledger.tenants", "Named tenants require tenant key files or OIDC with an audience and an explicit tenant claim."));
            }
        } else if self.audit.ledger != LedgerSettings::default()
            || self.vault.indexed.is_some()
            || (self.auth.mode == AuthMode::Oidc && self.auth.oidc.tenant_claim.is_some())
        {
            return Err(ConfigError::invalid(
                "audit.export",
                "Tenant-scoped or indexed operation requires ledger export.",
            ));
        }
        if self.audit.export == AuditExport::File && self.audit.file_path.is_none() {
            return Err(ConfigError::invalid(
                "audit.file_path",
                "The path is required with file export.",
            ));
        }
        if self.redaction.stream_holdback_bytes == 0 {
            return Err(ConfigError::invalid(
                "redaction.stream_holdback_bytes",
                "Must be greater than zero.",
            ));
        }

        // Forwarding the caller's credential upstream would hand the gateway's
        // own inbound credential to the provider, because that is the same
        // header the caller authenticated with.
        if self.provider.forward_client_authorization && self.auth.mode != AuthMode::None {
            return Err(ConfigError::invalid(
                "provider.forward_client_authorization",
                "Must be disabled when the gateway authenticates callers; configure provider.api_key instead.",
            ));
        }

        if let Some(key) = &self.vault.data_encryption_key {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(key.trim())
                .map_err(|_| {
                    ConfigError::invalid("vault.data_encryption_key", "Expected valid base64.")
                })?;
            if decoded.len() != 32 {
                return Err(ConfigError::invalid(
                    "vault.data_encryption_key",
                    "Must decode to exactly 32 bytes.",
                ));
            }
            // A key of all zeroes is what deployment templates carry as a
            // placeholder; treating it as real would silently make every
            // replica's ciphertext trivially forgeable.
            if decoded.iter().all(|byte| *byte == 0) {
                return Err(ConfigError::invalid(
                    "vault.data_encryption_key",
                    "Must not be an all-zero placeholder.",
                ));
            }
        }

        self.warn_about_risky_combinations();
        Ok(())
    }

    /// Log combinations that are legal but easy to deploy by accident.
    fn warn_about_risky_combinations(&self) {
        if self.redaction.allow_profile_header && self.auth.mode == AuthMode::None {
            tracing::warn!(
                header = %self.redaction.profile_header,
                "profile selection by header is enabled without authentication: any caller can \
                 choose any configured profile, including weaker ones"
            );
        }

        let tokenizing = self
            .policy
            .profiles
            .values()
            .any(|profile| profile.uses_tokenization());
        if tokenizing && self.vault.backend == VaultBackend::Off {
            tracing::warn!(
                "policy uses the tokenize action with no token map backend: tokens are restored \
                 within the request that minted them, but cannot be resumed by a later request, \
                 recovered through /v1/restore, or shared with another replica"
            );
        }
        if tokenizing
            && self.vault.backend == VaultBackend::Memory
            && self.vault.data_encryption_key.is_none()
        {
            tracing::warn!(
                "token map backend is memory with a generated sealing key: tokens do not survive \
                 a restart and cannot be restored by another replica"
            );
        }
    }

    /// Build the configuration that a reload may actually install.
    ///
    /// Startup-built subsystems (listener, provider client, packs, token map,
    /// authenticator, audit sink) keep the values from `self`. Hot fields from
    /// `next` (policy, redaction, telemetry detail, …) are retained. The result
    /// is what handlers will observe, so `/readyz` and `forward_client_authorization`
    /// cannot disagree with the frozen authenticator.
    pub fn effective_for_reload(&self, mut next: ResolvedConfig) -> ResolvedConfig {
        next.server.host = self.server.host.clone();
        next.server.port = self.server.port;
        next.server.enable_http_trace = self.server.enable_http_trace;
        next.provider.base_url = self.provider.base_url.clone();
        next.provider.api_key = self.provider.api_key.clone();
        next.provider.connect_timeout_secs = self.provider.connect_timeout_secs;
        next.provider.request_timeout_secs = self.provider.request_timeout_secs;
        next.provider.max_body_bytes = self.provider.max_body_bytes;
        next.provider.forward_client_authorization = self.provider.forward_client_authorization;
        next.provider.name = self.provider.name.clone();
        next.packs = self.packs.clone();
        next.ner = self.ner.clone();
        next.vault = self.vault.clone();
        next.auth = self.auth.clone();
        next.audit.export = self.audit.export;
        next.audit.ledger = self.audit.ledger.clone();
        next.audit.file_path = self.audit.file_path.clone();
        next.audit.queue_capacity = self.audit.queue_capacity;
        next.telemetry.filter = self.telemetry.filter.clone();
        // Provenance fields (source, config_path, policy_path) stay from `next`
        // so operators can see which document produced the hot fields.
        next
    }

    /// Settings that a reload cannot apply, because they are consumed once at
    /// startup to build a listener, a client, or a subsystem.
    ///
    /// Returns the names of the fields that differ between `self` and `next`
    /// and would therefore only take effect after a restart.
    pub fn restart_required_changes(&self, next: &ResolvedConfig) -> Vec<&'static str> {
        let mut changed = Vec::new();
        if self.vault.indexed != next.vault.indexed {
            changed.push("vault.indexed");
        }

        if self.server.host != next.server.host {
            changed.push("server.host");
        }
        if self.server.port != next.server.port {
            changed.push("server.port");
        }
        if self.server.enable_http_trace != next.server.enable_http_trace {
            changed.push("server.enable_http_trace");
        }
        if self.provider.base_url != next.provider.base_url {
            changed.push("provider.base_url");
        }
        if self.provider.api_key != next.provider.api_key {
            changed.push("provider.api_key");
        }
        if self.provider.connect_timeout_secs != next.provider.connect_timeout_secs {
            changed.push("provider.connect_timeout_secs");
        }
        if self.provider.request_timeout_secs != next.provider.request_timeout_secs {
            changed.push("provider.request_timeout_secs");
        }
        if self.provider.max_body_bytes != next.provider.max_body_bytes {
            changed.push("provider.max_body_bytes");
        }
        if self.provider.forward_client_authorization != next.provider.forward_client_authorization
        {
            changed.push("provider.forward_client_authorization");
        }
        if self.provider.name != next.provider.name {
            changed.push("provider.name");
        }
        if self.packs.paths != next.packs.paths {
            changed.push("packs.paths");
        }
        if self.packs.disable_builtin != next.packs.disable_builtin {
            changed.push("packs.disable_builtin");
        }
        if self.ner.model_path != next.ner.model_path || self.ner.required != next.ner.required {
            changed.push("ner.*");
        }
        if self.vault.backend != next.vault.backend {
            changed.push("vault.backend");
        }
        if self.vault.address != next.vault.address
            || self.vault.token != next.vault.token
            || self.vault.auth != next.vault.auth
            || self.vault.kubernetes_role != next.vault.kubernetes_role
            || self.vault.kubernetes_mount != next.vault.kubernetes_mount
            || self.vault.jwt_path != next.vault.jwt_path
            || self.vault.mount != next.vault.mount
            || self.vault.path_prefix != next.vault.path_prefix
            || self.vault.namespace != next.vault.namespace
            || self.vault.ttl_secs != next.vault.ttl_secs
        {
            changed.push("vault.*");
        }
        if self.vault.data_encryption_key != next.vault.data_encryption_key {
            changed.push("vault.data_encryption_key");
        }
        if self.auth.mode != next.auth.mode {
            changed.push("auth.mode");
        }
        if self.auth.api_keys != next.auth.api_keys {
            changed.push("auth.api_keys");
        }
        if self.auth.tenant_key_files != next.auth.tenant_key_files {
            changed.push("auth.tenant_key_files");
        }
        if self.auth.oidc.issuer != next.auth.oidc.issuer
            || self.auth.oidc.audience != next.auth.oidc.audience
            || self.auth.oidc.jwks_url != next.auth.oidc.jwks_url
            || self.auth.oidc.required_scopes != next.auth.oidc.required_scopes
            || self.auth.oidc.tenant_claim != next.auth.oidc.tenant_claim
            || self.auth.oidc.profile_claim != next.auth.oidc.profile_claim
            || self.auth.oidc.jwks_refresh_secs != next.auth.oidc.jwks_refresh_secs
            || self.auth.oidc.leeway_secs != next.auth.oidc.leeway_secs
            || self.auth.oidc.allow_missing_audience != next.auth.oidc.allow_missing_audience
        {
            changed.push("auth.oidc.*");
        }
        if self.audit.export != next.audit.export {
            changed.push("audit.export");
        }
        if self.audit.ledger != next.audit.ledger {
            changed.push("audit.ledger");
        }
        if self.audit.file_path != next.audit.file_path {
            changed.push("audit.file_path");
        }
        if self.audit.queue_capacity != next.audit.queue_capacity {
            changed.push("audit.queue_capacity");
        }
        if self.telemetry.filter != next.telemetry.filter {
            changed.push("telemetry.filter");
        }

        changed
    }

    /// Redacted, human-readable summary suitable for logs and `print-config`.
    pub fn summary(&self) -> serde_json::Value {
        serde_json::json!({
            "source": self.source.as_str(),
            "config_path": self.config_path,
            "policy_path": self.policy_path,
            "server": {
                "bind": self.bind_address(),
                "http_trace": self.server.enable_http_trace,
                "metrics_endpoint": self.server.metrics_endpoint,
            },
            "provider": {
                "name": self.provider.name,
                "base_url": self.provider.base_url,
                "api_key": self.provider.api_key.as_ref().map(|_| "<set>"),
                "forward_client_authorization": self.provider.forward_client_authorization,
                "connect_timeout_secs": self.provider.connect_timeout_secs,
                "request_timeout_secs": self.provider.request_timeout_secs,
                "max_body_bytes": self.provider.max_body_bytes,
            },
            "redaction": {
                "stream_mode": self.redaction.stream_mode.as_str(),
                "stream_holdback_bytes": self.redaction.stream_holdback_bytes,
                "profile_header": self.redaction.profile_header,
                "allow_profile_header": self.redaction.allow_profile_header,
            },
            "policy": {
                "default_profile": self.policy.default_profile,
                "profiles": self.policy.profile_names(),
            },
            "packs": {
                "paths": self.packs.paths,
                "disable_builtin": self.packs.disable_builtin,
            },
            "ner": {
                "model_path": self.ner.model_path,
                "required": self.ner.required,
            },
            "vault": {
                "backend": self.vault.backend.as_str(),
                "address": self.vault.address,
                "auth": self.vault.auth.as_str(),
                "kubernetes_role": self.vault.kubernetes_role,
                "kubernetes_mount": self.vault.kubernetes_mount,
                "mount": self.vault.mount,
                "path_prefix": self.vault.path_prefix,
                "ttl_secs": self.vault.ttl_secs,
                "token": self.vault.token.as_ref().map(|_| "<set>"),
                "data_encryption_key": self.vault.data_encryption_key.as_ref().map(|_| "<set>"),
            },
            "auth": {
                "mode": self.auth.mode.as_str(),
                "api_keys": self.auth.api_keys.len(),
                "oidc_issuer": self.auth.oidc.issuer,
                "oidc_audience": self.auth.oidc.audience,
                "oidc_required_scopes": self.auth.oidc.required_scopes,
            },
            "audit": {
                "export": self.audit.export.as_str(),
                "file_path": self.audit.file_path,
                "queue_capacity": self.audit.queue_capacity,
            },
            "telemetry": {
                "operations": self.telemetry.operations.as_str(),
                "filter": self.telemetry.filter,
                "genai_attributes": self.telemetry.genai_attributes,
            },
        })
    }
}

/// An atomically swappable configuration snapshot.
///
/// Handlers call [`ConfigHandle::load`] once per request and work from that
/// snapshot, so a reload can never change behavior mid-request.
#[derive(Debug, Clone)]
pub struct ConfigHandle {
    inner: Arc<ArcSwap<ResolvedConfig>>,
}

impl ConfigHandle {
    /// Wrap an initial configuration.
    pub fn new(config: ResolvedConfig) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(config)),
        }
    }

    /// Read the current snapshot.
    pub fn load(&self) -> Arc<ResolvedConfig> {
        self.inner.load_full()
    }

    /// Replace the current snapshot.
    pub fn store(&self, config: ResolvedConfig) {
        self.inner.store(Arc::new(config));
    }
}

impl From<ResolvedConfig> for ConfigHandle {
    fn from(config: ResolvedConfig) -> Self {
        Self::new(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let config = ResolvedConfig::default();
        config.validate().expect("default config should be valid");
        assert_eq!(config.bind_address(), "0.0.0.0:8080");
        assert_eq!(config.auth.mode, AuthMode::None);
        assert_eq!(config.vault.backend, VaultBackend::Off);
        assert_eq!(config.audit.export, AuditExport::Off);
        assert_eq!(config.telemetry.operations, TraceLevel::Basic);
    }

    #[test]
    fn api_key_mode_requires_keys() {
        let mut config = ResolvedConfig::default();
        config.auth.mode = AuthMode::ApiKey;
        assert!(config.validate().is_err());
        config.auth.api_keys.push("secret".to_string());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn vault_kv2_requires_an_address() {
        let mut config = ResolvedConfig::default();
        config.vault.backend = VaultBackend::VaultKv2;
        assert!(config.validate().is_err());
        config.vault.address = Some("http://127.0.0.1:8200".to_string());
        assert!(config.validate().is_ok());
    }

    fn indexed_config() -> ResolvedConfig {
        use base64::Engine as _;
        let mut config = ResolvedConfig::default();
        config.auth.mode = AuthMode::ApiKey;
        config.auth.api_keys.push("secret".into());
        config.vault.backend = VaultBackend::Postgres;
        config.vault.data_encryption_key =
            Some(base64::engine::general_purpose::STANDARD.encode([1u8; 32]));
        config.vault.indexed = Some(IndexedTokenSettings {
            shard_ids: vec!["shard-0".into()],
            connection_env: vec!["DATABASE_URL".into()],
            ownership: vec![0; 256],
            legacy_writers_drained: false,
        });
        config.audit.export = AuditExport::Ledger;
        config.audit.ledger.url = "nats://127.0.0.1:4222".into();
        config.audit.ledger.tenants.insert("default".into());
        config
    }

    #[test]
    fn postgres_requires_indexed_authenticated_ledger_and_complete_map() {
        let config = indexed_config();
        assert!(config.validate().is_ok());
        let mut invalid = config.clone();
        invalid.vault.indexed = None;
        assert!(invalid.validate().is_err());
        let mut invalid = config.clone();
        invalid.auth.mode = AuthMode::None;
        assert!(invalid.validate().is_err());
        let mut invalid = config.clone();
        invalid.vault.data_encryption_key = None;
        assert!(invalid.validate().is_err());
        let mut invalid = config.clone();
        invalid.audit.export = AuditExport::Off;
        assert!(invalid.validate().is_err());
        let mut invalid = config.clone();
        invalid.vault.indexed.as_mut().unwrap().ownership.pop();
        assert!(invalid.validate().is_err());
        let mut invalid = config;
        invalid
            .vault
            .indexed
            .as_mut()
            .unwrap()
            .legacy_writers_drained = true;
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn indexed_kv2_requires_explicit_writer_drain() {
        let mut config = indexed_config();
        config.vault.backend = VaultBackend::VaultKv2;
        config.vault.address = Some("http://127.0.0.1:8200".into());
        assert!(config.validate().is_err());
        config
            .vault
            .indexed
            .as_mut()
            .unwrap()
            .legacy_writers_drained = true;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn vault_kv2_kubernetes_auth_requires_a_role() {
        let mut config = ResolvedConfig::default();
        config.vault.backend = VaultBackend::VaultKv2;
        config.vault.address = Some("http://token-map.example.svc.cluster.local:8200".into());
        config.vault.auth = VaultAuthMethod::Kubernetes;
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("kubernetes_role"), "{err}");
        config.vault.kubernetes_role = Some("redact-gateway".into());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn the_profile_header_is_off_by_default() {
        assert!(!ResolvedConfig::default().redaction.allow_profile_header);
    }

    #[test]
    fn forwarding_the_caller_credential_is_refused_when_auth_is_on() {
        let mut config = ResolvedConfig::default();
        config.provider.forward_client_authorization = true;
        config.auth.mode = AuthMode::ApiKey;
        config.auth.api_keys.push("secret".to_string());

        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("forward_client_authorization"), "{err}");

        // Forwarding is legitimate when the gateway itself does not authenticate.
        config.auth.mode = AuthMode::None;
        config.auth.api_keys.clear();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn a_placeholder_sealing_key_is_refused() {
        use base64::Engine as _;
        let mut config = ResolvedConfig::default();
        config.vault.data_encryption_key =
            Some(base64::engine::general_purpose::STANDARD.encode([0u8; 32]));
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("placeholder"), "{err}");

        config.vault.data_encryption_key =
            Some(base64::engine::general_purpose::STANDARD.encode([7u8; 32]));
        assert!(config.validate().is_ok());
    }

    #[test]
    fn a_short_sealing_key_is_refused() {
        use base64::Engine as _;
        let mut config = ResolvedConfig::default();
        config.vault.data_encryption_key =
            Some(base64::engine::general_purpose::STANDARD.encode([7u8; 16]));
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("32 bytes"), "{err}");
    }

    #[test]
    fn every_startup_only_auth_field_is_reported_on_reload() {
        let current = ResolvedConfig::default();
        for mutate in [
            (|c: &mut ResolvedConfig| c.auth.oidc.tenant_claim = Some("tid".into()))
                as fn(&mut ResolvedConfig),
            |c: &mut ResolvedConfig| c.auth.oidc.profile_claim = Some("profile".into()),
            |c: &mut ResolvedConfig| c.auth.oidc.jwks_refresh_secs = 30,
            |c: &mut ResolvedConfig| c.auth.oidc.leeway_secs = 5,
        ] {
            let mut next = ResolvedConfig::default();
            mutate(&mut next);
            assert_eq!(
                current.restart_required_changes(&next),
                vec!["auth.oidc.*"],
                "an authenticator is built once at startup, so this cannot reload silently"
            );
        }
    }

    #[test]
    fn restart_required_changes_names_startup_only_settings() {
        let current = ResolvedConfig::default();

        let mut next = ResolvedConfig::default();
        next.server.port = 9000;
        next.provider.base_url = "https://api.openai.com".to_string();
        next.auth.mode = AuthMode::None;
        assert_eq!(
            current.restart_required_changes(&next),
            vec!["server.port", "provider.base_url"]
        );

        // Settings the request path reads from the snapshot reload cleanly.
        let mut hot = ResolvedConfig::default();
        hot.redaction.allow_profile_header = true;
        hot.telemetry.operations = TraceLevel::Detailed;
        hot.server.metrics_endpoint = false;
        assert!(current.restart_required_changes(&hot).is_empty());

        let mut forward = ResolvedConfig::default();
        forward.provider.forward_client_authorization = true;
        assert_eq!(
            current.restart_required_changes(&forward),
            vec!["provider.forward_client_authorization"]
        );
    }

    #[test]
    fn effective_reload_retains_startup_auth_and_forward_flag() {
        let mut current = ResolvedConfig::default();
        current.auth.mode = AuthMode::ApiKey;
        current.auth.api_keys = vec!["gateway-secret".into()];
        current.provider.forward_client_authorization = false;

        let mut next = ResolvedConfig::default();
        next.auth.mode = AuthMode::None;
        next.provider.forward_client_authorization = true;
        next.redaction.allow_profile_header = true;

        let effective = current.effective_for_reload(next);
        assert_eq!(effective.auth.mode, AuthMode::ApiKey);
        assert!(!effective.provider.forward_client_authorization);
        assert!(effective.redaction.allow_profile_header);
        // Mixed snapshot must still validate: frozen api_key + hot forward=false.
        assert!(effective.validate().is_ok());
    }

    #[test]
    fn summary_never_reveals_secrets() {
        let mut config = ResolvedConfig::default();
        config.provider.api_key = Some("sk-supersecret".to_string());
        config.vault.token = Some("hvs.supersecret".to_string());
        config.vault.data_encryption_key = Some("QUJDREVGRw==".to_string());
        config.auth.api_keys = vec!["client-key".to_string()];

        let rendered = serde_json::to_string(&config.summary()).unwrap();
        assert!(!rendered.contains("supersecret"));
        assert!(!rendered.contains("client-key"));
        assert!(!rendered.contains("QUJDREVGRw"));
        assert!(rendered.contains("<set>"));
    }

    #[test]
    fn serialized_config_omits_secret_fields() {
        let mut config = ResolvedConfig::default();
        config.provider.api_key = Some("sk-supersecret".to_string());
        config.vault.token = Some("hvs.supersecret".to_string());
        let rendered = serde_json::to_string(&config).unwrap();
        assert!(!rendered.contains("supersecret"));
    }

    #[test]
    fn handle_swaps_snapshots_atomically() {
        let handle = ConfigHandle::new(ResolvedConfig::default());
        let first = handle.load();
        let mut next = ResolvedConfig::default();
        next.server.port = 9999;
        handle.store(next);
        assert_eq!(first.server.port, 8080, "existing snapshot is unchanged");
        assert_eq!(handle.load().server.port, 9999);
    }

    #[test]
    fn trace_level_gates_operation_spans() {
        assert!(!TraceLevel::Off.records_operations());
        assert!(TraceLevel::Basic.records_operations());
        assert!(!TraceLevel::Basic.is_detailed());
        assert!(TraceLevel::Detailed.is_detailed());
    }
}
