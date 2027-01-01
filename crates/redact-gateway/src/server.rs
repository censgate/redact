// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! Server assembly: engine, pattern packs, token map, auth, audit and router.

use std::sync::Arc;

use anyhow::{Context, Result};
use redact_core::AnalyzerEngine;
use redact_ner::{IdentityNerError, IdentityNerOptions, IdentityRecognizer};
use tower_http::trace::TraceLayer;
use tracing::{info, warn};

use crate::audit::{build_with_metrics, AuditDispatcher};
use crate::auth::{build_authenticator, Authenticator};
use crate::config::{AuditExport, ConfigError, ConfigHandle, ResolvedConfig, VaultBackend};
use crate::packs::{load_packs, PackError};
use crate::proxy::ProviderClient;
use crate::redact::token::Dek;
use crate::routes::{create_router, AppState};
use crate::telemetry::Telemetry;
use crate::vault::{build_store, TokenMapStore};

/// A configured gateway ready to serve traffic.
pub struct GatewayServer {
    config: ConfigHandle,
    state: AppState,
}

#[derive(Debug, thiserror::Error)]
#[error("kind={kind} component={component} setting={setting}: {reason}")]
struct StartupFailure {
    kind: &'static str,
    component: &'static str,
    setting: &'static str,
    reason: &'static str,
}

impl StartupFailure {
    const fn new(
        kind: &'static str,
        component: &'static str,
        setting: &'static str,
        reason: &'static str,
    ) -> Self {
        Self {
            kind,
            component,
            setting,
            reason,
        }
    }
}

/// Describe a gateway initialization failure without rendering its source chain.
pub fn startup_failure_diagnostic(error: &anyhow::Error) -> String {
    if let Some(failure) = error.downcast_ref::<StartupFailure>() {
        return failure.to_string();
    }
    if let Some(config) = error.downcast_ref::<ConfigError>() {
        return format!("component=gateway {}", config.startup_diagnostic());
    }
    "kind=initialization_failed component=gateway operation=serve: could not initialize the gateway"
        .into()
}

/// One line per shard with its ID and commitment, for the operator to install.
/// Opens no connection. The commitment is keyed and does not reveal the key.
///
/// # Errors
/// Rejects invalid or non-indexed configuration. Validation also refuses a
/// missing sealing key, which `build_dek` would otherwise replace with a
/// generated one and so commit the databases to a lost key.
pub fn token_store_commitment(config: &ResolvedConfig) -> Result<String> {
    config.validate()?;
    let settings = config
        .vault
        .indexed
        .as_ref()
        .context("token-store-commitment requires an indexed configuration")?;
    let dek = build_dek(config)?;
    let commitment = crate::vault::indexed::commitment(settings, &dek)
        .context("could not compute the token-store commitment")?;
    Ok(settings
        .shard_ids
        .iter()
        .map(|id| serde_json::json!({"shard_id": id, "commitment": commitment}).to_string() + "\n")
        .collect())
}

/// Check an indexed candidate configuration without serving, loading NER,
/// contacting the inference provider or mutating token records. Source auth may
/// log in/renew credentials. This cannot prove the operator's writer drain.
pub async fn check_token_store(config: &ResolvedConfig) -> Result<&'static str> {
    config.validate()?;
    let settings = config
        .vault
        .indexed
        .as_ref()
        .context("check-token-store requires an indexed candidate configuration")?;
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let dek = build_dek(config)?;
        let source = indexed_source(config).await?;
        if let Some(source) = &source {
            source
                .health()
                .await
                .map_err(|_| anyhow::anyhow!("token-store source health probe failed"))?;
        }
        let target = crate::vault::indexed::build(settings, source, dek, config.vault.ttl_secs)
            .await
            .context("token-store generation or runtime prerequisites failed")?;
        target
            .health()
            .await
            .context("token-store dependencies are not ready")?;
        Ok(target.backend_name())
    })
    .await
    .context("token-store preflight deadline exceeded")?
}

/// Run one bounded expiry-maintenance slice against the configured indexed
/// generation. Requires an indexed configuration; never serves traffic, loads
/// NER or contacts the inference provider. Only eligible contexts in
/// the authorized inventory are purged; see [`crate::vault::maintenance`].
pub async fn maintain_token_store(
    config: &ResolvedConfig,
    telemetry: &Telemetry,
    inventory: &std::path::Path,
    checkpoint: &std::path::Path,
    limits: crate::vault::maintenance::Limits,
    restart_pass: bool,
) -> Result<crate::vault::maintenance::Summary> {
    use crate::vault::maintenance::{CheckpointStore, Inventory, MaintenanceMetrics, Worker};
    config.validate()?;
    limits.validate()?;
    let settings = config
        .vault
        .indexed
        .as_ref()
        .context("maintain-token-store requires an indexed configuration")?;
    // Reject a bad inventory before contacting any backend.
    let inventory = Inventory::load(inventory)?;
    let store = CheckpointStore::new(checkpoint);
    let target = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let dek = build_dek(config)?;
        let source = indexed_source(config).await?;
        let target = crate::vault::indexed::build(settings, source, dek, config.vault.ttl_secs)
            .await
            .context("token-store generation or runtime prerequisites failed")?;
        target
            .health()
            .await
            .context("token-store dependencies are not ready")?;
        anyhow::Ok(target)
    })
    .await
    .context("token-store maintenance setup deadline exceeded")??;
    let metrics = match telemetry.meter_provider() {
        Some(provider) => MaintenanceMetrics::new(&opentelemetry::metrics::MeterProvider::meter(
            provider,
            "redact-gateway",
        )),
        None => MaintenanceMetrics::noop(),
    };
    let worker = Worker::new(&target, limits, metrics)?;
    // A CronJob deadline, eviction or node drain sends SIGTERM. Dropping the
    // run releases the single-worker lock; progress up to the last completed
    // context is already durable and purging is idempotent, so the next run
    // resumes safely. Only SIGKILL/OOM leaves the lock behind (fail closed).
    tokio::select! {
        result = worker.run(&inventory, &store, restart_pass) => Ok(result?),
        () = shutdown_signal() => anyhow::bail!(
            "token-store maintenance interrupted by shutdown signal; progress up to the last completed context is saved"
        ),
    }
}

async fn indexed_source(config: &ResolvedConfig) -> Result<Option<Arc<dyn TokenMapStore>>> {
    if config.vault.backend == VaultBackend::Postgres {
        Ok(None)
    } else {
        build_store(&config.vault)
            .await
            .map(Some)
            .map_err(|_| anyhow::anyhow!("token-store source initialization failed"))
    }
}

impl GatewayServer {
    /// Build a server from resolved configuration.
    pub async fn new(config: ResolvedConfig) -> Result<Self> {
        Self::build(config, None, None).await
    }

    /// Build a server that reports through an already initialized telemetry stack.
    pub async fn with_telemetry(config: ResolvedConfig, telemetry: Arc<Telemetry>) -> Result<Self> {
        Self::build(config, None, Some(telemetry)).await
    }

    /// Build a server around a pre-configured detection engine.
    ///
    /// Useful for embedding, where callers register extra recognizers such as
    /// the ONNX named-entity recognizer before serving traffic.
    pub async fn with_engine(config: ResolvedConfig, engine: Arc<AnalyzerEngine>) -> Result<Self> {
        Self::build(config, Some(engine), None).await
    }

    async fn build(
        config: ResolvedConfig,
        engine: Option<Arc<AnalyzerEngine>>,
        telemetry: Option<Arc<Telemetry>>,
    ) -> Result<Self> {
        config.validate()?;

        let engine = match engine {
            Some(engine) => engine,
            None => Arc::new(build_engine(&config)?),
        };

        let dek = build_dek(&config).context(StartupFailure::new(
            "initialization_failed",
            "token_map",
            "vault.data_encryption_key",
            "could not initialize the token sealing key",
        ))?;

        let tokens: Arc<dyn TokenMapStore> = if let Some(settings) = &config.vault.indexed {
            let source = indexed_source(&config).await.context(StartupFailure::new(
                "initialization_failed",
                "token_map",
                "vault.backend",
                "could not initialize the token store source",
            ))?;
            Arc::new(
                crate::vault::indexed::build(settings, source, dek.clone(), config.vault.ttl_secs)
                    .await
                    .context(StartupFailure::new(
                        "validation_failed",
                        "token_map",
                        "vault.indexed",
                        "could not validate the indexed token store generation",
                    ))?,
            )
        } else {
            build_store(&config.vault).await.map_err(|error| {
                let diagnostic = StartupFailure::new(
                    error.kind(),
                    "token_map",
                    "vault.backend",
                    "could not initialize the configured token map backend",
                );
                anyhow::Error::new(error).context(diagnostic)
            })?
        };
        if tokens.backend_name() != "off" {
            if let Err(err) = tokens.health().await {
                // Startup continues so a transient outage does not prevent the
                // gateway from booting; fail-closed profiles reject at request
                // time instead.
                warn!(
                    component = "token_map",
                    operation = "health",
                    kind = err.kind(),
                    backend = tokens.backend_name(),
                    "token map backend is not reachable"
                );
            }
        }

        let authenticator =
            build_authenticator(&config.auth)
                .await
                .context(StartupFailure::new(
                    "initialization_failed",
                    "authentication",
                    "auth.mode",
                    "could not initialize the configured authentication provider",
                ))?;

        let telemetry = match telemetry {
            Some(telemetry) => telemetry,
            None => Arc::new(crate::telemetry::init(&config.telemetry).context(
                StartupFailure::new(
                    "initialization_failed",
                    "telemetry",
                    "telemetry",
                    "could not initialize telemetry",
                ),
            )?),
        };

        let audit = Arc::new(
            build_with_metrics(
                &config.audit,
                telemetry.logger_provider(),
                Some(telemetry.metrics().clone()),
            )
            .map_err(|error| {
                let (setting, reason) = match config.audit.export {
                    AuditExport::File => (
                        "audit.file_path",
                        "could not open the configured audit file",
                    ),
                    AuditExport::Otlp => (
                        "audit.export",
                        "OTLP audit requires an OpenTelemetry logger provider",
                    ),
                    AuditExport::Ledger => {
                        ("audit.ledger", "could not initialize the audit ledger")
                    }
                    AuditExport::Off | AuditExport::Stdout => (
                        "audit.export",
                        "could not initialize the configured audit sink",
                    ),
                };
                let diagnostic = StartupFailure::new(error.kind(), "audit", setting, reason);
                anyhow::Error::new(error).context(diagnostic)
            })?,
        );

        let provider =
            ProviderClient::from_settings(&config.provider).context(StartupFailure::new(
                "initialization_failed",
                "provider",
                "provider",
                "could not build the configured provider client",
            ))?;

        let redact_parallelism = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
        let handle = ConfigHandle::new(config);
        let state = AppState {
            config: handle.clone(),
            engine,
            redact_compute: Arc::new(tokio::sync::Semaphore::new(redact_parallelism)),
            redact_admission: Arc::new(tokio::sync::Semaphore::new(redact_parallelism + 64)),
            provider,
            dek,
            tokens,
            auth: authenticator,
            audit,
            telemetry,
        };

        Ok(Self {
            config: handle,
            state,
        })
    }

    /// Current configuration snapshot.
    pub fn config(&self) -> Arc<ResolvedConfig> {
        self.config.load()
    }

    /// Handle used to swap configuration at runtime.
    pub fn config_handle(&self) -> ConfigHandle {
        self.config.clone()
    }

    /// Handler state, exposed for tests and embedding.
    pub fn state(&self) -> AppState {
        self.state.clone()
    }

    /// Token map backend in use.
    pub fn token_store(&self) -> Arc<dyn TokenMapStore> {
        self.state.tokens.clone()
    }

    /// Inbound authenticator in use.
    pub fn authenticator(&self) -> Arc<dyn Authenticator> {
        self.state.auth.clone()
    }

    /// Audit dispatcher in use.
    pub fn audit(&self) -> Arc<AuditDispatcher> {
        self.state.audit.clone()
    }

    /// Bind address in `host:port` form.
    pub fn bind_address(&self) -> String {
        self.config.load().bind_address()
    }

    /// Build the router for this server.
    pub fn router(&self) -> axum::Router {
        let config = self.config.load();
        let router = create_router(self.state.clone());
        if config.server.enable_http_trace {
            router.layer(
                TraceLayer::new_for_http().make_span_with(|_: &axum::http::Request<_>| {
                    tracing::debug_span!("http_request")
                }),
            )
        } else {
            router
        }
    }

    /// Serve until the process is asked to shut down.
    pub async fn run(self) -> Result<()> {
        let config = self.config.load();
        let address = config.bind_address();
        let router = self.router();
        let audit = self.state.audit.clone();

        let listener = tokio::net::TcpListener::bind(&address)
            .await
            .map_err(|err| {
                let kind = err.kind();
                anyhow::Error::new(err).context(format!(
                    "kind={kind:?} component=listener settings=server.host,server.port: could not bind the configured listener"
                ))
            })?;

        info!(
            auth = config.auth.mode.as_str(),
            token_map = config.vault.backend.as_str(),
            audit = config.audit.export.as_str(),
            trace_operations = config.telemetry.operations.as_str(),
            "redact-gateway listening"
        );

        let result = axum::serve(listener, router)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .context("kind=serve_failed component=listener operation=serve: gateway could not serve requests");

        match tokio::time::timeout(std::time::Duration::from_secs(15), audit.shutdown()).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => warn!(
                component = "audit",
                operation = "shutdown",
                kind = err.kind(),
                "audit dispatcher did not shut down cleanly"
            ),
            Err(_) => warn!(
                component = "audit",
                operation = "shutdown",
                kind = "timeout",
                "audit drain timed out; pending records may be lost"
            ),
        }
        self.state.telemetry.shutdown();
        result
    }
}

/// Build the detection engine, registering any configured pattern packs.
fn build_engine(config: &ResolvedConfig) -> Result<AnalyzerEngine> {
    let mut engine = if config.packs.disable_builtin {
        AnalyzerEngine::builder().build()
    } else {
        AnalyzerEngine::new()
    };

    if !config.packs.paths.is_empty() {
        let (recognizer, report) = load_packs(&config.packs.paths).map_err(|error| {
            let (kind, reason) = match &error {
                PackError::PathNotFound(_) => {
                    ("missing", "a configured pattern pack path does not exist")
                }
                PackError::Io { .. } => ("io", "a configured pattern pack path could not be read"),
                PackError::Parse { .. } => {
                    ("parse", "a configured pattern pack could not be parsed")
                }
            };
            anyhow::Error::new(error).context(StartupFailure::new(
                kind,
                "pattern_pack",
                "packs.paths",
                reason,
            ))
        })?;
        match recognizer {
            Some(recognizer) => {
                info!(
                    packs = report.packs_loaded,
                    patterns = report.patterns_loaded,
                    skipped = report.patterns_skipped,
                    "loaded pattern packs"
                );
                engine
                    .recognizer_registry_mut()
                    .add_recognizer(Arc::new(recognizer));
            }
            None => warn!(
                component = "pattern_pack",
                setting = "packs.paths",
                kind = "no_usable_patterns",
                "pattern pack paths matched no usable patterns"
            ),
        }
    }

    let identity = IdentityRecognizer::from_options(IdentityNerOptions {
        model_path: config.ner.model_path.clone(),
        required: config.ner.required,
    })
    .map_err(|error| {
        let (kind, reason) = match error.downcast_ref::<IdentityNerError>() {
            Some(IdentityNerError::ModelPathRequired) => {
                ("missing", "a required NER model path is not configured")
            }
            Some(IdentityNerError::ModelMissing) => {
                ("missing", "the configured NER model does not exist")
            }
            Some(IdentityNerError::ModelUnavailable) | None => (
                "load_failed",
                "the configured NER model or tokenizer could not be loaded",
            ),
        };
        error.context(StartupFailure::new(kind, "ner", "ner.model_path", reason))
    })?;
    info!(
        ner = identity.ner_available(),
        required = config.ner.required,
        "registered identity recognizer"
    );
    engine
        .recognizer_registry_mut()
        .add_recognizer(Arc::new(identity));

    if config.packs.disable_builtin && engine.recognizer_registry().recognizers().is_empty() {
        return Err(StartupFailure::new(
            "no_usable_patterns",
            "pattern_pack",
            "packs.paths",
            "built-in patterns are disabled and no pattern packs were loaded",
        )
        .into());
    }

    Ok(engine)
}

/// Resolve the key used to seal reversible token mappings.
fn build_dek(config: &ResolvedConfig) -> Result<Arc<Dek>> {
    match config.vault.data_encryption_key.as_deref() {
        Some(encoded) => Ok(Arc::new(
            Dek::from_base64(encoded)
                .context("CENSGATE_TOKEN_DEK must be a base64 encoded 32-byte key")?,
        )),
        None => {
            let generated = Dek::generate().context("could not generate a token sealing key")?;
            let tokenizing = config
                .policy
                .profiles
                .values()
                .any(|profile| profile.uses_tokenization());
            if tokenizing {
                warn!(
                    "no token sealing key is configured; an ephemeral key was generated, so \
                     tokens cannot be restored after a restart or by another replica"
                );
            }
            Ok(Arc::new(generated))
        }
    }
}

/// Resolve when the process receives an interrupt or termination signal.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    info!("shutdown signal received");
}

/// Reload configuration from its original source and swap the snapshot.
///
/// Only settings the request path reads from the snapshot take effect:
/// policy profiles, redaction behavior, and telemetry detail. Anything
/// consumed once at startup to build a listener, the provider client, the
/// detection engine, the token map, the authenticator or the audit sink keeps
/// its original value, and the changed field names are logged so an operator
/// knows a restart is needed. [`ResolvedConfig::restart_required_changes`]
/// defines that list.
///
/// A failed reload keeps the last known good configuration: a typo in a policy
/// file must not take a running gateway offline.
pub fn reload_config(handle: &ConfigHandle) -> Result<Arc<ResolvedConfig>> {
    let current = handle.load();
    let span = crate::telemetry::spans::config_reload(
        current.telemetry.operations,
        current.source.as_str(),
    );

    match ResolvedConfig::load() {
        Ok(next) => {
            let restart_required = current.restart_required_changes(&next);
            if !restart_required.is_empty() {
                warn!(
                    fields = ?restart_required,
                    "these settings changed but are only read at startup; the running gateway \
                     keeps its current values until it is restarted"
                );
            }
            // Install the effective snapshot so hot-path readers (forward flag,
            // /readyz auth mode) cannot disagree with frozen subsystems.
            let effective = current.effective_for_reload(next);
            if let Err(err) = effective.validate() {
                warn!(
                    error = %err.startup_diagnostic(),
                    "effective reloaded configuration failed validation; keeping the last good configuration"
                );
                if let Some(span) = &span {
                    crate::telemetry::spans::finish_config_reload(
                        span,
                        "failed",
                        Some("config_error"),
                    );
                }
                return Err(err.into());
            }
            info!(
                source = effective.source.as_str(),
                profiles = effective.policy.profiles.len(),
                "configuration reloaded"
            );
            handle.store(effective);
            if let Some(span) = &span {
                crate::telemetry::spans::finish_config_reload(span, "reloaded", None);
            }
            Ok(handle.load())
        }
        Err(err) => {
            warn!(error = %err.startup_diagnostic(), "configuration reload failed; keeping the last good configuration");
            if let Some(span) = &span {
                crate::telemetry::spans::finish_config_reload(span, "failed", Some("config_error"));
            }
            Err(err.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn server_builds_from_defaults() {
        let server = GatewayServer::new(ResolvedConfig::default()).await.unwrap();
        assert_eq!(server.bind_address(), "0.0.0.0:8080");
        assert_eq!(server.token_store().backend_name(), "off");
        assert_eq!(server.authenticator().mode(), "none");
    }

    #[tokio::test]
    async fn invalid_configuration_is_rejected() {
        let mut config = ResolvedConfig::default();
        config.provider.base_url = "not-a-url".to_string();
        assert!(GatewayServer::new(config).await.is_err());
    }

    #[tokio::test]
    async fn a_bad_sealing_key_fails_startup() {
        let mut config = ResolvedConfig::default();
        config.vault.data_encryption_key = Some("too-short".to_string());
        assert!(GatewayServer::new(config).await.is_err());
    }

    #[tokio::test]
    async fn disabling_builtin_patterns_without_packs_still_has_identity() {
        let mut config = ResolvedConfig::default();
        config.packs.disable_builtin = true;
        let server = GatewayServer::new(config).await.unwrap();
        let hits = server.state().engine.analyze("Hi Ada", Some("en")).unwrap();
        assert!(
            hits.detected_entities
                .iter()
                .any(|e| e.entity_type == redact_core::EntityType::Person
                    && &"Hi Ada"[e.start..e.end] == "Ada"),
            "expected Ada as PERSON, got {:?}",
            hits.detected_entities
        );
    }

    #[tokio::test]
    async fn missing_pattern_pack_paths_fail_startup() {
        let mut config = ResolvedConfig::default();
        config.packs.paths = vec![std::path::PathBuf::from("/nonexistent/packs")];
        assert!(GatewayServer::new(config).await.is_err());
    }

    #[tokio::test]
    async fn repository_pattern_packs_load() {
        let packs = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../patterns");
        let mut config = ResolvedConfig::default();
        config.packs.paths = vec![packs];
        let server = GatewayServer::new(config).await.unwrap();
        assert!(
            server
                .state()
                .engine
                .recognizer_registry()
                .recognizers()
                .len()
                >= 2
        );
    }

    #[tokio::test]
    async fn memory_token_store_is_selected_by_configuration() {
        let mut config = ResolvedConfig::default();
        config.vault.backend = crate::config::VaultBackend::Memory;
        let server = GatewayServer::new(config).await.unwrap();
        assert_eq!(server.token_store().backend_name(), "memory");
    }

    #[tokio::test]
    async fn required_ner_without_a_model_fails_startup() {
        let mut config = ResolvedConfig::default();
        config.ner.required = true;
        let err = match GatewayServer::new(config).await {
            Ok(_) => panic!("expected startup to fail"),
            Err(err) => err,
        };
        assert_eq!(
            startup_failure_diagnostic(&err),
            "kind=missing component=ner setting=ner.model_path: a required NER model path is not configured"
        );
    }

    #[tokio::test]
    async fn default_engine_registers_contextual_identity() {
        let server = GatewayServer::new(ResolvedConfig::default()).await.unwrap();
        let hits = server.state().engine.analyze("Hi Ada", Some("en")).unwrap();
        assert!(
            hits.detected_entities
                .iter()
                .any(|e| e.entity_type == redact_core::EntityType::Person
                    && &"Hi Ada"[e.start..e.end] == "Ada"),
            "expected Ada as PERSON, got {:?}",
            hits.detected_entities
        );
    }
}
