//! Authenticated gateway adapter for bounded token-store operations.
use super::{
    register_direct_predecessor, subject_closure, CredentialLineage, LineagePersistError,
    TenantLineageGraph, TokenMapError, TokenMapStore,
};
use crate::redact::token::{Dek, TokenMapping};
use redact_token_store::postgres::{LineageStore, Postgres, ShardedPostgres};
use redact_token_store::{
    ContextState, Error, LegacyValue, Scope, TokenStore, Vault, MAX_BATCH, MAX_RESPONSE_BYTES,
};
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock},
    time::Duration,
};

#[allow(
    clippy::expect_used,
    reason = "fixed pattern literal, exercised by the vault tests"
)]
static REFERENCES: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"\[[A-Z][A-Z0-9_]*_[0-9]+\]").expect("static token expression")
});

fn connection_options(url: &str) -> Result<PgConnectOptions, TokenMapError> {
    let options = url
        .parse::<PgConnectOptions>()
        .map_err(|_| failure(Error::Invalid))?;
    let local = options
        .get_host()
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback());
    if options.get_socket().is_some()
        || (!local && !matches!(options.get_ssl_mode(), PgSslMode::VerifyFull))
    {
        return Err(failure(Error::Invalid));
    }
    Ok(options.extra_float_digits(None))
}

/// The non-secret generation commitment for these settings and this key.
///
/// # Errors
/// Rejects settings that cannot be serialized.
pub fn commitment(
    settings: &crate::config::IndexedTokenSettings,
    dek: &Dek,
) -> Result<String, TokenMapError> {
    let routing = serde_json::to_vec(&(&settings.shard_ids, &settings.ownership))
        .map_err(|_| failure(Error::Invalid))?;
    let key = dek.token_store_key();
    Ok(if settings.legacy_writers_drained {
        Vault::configuration_commitment(&key, &routing)
    } else {
        Vault::greenfield_commitment(&key, &routing)
    })
}

/// Build bounded shard pools and validate their operator-installed generation.
///
/// # Errors
/// Rejects inconsistent storage modes, invalid settings, unsafe connections,
/// unavailable databases and mismatched generations.
pub async fn build(
    settings: &crate::config::IndexedTokenSettings,
    source: Option<Arc<dyn TokenMapStore>>,
    dek: Arc<Dek>,
    ttl_secs: u64,
) -> Result<IndexedStore, TokenMapError> {
    if settings.legacy_writers_drained != source.is_some() || ttl_secs == 0 {
        return Err(failure(Error::Invalid));
    }
    let commitment = commitment(settings, &dek)?;
    let mut shards = Vec::new();
    for (id, env_name) in settings.shard_ids.iter().zip(&settings.connection_env) {
        let url = std::env::var(env_name).map_err(unavailable)?;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(16)
            .acquire_timeout(Duration::from_secs(2))
            .connect_with(connection_options(&url)?)
            .await
            .map_err(unavailable)?;
        let shard = if source.is_some() {
            let shard = Postgres::new(pool).await.map_err(failure)?;
            shard
                .verify_configuration(&commitment, id)
                .await
                .map_err(failure)?;
            shard
        } else {
            Postgres::standalone(pool, commitment.clone(), id.clone())
                .await
                .map_err(failure)?
        };
        shards.push(Arc::new(shard));
    }
    let ownership: [usize; 256] = settings
        .ownership
        .clone()
        .try_into()
        .map_err(|_| failure(Error::Invalid))?;
    let target = Arc::new(ShardedPostgres::new(shards, ownership).map_err(failure)?);
    let retention = Duration::from_secs(ttl_secs);
    if let Some(source) = source {
        return IndexedStore::new(target, source, dek, retention);
    }
    let lineage = LineageStore::new(target.clone(), &dek.token_store_key()).map_err(failure)?;
    IndexedStore::assemble(
        target,
        Authority::Postgres(Box::new(lineage)),
        dek,
        retention,
    )
}

/// Expiry-maintenance eligibility of one authorized context. Carries no
/// identifiers so it is safe to record as a telemetry outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceState {
    /// Active in standalone mode or imported with legacy cleanup complete.
    Eligible,
    /// Imported but legacy cleanup is unfinished; the request path owns it.
    CleanupPending,
    /// Permanently retired; ciphertext was already destroyed.
    Retired,
    /// Never imported; maintenance must not start its migration.
    NotImported,
}

enum Authority {
    Postgres(Box<LineageStore>),
    Migration(Arc<dyn TokenMapStore>),
}

/// Indexed token storage with one generation-bound credential authority.
pub struct IndexedStore {
    vault: Vault,
    authority: Authority,
    dek: Arc<Dek>,
    retention: Duration,
    backend: &'static str,
}
impl std::fmt::Debug for IndexedStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IndexedStore")
            .field("backend", &self.backend)
            .finish_non_exhaustive()
    }
}
/// Content-free `error.type` label for an indexed-store outcome. Typed so a
/// dashboard can separate overload (`busy`, `capacity`) and dependency loss
/// (`unavailable`) from the terminal, expected `retired` and from integrity
/// failures. Never carries identifiers, labels or backend diagnostics.
pub fn error_type(error: &TokenMapError) -> &'static str {
    match error {
        TokenMapError::Indexed(Error::Invalid) => "invalid",
        TokenMapError::Indexed(Error::Retired) => "retired",
        TokenMapError::Indexed(Error::Unavailable) => "unavailable",
        TokenMapError::Indexed(Error::Busy) => "busy",
        TokenMapError::Indexed(Error::Capacity) => "capacity",
        TokenMapError::Indexed(Error::Integrity) => "integrity",
        TokenMapError::LegacyHistory => "legacy_history",
        _ => "dependency",
    }
}

/// Record one indexed token-store operation as RED: rate and errors through the
/// operation counter and duration through the histogram, with
/// `redact.tokenmap.backend="indexed"`, a fixed `operation` (`intern`,
/// `resolve`, `erase`) and, on failure, the typed `error.type`.
pub fn record_operation<T>(
    metrics: &crate::telemetry::Metrics,
    operation: &str,
    started: std::time::Instant,
    result: &Result<T, TokenMapError>,
) {
    metrics.record_tokenmap_operation(
        "indexed",
        operation,
        started.elapsed().as_secs_f64(),
        result.as_ref().err().map(error_type),
    );
}

fn failure(error: Error) -> TokenMapError {
    TokenMapError::Indexed(error)
}
fn unavailable(_: impl std::fmt::Display) -> TokenMapError {
    failure(Error::Unavailable)
}
fn source_failure(error: TokenMapError) -> TokenMapError {
    match error {
        TokenMapError::LegacyHistory => TokenMapError::LegacyHistory,
        TokenMapError::Indexed(error) => failure(error),
        TokenMapError::Conflict(_) => failure(Error::Integrity),
        TokenMapError::Disabled => failure(Error::Invalid),
        // Legacy transport diagnostics may include backend paths. Keep the
        // indexed boundary content-free while retaining typed outcomes.
        _ => failure(Error::Unavailable),
    }
}

impl IndexedStore {
    /// Classify an authorized subject-bound context for expiry maintenance
    /// without importing, freezing or cleaning its legacy source. Maintenance
    /// must never expand migration scope through the request preparation path.
    pub async fn maintenance_state(
        &self,
        tenant: &str,
        context: &str,
    ) -> Result<MaintenanceState, TokenMapError> {
        let scope = self.scope(tenant, context)?;
        Ok(
            match self.vault.context_state(&scope).await.map_err(failure)? {
                ContextState::Active if matches!(self.authority, Authority::Postgres(_)) => {
                    MaintenanceState::Eligible
                }
                ContextState::Imported { .. }
                    if matches!(self.authority, Authority::Postgres(_)) =>
                {
                    return Err(failure(Error::Integrity))
                }
                ContextState::Imported {
                    legacy_clean: true, ..
                } => MaintenanceState::Eligible,
                ContextState::Imported {
                    legacy_clean: false,
                    ..
                } => MaintenanceState::CleanupPending,
                ContextState::Retired => MaintenanceState::Retired,
                ContextState::Absent => MaintenanceState::NotImported,
                ContextState::Active => return Err(failure(Error::Integrity)),
            },
        )
    }
    /// Maintenance worker entry point for an authorized subject-bound context.
    /// Clears at most `limit` expired ciphertexts; identity reservations remain.
    /// Never starts a migration or cleans a pending source.
    /// Retry bounded batches until zero.
    pub async fn purge_expired(
        &self,
        tenant: &str,
        context: &str,
        limit: usize,
    ) -> Result<usize, TokenMapError> {
        if limit == 0 || limit > MAX_BATCH {
            return Err(failure(Error::Invalid));
        }
        match self.maintenance_state(tenant, context).await? {
            MaintenanceState::Eligible => {}
            // Retirement already destroyed ciphertext; nothing to expire.
            MaintenanceState::Retired => return Ok(0),
            MaintenanceState::CleanupPending | MaintenanceState::NotImported => {
                return Err(failure(Error::Invalid))
            }
        }
        let scope = self.scope(tenant, context)?;
        self.vault
            .purge_expired(&scope, limit)
            .await
            .map_err(failure)
    }
    /// Wrap a durable target and its legacy source after the writer drain barrier.
    pub fn new(
        target: Arc<dyn TokenStore>,
        source: Arc<dyn TokenMapStore>,
        dek: Arc<Dek>,
        retention: Duration,
    ) -> Result<Self, TokenMapError> {
        if retention.is_zero() || source.backend_name() == "off" || source.indexed().is_some() {
            return Err(failure(Error::Invalid));
        }
        Self::assemble(target, Authority::Migration(source), dek, retention)
    }
    fn assemble(
        target: Arc<dyn TokenStore>,
        authority: Authority,
        dek: Arc<Dek>,
        retention: Duration,
    ) -> Result<Self, TokenMapError> {
        let backend = target.backend();
        Ok(Self {
            vault: Vault::new(target, dek.token_store_key(), 64, Duration::from_secs(10))
                .map_err(failure)?,
            authority,
            dek,
            retention,
            backend,
        })
    }
    fn scope(&self, tenant: &str, subject_bound_context: &str) -> Result<Scope, TokenMapError> {
        self.vault
            .scope(tenant, "gateway-subject-bound-v1", subject_bound_context)
            .map_err(failure)
    }
    async fn prepare(&self, tenant: &str, context: &str) -> Result<Scope, TokenMapError> {
        let scope = self.scope(tenant, context)?;
        let Authority::Migration(legacy) = &self.authority else {
            return Ok(scope);
        };
        let source = match self.vault.context_state(&scope).await.map_err(failure)? {
            ContextState::Imported {
                legacy_clean: true, ..
            }
            | ContextState::Retired => return Ok(scope),
            ContextState::Imported {
                source,
                legacy_clean: false,
            } => source,
            ContextState::Active => return Err(failure(Error::Integrity)),
            ContextState::Absent => {
                let frozen = legacy.freeze(tenant, context).await;
                // A peer can import and destroy the frozen source after our
                // initial Absent read. Its committed target lifecycle is now
                // authoritative; never re-import the cleared source as empty.
                match self.vault.context_state(&scope).await.map_err(failure)? {
                    ContextState::Imported {
                        legacy_clean: true, ..
                    }
                    | ContextState::Retired => return Ok(scope),
                    ContextState::Imported {
                        source,
                        legacy_clean: false,
                    } => source,
                    ContextState::Active => return Err(failure(Error::Integrity)),
                    ContextState::Absent => {
                        let frozen = frozen.map_err(source_failure)?;
                        if frozen.mappings.len() > redact_token_store::MAX_IMPORT_ENTRIES
                            || frozen
                                .mappings
                                .iter()
                                .map(|m| m.sealed_value.len())
                                .sum::<usize>()
                                > redact_token_store::MAX_IMPORT_BYTES
                        {
                            return Err(failure(Error::Capacity));
                        }
                        let values: Vec<_> = frozen
                            .mappings
                            .iter()
                            .map(|m| {
                                Ok(LegacyValue {
                                    token: m.token.clone(),
                                    kind: m.entity_type.clone(),
                                    original: self
                                        .dek
                                        .open(&m.sealed_value)
                                        .map_err(|_| failure(Error::Integrity))?,
                                    expires_ms: frozen.expires_ms,
                                })
                            })
                            .collect::<Result<_, TokenMapError>>()?;
                        self.vault
                            .import_legacy(&scope, &values)
                            .await
                            .map_err(failure)?
                    }
                }
            }
        };
        legacy
            .clear_frozen(tenant, context)
            .await
            .map_err(source_failure)?;
        self.vault
            .complete_legacy_cleanup(&scope, &source)
            .await
            .map_err(failure)?;
        Ok(scope)
    }
    async fn graph(
        &self,
        store: &LineageStore,
        tenant: &str,
    ) -> Result<(Scope, i64, TenantLineageGraph), TokenMapError> {
        let scope = self
            .vault
            .scope(tenant, "gateway-lineage-v1", "graph")
            .map_err(failure)?;
        let (revision, bytes) = store.load(&scope).await.map_err(failure)?;
        let graph = bytes
            .as_deref()
            .map(serde_json::from_slice)
            .transpose()
            .map_err(|_| failure(Error::Integrity))?
            .unwrap_or_default();
        Ok((scope, revision, graph))
    }

    async fn edit_graph<T>(
        &self,
        store: &LineageStore,
        tenant: &str,
        edit: impl Fn(&mut TenantLineageGraph) -> Result<T, super::LineageRegisterError>,
    ) -> Result<T, LineagePersistError> {
        tokio::time::timeout(Duration::from_secs(10), async {
            for _ in 0..8 {
                let (scope, revision, mut graph) = self.graph(store, tenant).await?;
                let result = edit(&mut graph)?;
                let bytes = serde_json::to_vec(&graph).map_err(|_| failure(Error::Integrity))?;
                if store
                    .compare_and_set(&scope, revision, &bytes)
                    .await
                    .map_err(failure)?
                {
                    return Ok(result);
                }
            }
            Err(failure(Error::Busy).into())
        })
        .await
        .map_err(unavailable)?
    }

    /// Atomically assign durable identities to request-local placeholders.
    pub async fn commit(
        &self,
        tenant: &str,
        context: &str,
        mappings: &[TokenMapping],
    ) -> Result<HashMap<String, String>, TokenMapError> {
        tokio::time::timeout(Duration::from_secs(10), async {
            if mappings.len() > MAX_BATCH {
                return Err(failure(Error::Capacity));
            }
            let scope = self.prepare(tenant, context).await?;
            let values: Vec<_> = mappings
                .iter()
                .map(|m| {
                    Ok((
                        m.entity_type.clone(),
                        self.dek
                            .open(&m.sealed_value)
                            .map_err(|_| failure(Error::Integrity))?,
                    ))
                })
                .collect::<Result<_, TokenMapError>>()?;
            let tokens = self
                .vault
                .intern(&scope, &values, self.retention)
                .await
                .map_err(failure)?;
            Ok(mappings
                .iter()
                .zip(tokens)
                .map(|(m, t)| (m.token.clone(), t))
                .collect())
        })
        .await
        .map_err(unavailable)?
    }
    /// Fetch/decrypt distinct references only. Bounds input and expanded output.
    pub async fn lookup(
        &self,
        tenant: &str,
        context: &str,
        text: &str,
    ) -> Result<HashMap<String, String>, TokenMapError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        tokio::time::timeout_at(deadline, async {
            if text.len() > MAX_RESPONSE_BYTES {
                return Err(failure(Error::Capacity));
            }
            let mut refs = std::collections::BTreeMap::<String, usize>::new();
            for m in REFERENCES.find_iter(text) {
                *refs.entry(m.as_str().into()).or_default() += 1;
            }
            if refs.len() > MAX_BATCH {
                return Err(failure(Error::Capacity));
            }
            let scope = self.prepare(tenant, context).await?;
            let tokens: Vec<_> = refs.keys().cloned().collect();
            let originals = self.vault.resolve(&scope, &tokens).await.map_err(failure)?;
            let mut size = text.len();
            let mut lookup = HashMap::new();
            for (token, original) in tokens.into_iter().zip(originals) {
                if let Some(original) = original {
                    size = size
                        .checked_add(
                            original
                                .len()
                                .saturating_sub(token.len())
                                .checked_mul(refs[&token])
                                .ok_or_else(|| failure(Error::Capacity))?,
                        )
                        .ok_or_else(|| failure(Error::Capacity))?;
                    if size > MAX_RESPONSE_BYTES {
                        return Err(failure(Error::Capacity));
                    }
                    lookup.insert(token, original);
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(failure(Error::Unavailable));
            }
            Ok(lookup)
        })
        .await
        .map_err(unavailable)?
    }
}
#[async_trait::async_trait]
impl TokenMapStore for IndexedStore {
    fn backend_name(&self) -> &'static str {
        self.backend
    }
    fn indexed(&self) -> Option<&IndexedStore> {
        Some(self)
    }
    async fn put(&self, _: &str, _: &str, _: &[TokenMapping]) -> Result<(), TokenMapError> {
        Err(failure(Error::Invalid))
    }
    async fn get(&self, _: &str, _: &str) -> Result<Vec<TokenMapping>, TokenMapError> {
        Err(failure(Error::Invalid))
    }
    async fn delete(&self, tenant: &str, context: &str) -> Result<(), TokenMapError> {
        self.purge(tenant, context).await
    }
    async fn purge(&self, tenant: &str, context: &str) -> Result<(), TokenMapError> {
        self.vault
            .retire(&self.scope(tenant, context)?)
            .await
            .map_err(failure)?;
        let Authority::Migration(source) = &self.authority else {
            return Ok(());
        };
        source
            .fence_for_erasure(tenant, context)
            .await
            .map_err(source_failure)?;
        source
            .clear_frozen(tenant, context)
            .await
            .map_err(source_failure)
    }
    async fn exists(&self, tenant: &str, context: &str) -> Result<bool, TokenMapError> {
        let state = self
            .vault
            .context_state(&self.scope(tenant, context)?)
            .await
            .map_err(failure)?;
        if state == ContextState::Absent {
            let Authority::Migration(source) = &self.authority else {
                return Ok(false);
            };
            return source.exists(tenant, context).await.map_err(source_failure);
        }
        if state == ContextState::Retired {
            self.purge(tenant, context).await?;
        }
        Ok(state != ContextState::Retired)
    }
    async fn get_lineage(
        &self,
        tenant: &str,
        subject: &str,
    ) -> Result<CredentialLineage, TokenMapError> {
        match &self.authority {
            Authority::Migration(source) => source.get_lineage(tenant, subject).await,
            Authority::Postgres(store) => {
                let (_, _, graph) =
                    tokio::time::timeout(Duration::from_secs(10), self.graph(store, tenant))
                        .await
                        .map_err(unavailable)??;
                Ok(CredentialLineage {
                    predecessors: subject_closure(&graph, subject)
                        .map_err(|_| failure(Error::Integrity))?,
                    revision: graph.subjects.get(subject).map_or(0, |row| row.revision),
                })
            }
        }
    }
    async fn put_lineage(
        &self,
        tenant: &str,
        subject: &str,
        lineage: &CredentialLineage,
    ) -> Result<(), TokenMapError> {
        match &self.authority {
            Authority::Migration(source) => source.put_lineage(tenant, subject, lineage).await,
            Authority::Postgres(store) => self
                .edit_graph(store, tenant, |graph| {
                    graph.subjects.insert(subject.to_owned(), lineage.clone());
                    for name in graph.subjects.keys() {
                        subject_closure(graph, name)?;
                    }
                    Ok(())
                })
                .await
                .map_err(|err| match err {
                    LineagePersistError::Store(error) => error,
                    LineagePersistError::Register(_) => failure(Error::Invalid),
                }),
        }
    }
    async fn register_predecessor(
        &self,
        tenant: &str,
        current: &str,
        previous: &str,
    ) -> Result<CredentialLineage, LineagePersistError> {
        match &self.authority {
            Authority::Migration(source) => {
                source.register_predecessor(tenant, current, previous).await
            }
            Authority::Postgres(store) => {
                self.edit_graph(store, tenant, |graph| {
                    register_direct_predecessor(graph, current, previous)
                })
                .await
            }
        }
    }
    async fn health(&self) -> Result<(), TokenMapError> {
        tokio::time::timeout(Duration::from_secs(2), async {
            self.vault.health().await.map_err(failure)?;
            if let Authority::Migration(source) = &self.authority {
                source.health().await.map_err(source_failure)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| failure(Error::Unavailable))?
    }
}

/// Replace generated references in JSON string values, preserving keys/types.
pub fn replace_payload(value: &mut serde_json::Value, replacements: &HashMap<String, String>) {
    match value {
        serde_json::Value::String(s) => *s = crate::redact::token::restore_text(s, replacements).0,
        serde_json::Value::Array(items) => {
            for item in items {
                replace_payload(item, replacements);
            }
        }
        serde_json::Value::Object(items) => {
            for item in items.values_mut() {
                replace_payload(item, replacements);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_postgres_requires_verified_tls() {
        for mode in ["disable", "prefer", "require", "verify-ca"] {
            assert!(
                connection_options(&format!("postgres://db.internal/app?sslmode={mode}")).is_err()
            );
        }
        assert!(connection_options("postgres://db.internal/app?sslmode=verify-full").is_ok());
        assert!(connection_options("postgres://127.0.0.1/app?sslmode=disable").is_ok());
        assert!(
            connection_options("postgres://127.0.0.1/app?host=db.internal&sslmode=disable")
                .is_err()
        );
    }

    #[test]
    fn source_history_remains_distinct_from_integrity_and_dependency_failures() {
        let history = source_failure(TokenMapError::LegacyHistory);
        assert!(matches!(history, TokenMapError::LegacyHistory));
        assert_eq!(error_type(&history), "legacy_history");
        for error in [
            TokenMapError::Indexed(Error::Integrity),
            TokenMapError::Conflict("synthetic conflict".into()),
        ] {
            let error = source_failure(error);
            assert!(matches!(error, TokenMapError::Indexed(Error::Integrity)));
            assert_eq!(error_type(&error), "integrity");
        }
        for error in [
            TokenMapError::Backend("synthetic decoding failure".into()),
            TokenMapError::Unavailable("synthetic transport failure".into()),
        ] {
            assert!(matches!(
                source_failure(error),
                TokenMapError::Indexed(Error::Unavailable)
            ));
        }
    }
}
