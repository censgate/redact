use super::ShardedPostgres;
use crate::{framed, Error, Scope};
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use rand::Rng;
use std::sync::Arc;

const MAX_GRAPH: usize = 1 << 20;

/// Encrypted, revisioned graph on one stable shard per tenant.
pub struct LineageStore {
    target: Arc<ShardedPostgres>,
    cipher: Aes256Gcm,
}

impl LineageStore {
    /// Use the same operator-bound generation as the token vault.
    ///
    /// # Errors
    /// Returns `Invalid` if any shard is not configured for standalone use.
    pub fn new(target: Arc<ShardedPostgres>, key: &[u8; 32]) -> Result<Self, Error> {
        if target.shards.iter().any(|shard| shard.generation.is_none()) {
            return Err(Error::Invalid);
        }
        let key = blake3::derive_key("censgate.token-store.v1.lineage", key);
        Ok(Self {
            target,
            cipher: Aes256Gcm::new(&key.into()),
        })
    }

    /// Read a consistent tenant snapshot. Only an absent row returns revision zero.
    ///
    /// # Errors
    /// Fails on an invalid scope, database failure or unauthenticated ciphertext.
    pub async fn load(&self, scope: &Scope) -> Result<(i64, Option<Vec<u8>>), Error> {
        let mut tx = self.target.shard(scope)?.begin(scope).await?;
        let row: Option<(i64, Vec<u8>)> =
            sqlx::query_as("SELECT revision,sealed FROM redact_tokens_v1.lineage WHERE tenant=$1")
                .bind(&scope.tenant)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        let Some((revision, sealed)) = row else {
            return Ok((0, None));
        };
        let (nonce, msg) = sealed.split_first_chunk::<12>().ok_or(Error::Integrity)?;
        let aad = framed(&[&scope.tenant, &scope.context, &revision.to_string()]);
        let graph = self
            .cipher
            .decrypt(&Nonce::from(*nonce), Payload { msg, aad: &aad })
            .map_err(|_| Error::Integrity)?;
        Ok((revision, Some(graph)))
    }

    /// Commit only if no other replica changed any edge since the snapshot.
    ///
    /// # Errors
    /// Rejects invalid or oversized input and reports encryption or database
    /// failures. A concurrent write returns `Ok(false)` instead of an error.
    pub async fn compare_and_set(
        &self,
        scope: &Scope,
        expected: i64,
        graph: &[u8],
    ) -> Result<bool, Error> {
        if graph.is_empty() || expected < 0 {
            return Err(Error::Invalid);
        }
        if graph.len() > MAX_GRAPH {
            return Err(Error::Capacity);
        }
        let revision = expected.checked_add(1).ok_or(Error::Capacity)?;
        let aad = framed(&[&scope.tenant, &scope.context, &revision.to_string()]);
        let mut nonce = [0u8; 12];
        rand::rng().fill_bytes(&mut nonce);
        let mut sealed = nonce.to_vec();
        sealed.extend(
            self.cipher
                .encrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: graph,
                        aad: &aad,
                    },
                )
                .map_err(|_| Error::Integrity)?,
        );
        let mut tx = self.target.shard(scope)?.begin(scope).await?;
        let query = if expected == 0 {
            sqlx::query("INSERT INTO redact_tokens_v1.lineage (tenant,revision,sealed) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING")
        } else {
            sqlx::query("UPDATE redact_tokens_v1.lineage SET revision=$2,sealed=$3 WHERE tenant=$1 AND revision=$2-1")
        };
        let result = query
            .bind(&scope.tenant)
            .bind(revision)
            .bind(sealed)
            .execute(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result.rows_affected() == 1)
    }
}
