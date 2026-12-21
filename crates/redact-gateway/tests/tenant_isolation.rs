//! Tenant isolation on the JetStream provisioning path: one tenant must not
//! read, write, or erase another tenant's vault state or credentials.

mod support;

use axum::http::StatusCode;
use redact_gateway::config::{AuditExport, AuthMode, ResolvedConfig, VaultBackend};
use redact_gateway::GatewayServer;
use serde_json::json;
use support::*;

fn two_tenant_config(alpha: std::path::PathBuf, beta: std::path::PathBuf) -> ResolvedConfig {
    let mut config = ResolvedConfig::default();
    config.auth.mode = AuthMode::ApiKey;
    config.auth.tenant_key_files = [("alpha".into(), alpha), ("beta".into(), beta)].into();
    config.vault.backend = VaultBackend::Memory;
    config.policy = std::sync::Arc::new(policy_with(tokenize_profile(true)));
    config.audit.export = AuditExport::Ledger;
    config.audit.ledger.url = "nats://127.0.0.1:1".into();
    config.audit.ledger.tenants.insert("alpha".into());
    config.audit.ledger.tenants.insert("beta".into());
    config
}

#[tokio::test]
async fn cross_tenant_vault_erase_verify_and_predecessors() {
    let files = tempfile::tempdir().unwrap();
    let alpha = files.path().join("alpha.key");
    let beta = files.path().join("beta.key");
    std::fs::write(&alpha, "caller-alpha\n").unwrap();
    std::fs::write(&beta, "caller-beta\n").unwrap();
    let config = two_tenant_config(alpha, beta);
    config.validate().unwrap();
    let server = GatewayServer::new(config).await.unwrap();
    let router = server.router();

    let owner = [("authorization", "Bearer caller-alpha")];
    let foreign = [
        ("authorization", "Bearer caller-beta"),
        ("x-tenant-id", "alpha"),
    ];
    let original = json!({"text":"alpha@example.com", "session_id":"shared-context"});
    let minted =
        post_json_with_headers(router.clone(), "/v1/redact", original.clone(), &owner).await;
    assert_eq!(minted.status, StatusCode::OK);
    assert_ne!(minted.json()["text"], original["text"]);

    let verify_owner = post_json_with_headers(
        router.clone(),
        "/v1/vault/context/verify",
        json!({"vault":{"context_id":"shared-context"}}),
        &owner,
    )
    .await;
    assert_eq!(verify_owner.status, StatusCode::OK);
    assert_eq!(verify_owner.json()["state"], "present");

    let verify_foreign = post_json_with_headers(
        router.clone(),
        "/v1/vault/context/verify",
        json!({"vault":{"context_id":"shared-context"}}),
        &foreign,
    )
    .await;
    assert_eq!(verify_foreign.status, StatusCode::OK);
    assert_eq!(
        verify_foreign.json()["state"],
        "absent",
        "foreign tenant must not observe another tenant's vault context"
    );

    let erase_foreign = delete_json_with_headers(
        router.clone(),
        "/v1/vault/context",
        json!({"vault":{"context_id":"shared-context"}}),
        &foreign,
    )
    .await;
    assert_eq!(erase_foreign.status, StatusCode::OK);

    let restore = json!({"text":minted.json()["text"], "session_id":"shared-context"});
    let restored = post_json_with_headers(router.clone(), "/v1/restore", restore, &owner).await;
    assert_eq!(
        restored.json()["text"],
        original["text"],
        "foreign tenant erase must not delete another tenant's mappings"
    );

    let predecessor = post_json_with_headers(
        router.clone(),
        "/v1/credentials/predecessors",
        json!({}),
        &[
            ("authorization", "Bearer caller-alpha"),
            ("x-predecessor-authorization", "Bearer caller-beta"),
        ],
    )
    .await;
    assert_eq!(
        predecessor.status,
        StatusCode::BAD_REQUEST,
        "predecessor registration must refuse a credential from another tenant"
    );

    let unknown = post_json_with_headers(
        router,
        "/v1/redact",
        json!({"text":"hello"}),
        &[("authorization", "Bearer caller-gamma")],
    )
    .await;
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);

    let _ = server.audit().shutdown().await;
}

#[tokio::test]
async fn unprovisioned_authenticated_tenant_is_refused() {
    let files = tempfile::tempdir().unwrap();
    let alpha = files.path().join("alpha.key");
    std::fs::write(&alpha, "caller-alpha\n").unwrap();
    let mut config = ResolvedConfig::default();
    config.auth.mode = AuthMode::ApiKey;
    config.auth.tenant_key_files = [("alpha".into(), alpha)].into();
    config.vault.backend = VaultBackend::Memory;
    config.audit.export = AuditExport::Ledger;
    config.audit.ledger.url = "nats://127.0.0.1:1".into();
    config.audit.ledger.tenants.insert("beta".into());
    assert!(
        config.validate().is_err(),
        "provisioning must refuse a tenant key map that does not match JetStream tenants"
    );
}
