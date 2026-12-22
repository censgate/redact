//! Tenant isolation on the JetStream provisioning path: one tenant must not
//! read, write, or erase another tenant's vault state or credentials.

mod support;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use ed25519_dalek::pkcs8::EncodePrivateKey;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use redact_gateway::config::{AuditExport, AuthMode, ResolvedConfig, VaultBackend};
use redact_gateway::GatewayServer;
use serde::Serialize;
use serde_json::{json, Value};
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

#[derive(Serialize)]
struct PassportClaims {
    sub: String,
    iss: String,
    aud: String,
    exp: u64,
    tenant_id: String,
}

fn ed25519_key(seed: [u8; 32]) -> EncodingKey {
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let der = signing.to_pkcs8_der().expect("pkcs8 ed25519");
    EncodingKey::from_ed_der(der.as_bytes())
}

fn ed25519_jwk(seed: [u8; 32], kid: &str) -> Value {
    use base64::Engine;
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "use": "sig",
        "kid": kid,
        "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signing.verifying_key().as_bytes()),
    })
}

fn mint_passport(seed: [u8; 32], kid: &str, issuer: &str, tenant_id: &str) -> String {
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(kid.to_string());
    let claims = PassportClaims {
        sub: format!("usr_{tenant_id}"),
        iss: issuer.to_string(),
        aud: "redact".to_string(),
        exp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600,
        tenant_id: tenant_id.to_string(),
    };
    encode(&header, &claims, &ed25519_key(seed)).expect("encode passport")
}

async fn spawn_eddsa_jwks(jwk: Value) -> (String, SocketAddr) {
    let keys = Arc::new(Mutex::new(json!({ "keys": [jwk] })));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let jwks_uri = format!("{issuer}/.well-known/glovebox-sts/jwks.json");
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get({
                let issuer = issuer.clone();
                let jwks_uri = jwks_uri.clone();
                move || {
                    let issuer = issuer.clone();
                    let jwks_uri = jwks_uri.clone();
                    async move {
                        Json(json!({
                            "issuer": issuer,
                            "jwks_uri": jwks_uri,
                        }))
                    }
                }
            }),
        )
        .route(
            "/.well-known/glovebox-sts/jwks.json",
            get({
                let keys = keys.clone();
                move || {
                    let keys = keys.clone();
                    async move { Json(keys.lock().unwrap().clone()) }
                }
            }),
        );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    tokio::task::yield_now().await;
    (issuer, addr)
}

async fn passport_config(seed: [u8; 32]) -> (String, ResolvedConfig) {
    let (issuer, _) = spawn_eddsa_jwks(ed25519_jwk(seed, "glovebox-1")).await;
    let mut config = ResolvedConfig::default();
    config.auth.mode = AuthMode::Oidc;
    config.auth.oidc.issuer = Some(issuer.clone());
    config.auth.oidc.audience = Some("redact".into());
    config.auth.oidc.jwks_url = Some(format!("{issuer}/.well-known/glovebox-sts/jwks.json"));
    config.auth.oidc.tenant_claim = Some("tenant_id".into());
    config.vault.backend = VaultBackend::Memory;
    config.policy = std::sync::Arc::new(policy_with(tokenize_profile(true)));
    config.audit.export = AuditExport::Ledger;
    config.audit.ledger.url = "nats://127.0.0.1:1".into();
    (issuer, config)
}

#[tokio::test]
async fn eddsa_passport_for_tenant_a_cannot_use_tenant_b() {
    let seed = [9u8; 32];
    let (issuer, mut config) = passport_config(seed).await;
    config.audit.ledger.tenants = ["tenant-a".into(), "tenant-b".into()].into();
    tenant_b_cannot_use_tenant_a(seed, &issuer, config).await;
}

#[tokio::test]
async fn tenants_named_only_by_their_passport_stay_isolated() {
    let seed = [9u8; 32];
    let (issuer, mut config) = passport_config(seed).await;
    config.audit.ledger.tenants_from_token = true;
    tenant_b_cannot_use_tenant_a(seed, &issuer, config).await;
}

#[tokio::test]
async fn a_passport_tenant_must_be_one_subject_token() {
    let seed = [9u8; 32];
    let (issuer, mut config) = passport_config(seed).await;
    config.audit.ledger.tenants_from_token = true;
    let router = GatewayServer::new(config).await.unwrap().router();
    for (tenant, status) in [
        ("tenant-a", StatusCode::OK),
        ("tenant-a.redact", StatusCode::FORBIDDEN),
        ("*", StatusCode::FORBIDDEN),
        (">", StatusCode::FORBIDDEN),
        ("_tenant", StatusCode::FORBIDDEN),
        ("TENANT-A", StatusCode::FORBIDDEN),
    ] {
        let bearer = format!(
            "Bearer {}",
            mint_passport(seed, "glovebox-1", &issuer, tenant)
        );
        let response = post_json_with_headers(
            router.clone(),
            "/v1/redact",
            json!({"text":"hello"}),
            &[("authorization", bearer.as_str())],
        )
        .await;
        assert_eq!(response.status, status, "{tenant}");
    }
}

#[tokio::test]
async fn tenants_from_a_token_need_a_verified_tenant_claim() {
    let (_, mut config) = passport_config([9u8; 32]).await;
    assert!(config.validate().is_err(), "neither a list nor the token");
    config.audit.ledger.tenants_from_token = true;
    config.validate().unwrap();
    let mut both = config.clone();
    both.audit.ledger.tenants.insert("tenant-a".into());
    assert!(both.validate().is_err(), "a list and the token");
    let mut unnamed = config.clone();
    unnamed.auth.oidc.tenant_claim = None;
    assert!(unnamed.validate().is_err(), "no tenant claim");
    let mut unbound = config.clone();
    unbound.auth.oidc.audience = None;
    unbound.auth.oidc.allow_missing_audience = true;
    assert!(unbound.validate().is_err(), "no audience");
    config.auth.mode = AuthMode::ApiKey;
    config.auth.api_keys.push("shared".into());
    assert!(config.validate().is_err(), "shared keys name no tenant");
}

async fn tenant_b_cannot_use_tenant_a(seed: [u8; 32], issuer: &str, config: ResolvedConfig) {
    config.validate().unwrap();

    let server = GatewayServer::new(config).await.unwrap();
    let router = server.router();
    let token_a = mint_passport(seed, "glovebox-1", issuer, "tenant-a");
    let token_b = mint_passport(seed, "glovebox-1", issuer, "tenant-b");
    let owner = [("authorization", format!("Bearer {token_a}"))];
    let foreign = [
        ("authorization", format!("Bearer {token_b}")),
        ("x-tenant-id", "tenant-a".into()),
    ];
    let owner_headers: Vec<(&str, &str)> = owner.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let foreign_headers: Vec<(&str, &str)> =
        foreign.iter().map(|(k, v)| (*k, v.as_str())).collect();

    let original = json!({"text":"alpha@example.com", "session_id":"shared-context"});
    let minted = post_json_with_headers(
        router.clone(),
        "/v1/redact",
        original.clone(),
        &owner_headers,
    )
    .await;
    assert_eq!(minted.status, StatusCode::OK);
    assert_ne!(minted.json()["text"], original["text"]);

    let verify_foreign = post_json_with_headers(
        router.clone(),
        "/v1/vault/context/verify",
        json!({"vault":{"context_id":"shared-context"}}),
        &foreign_headers,
    )
    .await;
    assert_eq!(verify_foreign.status, StatusCode::OK);
    assert_eq!(
        verify_foreign.json()["state"],
        "absent",
        "tenant B passport must not observe tenant A's vault context"
    );

    let restore = json!({"text":minted.json()["text"], "session_id":"shared-context"});
    let restored_foreign = post_json_with_headers(
        router.clone(),
        "/v1/restore",
        restore.clone(),
        &foreign_headers,
    )
    .await;
    assert_ne!(
        restored_foreign.json()["text"],
        original["text"],
        "tenant B passport must not restore tenant A's mappings"
    );

    let restored_owner =
        post_json_with_headers(router, "/v1/restore", restore, &owner_headers).await;
    assert_eq!(restored_owner.status, StatusCode::OK);
    assert_eq!(restored_owner.json()["text"], original["text"]);

    // No broker is listening. Each tenant's worker received its records and
    // reports that it could not deliver them.
    assert!(server.audit().shutdown().await.is_err());
    assert!(server.audit().dropped() >= 3);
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
