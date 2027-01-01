// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! A successful OIDC sign-in logs neither the subject nor the tenant.
//!
//! Keep this the only test in the file. `tracing` caches for the whole process
//! whether anyone listens to an event, so a sign-in in a parallel test without
//! a subscriber can switch the event off before this one captures it.

#![cfg(feature = "oidc")]

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::{header::AUTHORIZATION, HeaderMap, HeaderValue};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use ed25519_dalek::pkcs8::EncodePrivateKey;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use redact_gateway::auth::{Authenticator, OidcAuthenticator};
use redact_gateway::config::OidcSettings;
use serde_json::json;
use tracing::instrument::WithSubscriber;

const KID: &str = "test-key-1";
const SUBJECT: &str = "usr_01example00000000000000";
const TENANT: &str = "ten_example_one";

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Serve discovery and the public key, and return the issuer URL.
async fn spawn_issuer(key: &ed25519_dalek::SigningKey) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let discovery = json!({ "issuer": issuer, "jwks_uri": format!("{issuer}/jwks") });
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes());
    let jwks = json!({ "keys": [{
        "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": KID, "x": x,
    }] });
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || async move { Json(discovery) }),
        )
        .route("/jwks", get(move || async move { Json(jwks) }));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    issuer
}

#[tokio::test]
async fn oidc_auth_trace_omits_subject_and_tenant() {
    let key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let issuer = spawn_issuer(&key).await;
    let auth = OidcAuthenticator::new(&OidcSettings {
        issuer: Some(issuer.clone()),
        audience: Some("gateway".to_string()),
        jwks_url: None,
        required_scopes: Vec::new(),
        tenant_claim: None,
        profile_claim: None,
        jwks_refresh_secs: 300,
        leeway_secs: 60,
        allow_missing_audience: false,
    })
    .unwrap();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(KID.to_string());
    let claims = json!({
        "sub": SUBJECT, "iss": issuer, "aud": "gateway", "tenant_id": TENANT,
        "exp": now + 3600, "nbf": now - 10,
    });
    let der = key.to_pkcs8_der().unwrap();
    let token = encode(&header, &claims, &EncodingKey::from_ed_der(der.as_bytes())).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );

    let buffer = LogBuffer::default();
    let captured = buffer.0.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || buffer.clone())
        .finish();
    let ctx = auth
        .authenticate(&headers)
        .with_subscriber(subscriber)
        .await
        .unwrap();
    assert_eq!(ctx.subject.as_deref(), Some(SUBJECT));
    assert_eq!(ctx.tenant, TENANT);

    let output = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
    assert!(
        output.contains("oidc authentication succeeded"),
        "expected auth debug event, got: {output}"
    );
    assert!(
        !output.contains(SUBJECT),
        "subject leaked into logs: {output}"
    );
    assert!(
        !output.contains(TENANT),
        "tenant leaked into logs: {output}"
    );
}
