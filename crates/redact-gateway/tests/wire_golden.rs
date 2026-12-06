// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! Wire golden for the gateway `/v1/redact` and `/v1/restore` contract.
//! Drives the real router with representative requests and compares the
//! inferred request/response schema with `testdata/wire/redact-gateway.json`,
//! so any field rename, removal, type change or new required field fails
//! until the golden is regenerated.

mod support;

#[path = "../../../testdata/wire/schema.rs"]
mod schema;

use std::collections::BTreeMap;

use axum::http::StatusCode;
use redact_gateway::config::{AuthMode, VaultBackend};
use serde_json::{json, Value};
use support::*;

const REGENERATE: &str = "REDACT_UPDATE_GOLDENS=1 cargo test -p redact-gateway --test wire_golden";

/// Paths whose object keys are data (entity types, actions), not field names.
const MAP_PATHS: &[&str] = &[
    "/outcome/entity_counts",
    "/outcome/action_counts",
    "/outcome/entity_action_counts",
    "/outcome/entity_action_counts/*",
];

const AUTH: &[(&str, &str)] = &[("authorization", "Bearer wire-key")];

#[derive(Default)]
struct Samples {
    requests: BTreeMap<&'static str, Vec<Value>>,
    responses: BTreeMap<(&'static str, u16), Vec<Value>>,
}

impl Samples {
    async fn record(
        &mut self,
        router: &axum::Router,
        uri: &'static str,
        body: Value,
        headers: &[(&str, &str)],
        expected: StatusCode,
    ) -> Value {
        let response = post_json_with_headers(router.clone(), uri, body.clone(), headers).await;
        let json = response.json();
        assert_eq!(response.status, expected, "{uri} {body} -> {json}");
        if expected.is_success() {
            self.requests.entry(uri).or_default().push(body);
        }
        self.responses
            .entry((uri, expected.as_u16()))
            .or_default()
            .push(json.clone());
        json
    }
}

#[tokio::test]
async fn gateway_redact_and_restore_wire_schema_matches_golden() {
    let upstream = mock_json_upstream(chat_response("ok")).await;
    let mut config = config_for(&upstream);
    config.vault.backend = VaultBackend::Memory;
    config.auth.mode = AuthMode::ApiKey;
    config.auth.api_keys = vec!["wire-key".to_string()];
    let router = router_for(config).await;
    let mut s = Samples::default();

    let text = "mail alice@example.com from 203.0.113.42";
    s.record(
        &router,
        "/v1/redact",
        json!({"text": text}),
        AUTH,
        StatusCode::OK,
    )
    .await;
    let tokenized = s
        .record(
            &router,
            "/v1/redact",
            json!({"text": text, "profile": "reversible", "session_id": "wire-s1"}),
            AUTH,
            StatusCode::OK,
        )
        .await;
    assert_eq!(tokenized["profile"], "reversible");
    assert_eq!(tokenized["session_id"], "wire-s1");
    let blocked = s
        .record(
            &router,
            "/v1/redact",
            json!({"text": format!("key {}", sample_aws_access_key()), "profile": "strict"}),
            AUTH,
            StatusCode::OK,
        )
        .await;
    assert_eq!(blocked["blocked"], true);
    let vaulted = s
        .record(
            &router,
            "/v1/redact",
            json!({"text": text, "profile": "reversible", "vault": {"context_id": "wire-s2"}}),
            AUTH,
            StatusCode::OK,
        )
        .await;
    s.record(
        &router,
        "/v1/redact",
        json!({"text": text, "profile": "no-such-profile"}),
        AUTH,
        StatusCode::BAD_REQUEST,
    )
    .await;
    s.record(
        &router,
        "/v1/redact",
        json!({"text": text}),
        &[],
        StatusCode::UNAUTHORIZED,
    )
    .await;

    let restored = s
        .record(
            &router,
            "/v1/restore",
            json!({"text": tokenized["text"], "session_id": "wire-s1"}),
            AUTH,
            StatusCode::OK,
        )
        .await;
    assert_eq!(restored["text"], text);
    s.record(
        &router,
        "/v1/restore",
        json!({"text": vaulted["text"], "vault": {"context_id": "wire-s2"}}),
        AUTH,
        StatusCode::OK,
    )
    .await;
    s.record(
        &router,
        "/v1/restore",
        json!({"text": "unknown [EMAIL_ADDRESS_9]", "session_id": "wire-s1"}),
        AUTH,
        StatusCode::OK,
    )
    .await;
    s.record(
        &router,
        "/v1/restore",
        json!({"text": tokenized["text"], "session_id": "wire-s1"}),
        &[],
        StatusCode::UNAUTHORIZED,
    )
    .await;

    let mut endpoints = serde_json::Map::new();
    for ((uri, status), bodies) in &s.responses {
        let entry = endpoints
            .entry(format!("POST {uri}"))
            .or_insert_with(|| json!({"responses": {}}));
        if let Some(reqs) = s.requests.get(uri) {
            let refs: Vec<&Value> = reqs.iter().collect();
            entry["request"] = schema::infer(&refs, MAP_PATHS);
        }
        let refs: Vec<&Value> = bodies.iter().collect();
        entry["responses"][status.to_string()] = schema::infer(&refs, MAP_PATHS);
    }

    let golden = json!({
        "$comment": format!("Generated by crates/redact-gateway/tests/wire_golden.rs. Regenerate with: {REGENERATE}"),
        "version": 1,
        "service": "redact-gateway",
        "endpoints": endpoints,
    });
    schema::assert_golden(
        &schema::golden_path(env!("CARGO_MANIFEST_DIR"), "redact-gateway.json"),
        &golden,
        REGENERATE,
    );
}
