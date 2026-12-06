// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! Wire golden for the redact-api HTTP contract. Drives the real router with
//! representative requests and compares the inferred request/response schema
//! with `testdata/wire/redact-api.json`, so any field rename, removal, type
//! change or new required field fails until the golden is regenerated.

#[path = "../../../testdata/wire/schema.rs"]
mod schema;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use redact_api::handlers::AppState;
use redact_api::routes::create_router;
use redact_core::AnalyzerEngine;
use serde_json::{json, Value};
use tower::util::ServiceExt;

const REGENERATE: &str = "REDACT_UPDATE_GOLDENS=1 cargo test -p redact-api --test wire_golden";

/// Paths whose object keys are data (entity types), not field names.
const MAP_PATHS: &[&str] = &[];

struct Case {
    endpoint: &'static str,
    request: Value,
    status: StatusCode,
}

async fn call(method: &str, uri: &str, body: Option<&Value>) -> (StatusCode, Value) {
    let app = create_router(AppState {
        engine: Arc::new(AnalyzerEngine::new()),
    });
    let mut builder = Request::builder().method(method).uri(uri);
    let body = match body {
        Some(b) => {
            builder = builder.header("content-type", "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    let response = app.oneshot(builder.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).expect("response body is JSON");
    (status, json)
}

fn cases() -> Vec<Case> {
    let text = "Contact john.doe@example.com or 555-123-4567";
    vec![
        Case {
            endpoint: "POST /api/v1/analyze",
            request: json!({"text": text}),
            status: StatusCode::OK,
        },
        Case {
            endpoint: "POST /api/v1/analyze",
            request: json!({
                "text": text,
                "language": "en",
                "entities": ["EMAIL_ADDRESS", "PHONE_NUMBER"],
                "min_score": 0.5,
                "include_text": false
            }),
            status: StatusCode::OK,
        },
        Case {
            endpoint: "POST /api/v1/analyze",
            request: json!({"text": "no personal data here"}),
            status: StatusCode::OK,
        },
        Case {
            endpoint: "POST /api/v1/analyze",
            request: json!({"text": ""}),
            status: StatusCode::BAD_REQUEST,
        },
        Case {
            endpoint: "POST /api/v1/anonymize",
            request: json!({"text": text}),
            status: StatusCode::OK,
        },
        Case {
            endpoint: "POST /api/v1/anonymize",
            request: json!({
                "text": text,
                "language": "en",
                "config": {"strategy": "replace"},
                "entities": ["EMAIL_ADDRESS"],
                "include_text": false
            }),
            status: StatusCode::OK,
        },
        Case {
            endpoint: "POST /api/v1/anonymize",
            request: json!({"text": text, "config": {"strategy": "mask"}}),
            status: StatusCode::OK,
        },
        Case {
            endpoint: "POST /api/v1/anonymize",
            request: json!({"text": ""}),
            status: StatusCode::BAD_REQUEST,
        },
    ]
}

#[tokio::test]
async fn redact_api_wire_schema_matches_golden() {
    let mut requests: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    let mut responses: BTreeMap<(&str, u16), Vec<Value>> = BTreeMap::new();

    for case in cases() {
        let (method, uri) = case.endpoint.split_once(' ').unwrap();
        let (status, body) = call(method, uri, Some(&case.request)).await;
        assert_eq!(
            status, case.status,
            "{} {} -> {body}",
            case.endpoint, case.request
        );
        if status.is_success() {
            requests
                .entry(case.endpoint)
                .or_default()
                .push(case.request);
        }
        responses
            .entry((case.endpoint, status.as_u16()))
            .or_default()
            .push(body);
    }
    for endpoint in ["GET /health", "GET /healthz"] {
        let (method, uri) = endpoint.split_once(' ').unwrap();
        let (status, body) = call(method, uri, None).await;
        assert_eq!(status, StatusCode::OK);
        responses
            .entry((endpoint, status.as_u16()))
            .or_default()
            .push(body);
    }

    let mut endpoints = serde_json::Map::new();
    for ((endpoint, status), bodies) in &responses {
        let entry = endpoints
            .entry(endpoint.to_string())
            .or_insert_with(|| json!({"responses": {}}));
        if let Some(reqs) = requests.get(endpoint) {
            let refs: Vec<&Value> = reqs.iter().collect();
            entry["request"] = schema::infer(&refs, MAP_PATHS);
        }
        let refs: Vec<&Value> = bodies.iter().collect();
        entry["responses"][status.to_string()] = schema::infer(&refs, MAP_PATHS);
    }

    let golden = json!({
        "$comment": format!("Generated by crates/redact-api/tests/wire_golden.rs. Regenerate with: {REGENERATE}"),
        "version": 1,
        "service": "redact-api",
        "endpoints": endpoints,
    });
    schema::assert_golden(
        &schema::golden_path(env!("CARGO_MANIFEST_DIR"), "redact-api.json"),
        &golden,
        REGENERATE,
    );
}
