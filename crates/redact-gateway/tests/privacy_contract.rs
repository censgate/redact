//! Keep authenticated privacy routes aligned with the packaged OpenAPI document.

mod support;

use redact_gateway::config::{AuthMode, ResolvedConfig, VaultBackend};
use serde_json::{json, Value};
use support::*;

fn resolve<'doc>(spec: &'doc Value, node: &'doc Value) -> &'doc Value {
    match node["$ref"].as_str() {
        Some(reference) => spec.pointer(reference.strip_prefix('#').unwrap()).unwrap(),
        None => node,
    }
}

fn check_fields(spec: &Value, schema: &Value, body: &Value) {
    let schema = resolve(spec, schema);
    if let Some(groups) = schema["allOf"].as_array() {
        for group in groups {
            check_fields(spec, group, body);
        }
        return;
    }
    for name in schema["required"].as_array().unwrap() {
        let field = name.as_str().unwrap();
        let value = body.get(field).unwrap_or_else(|| panic!("missing {field}"));
        let property = resolve(spec, &schema["properties"][field]);
        assert!(
            match property["type"].as_str().unwrap() {
                "string" => value.is_string(),
                "integer" => value.is_u64(),
                "boolean" => value.is_boolean(),
                "array" => value.is_array(),
                "object" => {
                    if property["required"].is_array() {
                        check_fields(spec, property, value);
                    }
                    value.is_object()
                }
                other => panic!("unsupported type {other}"),
            },
            "wrong type for {field}"
        );
    }
}

#[tokio::test]
async fn authenticated_privacy_responses_match_required_fields_and_types() {
    let spec: Value = serde_norway::from_str(include_str!("../openapi.yaml")).unwrap();
    assert_eq!(spec["paths"].as_object().unwrap().len(), 5);
    let mut config = ResolvedConfig::default();
    config.auth.mode = AuthMode::ApiKey;
    config.auth.api_keys = vec!["current".into(), "previous".into()];
    config.vault.backend = VaultBackend::Memory;
    config.policy = std::sync::Arc::new(policy_with(tokenize_profile(true)));
    let router = router_for(config).await;
    let context = json!({"vault":{"context_id":"example"}});
    for (method, path, body) in [
        (
            "post",
            "/v1/redact",
            json!({"text":"demo@example.com", "session_id":"example"}),
        ),
        (
            "post",
            "/v1/restore",
            json!({"text":"[EMAIL_ADDRESS_1]", "vault":{"context_id":"example"}}),
        ),
        ("post", "/v1/credentials/predecessors", json!({})),
        ("post", "/v1/vault/context/verify", context.clone()),
        ("delete", "/v1/vault/context", context),
    ] {
        let mut headers = vec![("authorization", "Bearer current")];
        if path == "/v1/credentials/predecessors" {
            headers.push(("x-predecessor-authorization", "Bearer previous"));
        }
        let operation = &spec["paths"][path][method];
        assert!(operation["operationId"].is_string());
        assert_ne!(operation["deprecated"], true);
        let response = if method == "delete" {
            delete_json_with_headers(router.clone(), path, body, &headers).await
        } else {
            post_json_with_headers(router.clone(), path, body, &headers).await
        };
        assert_eq!(response.status, 200, "{method} {path}");
        assert!(response.header("deprecation").is_none());
        assert!(response.header("sunset").is_none());
        let success = resolve(&spec, &operation["responses"]["200"]);
        check_fields(
            &spec,
            &success["content"]["application/json"]["schema"],
            &response.json(),
        );
    }
}
