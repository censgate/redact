// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! Leak corpus, restore-path and fail-closed guarantees of the proxy surfaces.
//!
//! A recording upstream keeps every raw body it receives. A synthetic PII
//! corpus is sent through every request shape (chat, streaming with
//! passthrough chunks, tool-call arguments, legacy completions, embeddings)
//! and no recorded body may contain a corpus value. Tokens restore only on the
//! response path, and a broken redactor or token store forwards nothing.

mod support;

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use redact_core::{AnalyzerEngine, EntityType, Recognizer, RecognizerResult};
use redact_gateway::config::{ResolvedConfig, StreamMode, VaultBackend};
use redact_gateway::redact::token::TokenMapping;
use redact_gateway::routes::create_router;
use redact_gateway::vault::{CredentialLineage, TokenMapError, TokenMapStore};
use redact_gateway::GatewayServer;
use serde_json::{json, Value};
use support::*;

// ---------------------------------------------------------------------------
// Synthetic corpus
// ---------------------------------------------------------------------------

const EMAIL: &str = "corpus.alice@example.com";
const TOOL_EMAIL: &str = "corpus.bob@example.net";
const CARD: &str = "4111 1111 1111 1111";
const IBAN: &str = "GB82 WEST 1234 5698 7654 32";
const IP: &str = "203.0.113.42";

/// Values the model "emits", so response-side redaction is exercised too.
const UPSTREAM_EMAIL: &str = "corpus.carol@example.org";
const UPSTREAM_TOOL_EMAIL: &str = "corpus.dave@example.org";
const UPSTREAM_SECOND_CHOICE_EMAIL: &str = "corpus.erin@example.org";

const REQUEST_CORPUS: &[&str] = &[EMAIL, TOOL_EMAIL, CARD, IBAN, IP];
const RESPONSE_CORPUS: &[&str] = &[
    UPSTREAM_EMAIL,
    UPSTREAM_TOOL_EMAIL,
    UPSTREAM_SECOND_CHOICE_EMAIL,
];

const SURFACES: &[Surface] = &[
    Surface::Chat,
    Surface::Stream(StreamMode::Buffered),
    Surface::Stream(StreamMode::Incremental),
    Surface::Completions,
    Surface::Embeddings,
];

#[derive(Debug, Clone, Copy)]
enum Surface {
    Chat,
    Stream(StreamMode),
    Completions,
    Embeddings,
}

impl Surface {
    fn path(self) -> &'static str {
        match self {
            Surface::Chat | Surface::Stream(_) => "/v1/chat/completions",
            Surface::Completions => "/v1/completions",
            Surface::Embeddings => "/v1/embeddings",
        }
    }

    fn configure(self, config: &mut ResolvedConfig) {
        if let Surface::Stream(mode) = self {
            config.redaction.stream_mode = mode;
        }
    }

    /// A request that carries `text` in every field the surface scans.
    fn request(self, text: &str) -> Value {
        match self {
            Surface::Chat => chat_corpus_request(text),
            Surface::Stream(_) => {
                let mut body = chat_corpus_request(text);
                body["stream"] = json!(true);
                body
            }
            Surface::Completions => json!({
                "model": "test-model",
                "prompt": format!("complete: {text}"),
                "suffix": format!("end {text}"),
                "user": text,
            }),
            Surface::Embeddings => json!({
                "model": "test-embedding",
                "input": [format!("embed {text}"), text],
                "user": text,
            }),
        }
    }
}

/// One chat request with the text in messages, content parts, tool-call
/// arguments (string and object forms), tool results, tools and `user`.
fn chat_corpus_request(text: &str) -> Value {
    let arguments = json!({"to": text, "cc": [text], "note": {"body": text}}).to_string();
    json!({
        "model": "test-model",
        "user": text,
        "messages": [
            {"role": "system", "content": format!("operator note: {text}")},
            {"role": "user", "content": [
                {"type": "text", "text": format!("write to {text}")}
            ]},
            {"role": "assistant", "content": null, "tool_calls": [
                {"id": "call_1", "type": "function",
                 "function": {"name": "send_mail", "arguments": arguments}},
                {"id": "call_2", "type": "function",
                 "function": {"name": "lookup", "arguments": {"who": text}}},
                {"id": "call_3", "type": "function",
                 "function": {"name": "partial", "arguments": format!("{{\"to\": \"{text}")}}
            ]},
            {"role": "tool", "tool_call_id": "call_1", "content": format!("sent to {text}")}
        ],
        "tools": [{"type": "function", "function": {
            "name": "send_mail",
            "description": format!("Mail {text}"),
            "parameters": {"type": "object", "properties": {
                "to": {"type": "string", "description": format!("e.g. {text}")}
            }}
        }}],
        "functions": [{"name": "legacy", "description": format!("legacy {text}")}]
    })
}

fn corpus_text() -> String {
    format!("mail {EMAIL} or {TOOL_EMAIL}, card {CARD}, iban {IBAN}, host {IP}")
}

// ---------------------------------------------------------------------------
// Recording upstream
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Recorder {
    bodies: Arc<Mutex<Vec<String>>>,
    reply: Arc<Mutex<String>>,
}

struct RecordingUpstream {
    base_url: String,
    recorder: Recorder,
}

impl RecordingUpstream {
    fn bodies(&self) -> Vec<String> {
        self.recorder.bodies.lock().unwrap().clone()
    }

    fn last(&self) -> String {
        self.bodies()
            .last()
            .cloned()
            .expect("upstream received a request")
    }

    fn set_reply(&self, text: &str) {
        *self.recorder.reply.lock().unwrap() = text.to_string();
    }

    fn config(&self) -> ResolvedConfig {
        let mut config = ResolvedConfig::default();
        config.provider.base_url = self.base_url.clone();
        config
    }
}

async fn record(State(recorder): State<Recorder>, body: String) -> Response {
    recorder.bodies.lock().unwrap().push(body.clone());
    let request: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let reply = recorder.reply.lock().unwrap().clone();
    if request.get("input").is_some() {
        return axum::Json(json!({
            "object": "list",
            "data": [{"object": "embedding", "index": 0, "embedding": [0.0, 1.0]}],
            "model": "test-embedding"
        }))
        .into_response();
    }
    if request.get("stream").and_then(Value::as_bool) == Some(true) {
        return (
            StatusCode::OK,
            [("content-type", "text/event-stream")],
            passthrough_sse(&reply),
        )
            .into_response();
    }
    if request.get("prompt").is_some() {
        return axum::Json(json!({
            "id": "cmpl-test", "object": "text_completion", "model": "test-model",
            "choices": [{"index": 0, "text": reply, "finish_reason": "stop"}]
        }))
        .into_response();
    }
    axum::Json(json!({
        "id": "chatcmpl-test", "object": "chat.completion", "model": "test-model",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": reply,
                "tool_calls": [{"id": "call_r", "type": "function", "function": {
                    "name": "send_mail",
                    "arguments": json!({"to": UPSTREAM_TOOL_EMAIL}).to_string()
                }}]
            },
            "finish_reason": "stop"
        }]
    }))
    .into_response()
}

/// An upstream stream whose text, tool-call arguments and second choice all
/// carry synthetic values, split across deltas, plus a usage chunk.
fn passthrough_sse(reply: &str) -> String {
    let (head, tail) = reply.split_at(reply.len() / 2);
    let args = json!({"to": UPSTREAM_TOOL_EMAIL}).to_string();
    let (args_head, args_tail) = args.split_at(args.len() / 2);
    let chunk = |choices: Value| {
        json!({"id": "chatcmpl-s", "object": "chat.completion.chunk", "model": "test-model",
               "choices": choices})
        .to_string()
    };
    let tool_delta = |index: u64, arguments: &str| {
        chunk(json!([{"index": 0, "delta": {"tool_calls": [{
            "index": index, "id": "call_s", "type": "function",
            "function": {"name": "send_mail", "arguments": arguments}
        }]}, "finish_reason": null}]))
    };
    let frames = [
        chunk(json!([{"index": 0, "delta": {"role": "assistant"}, "finish_reason": null}])),
        chunk(json!([{"index": 0, "delta": {"content": head}, "finish_reason": null}])),
        chunk(json!([{"index": 0, "delta": {"content": tail}, "finish_reason": null}])),
        tool_delta(0, args_head),
        tool_delta(0, args_tail),
        chunk(json!([{"index": 1, "delta": {"content": format!("alt {UPSTREAM_SECOND_CHOICE_EMAIL}")},
                      "finish_reason": null}])),
        json!({"id": "chatcmpl-s", "object": "chat.completion.chunk", "model": "test-model",
               "choices": [], "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})
        .to_string(),
        chunk(json!([{"index": 0, "delta": {}, "finish_reason": "stop"}])),
        "[DONE]".to_string(),
    ];
    frames
        .iter()
        .map(|frame| format!("data: {frame}\n\n"))
        .collect()
}

async fn recording_upstream() -> RecordingUpstream {
    let recorder = Recorder {
        bodies: Arc::new(Mutex::new(Vec::new())),
        reply: Arc::new(Mutex::new(format!("reach {UPSTREAM_EMAIL} today"))),
    };
    let router = Router::new()
        .route("/v1/chat/completions", post(record))
        .route("/v1/completions", post(record))
        .route("/v1/embeddings", post(record))
        .with_state(recorder.clone());
    let addr = spawn(router).await;
    RecordingUpstream {
        base_url: format!("http://{addr}"),
        recorder,
    }
}

fn assert_no_corpus(label: &str, haystack: &str, corpus: &[&str]) {
    for value in corpus {
        assert!(
            !haystack.contains(value),
            "{label}: raw value {value:?} leaked:\n{haystack}"
        );
    }
}

fn memory_tokenize(config: &mut ResolvedConfig) {
    config.vault.backend = VaultBackend::Memory;
    config.policy = Arc::new(policy_with(tokenize_profile(true)));
}

// ---------------------------------------------------------------------------
// Leak corpus
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_request_shape_forwards_a_raw_corpus_value() {
    for tokenize in [false, true] {
        for surface in SURFACES {
            let upstream = recording_upstream().await;
            let mut config = upstream.config();
            surface.configure(&mut config);
            if tokenize {
                memory_tokenize(&mut config);
            }
            let router = router_for(config).await;

            let response = post_json_with_headers(
                router,
                surface.path(),
                surface.request(&corpus_text()),
                &[("x-censgate-session-id", "corpus")],
            )
            .await;
            let label = format!("{surface:?} tokenize={tokenize}");
            assert_eq!(
                response.status,
                StatusCode::OK,
                "{label}: {}",
                response.body
            );

            let bodies = upstream.bodies();
            assert_eq!(bodies.len(), 1, "{label}: one upstream call");
            assert_no_corpus(&label, &bodies[0], REQUEST_CORPUS);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn responses_do_not_return_raw_upstream_values() {
    // Incremental mode replays tool calls and extra choices verbatim by design
    // (docs/gateway/streaming.md), so only its text deltas are checked.
    for surface in SURFACES {
        let upstream = recording_upstream().await;
        let mut config = upstream.config();
        surface.configure(&mut config);
        let router = router_for(config).await;

        let response = post_json(router, surface.path(), surface.request("hello")).await;
        let label = format!("{surface:?}");
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{label}: {}",
            response.body
        );
        match surface {
            Surface::Stream(StreamMode::Incremental) => {
                assert_no_corpus(&label, &streamed_text(&response.body), &[UPSTREAM_EMAIL])
            }
            _ => assert_no_corpus(&label, &response.body, RESPONSE_CORPUS),
        }
        if let Surface::Stream(StreamMode::Buffered) = surface {
            assert!(
                response.body.contains("\"usage\""),
                "{label}: usage passthrough chunk must survive: {}",
                response.body
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blocked_credential_forwards_nothing_on_any_surface() {
    let secret = sample_aws_access_key();
    for surface in SURFACES {
        let upstream = recording_upstream().await;
        let mut config = upstream.config();
        surface.configure(&mut config);
        let router = router_for(config).await;

        let response = post_json(router, surface.path(), surface.request(&secret)).await;
        let label = format!("{surface:?}");
        assert_eq!(
            response.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{label}: {}",
            response.body
        );
        assert!(upstream.bodies().is_empty(), "{label}: provider was called");
        assert_no_corpus(&label, &response.body, &[&secret]);
    }
}

fn streamed_text(sse: &str) -> String {
    sse.split("\n\n")
        .filter_map(|frame| frame.strip_prefix("data: "))
        .filter_map(|data| serde_json::from_str::<Value>(data).ok())
        .filter_map(|chunk| {
            chunk
                .pointer("/choices/0/delta/content")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Restore path
// ---------------------------------------------------------------------------

/// A token a caller sends back (for example pasted from an earlier restored
/// answer, or kept in tool history) must reach the provider as the token. If a
/// restore function ever becomes reachable on the upstream request path, the
/// provider sees the raw value and this test fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokens_are_restored_only_on_the_response_path() {
    for surface in SURFACES {
        let upstream = recording_upstream().await;
        let mut config = upstream.config();
        surface.configure(&mut config);
        memory_tokenize(&mut config);
        let router = router_for(config).await;
        let session = [("x-censgate-session-id", "restore-path")];
        let label = format!("{surface:?}");

        let mint = post_json_with_headers(
            router.clone(),
            "/v1/chat/completions",
            chat_request(&format!("mail {EMAIL}")),
            &session,
        )
        .await;
        assert_eq!(mint.status, StatusCode::OK, "{label}: {}", mint.body);
        let token = token_in(&upstream.last());
        upstream.set_reply(&format!("I wrote to {token}"));

        let response = post_json_with_headers(
            router,
            surface.path(),
            surface.request(&format!("again {token}")),
            &session,
        )
        .await;
        assert_eq!(
            response.status,
            StatusCode::OK,
            "{label}: {}",
            response.body
        );

        let forwarded = upstream.last();
        assert_no_corpus(&label, &forwarded, &[EMAIL]);
        assert!(
            forwarded.contains(&token),
            "{label}: the token must reach the provider unchanged: {forwarded}"
        );

        match surface {
            Surface::Embeddings => {}
            Surface::Stream(_) => assert!(
                streamed_text(&response.body).contains(EMAIL),
                "{label}: response path must restore: {}",
                response.body
            ),
            _ => assert!(
                response.body.contains(EMAIL),
                "{label}: response path must restore: {}",
                response.body
            ),
        }
    }
}

fn token_in(body: &str) -> String {
    let start = body.find("[EMAIL_ADDRESS").expect("a minted email token");
    let end = start + body[start..].find(']').unwrap() + 1;
    body[start..end].to_string()
}

// ---------------------------------------------------------------------------
// Fail closed
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct BrokenRecognizer;

impl Recognizer for BrokenRecognizer {
    fn name(&self) -> &str {
        "broken"
    }

    fn supported_entities(&self) -> &[EntityType] {
        &[EntityType::EmailAddress]
    }

    fn analyze(&self, _text: &str, _language: &str) -> anyhow::Result<Vec<RecognizerResult>> {
        anyhow::bail!("detector backend unavailable")
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unavailable_redactor_forwards_nothing() {
    for fail_closed in [true, false] {
        for surface in SURFACES {
            let upstream = recording_upstream().await;
            let mut config = upstream.config();
            surface.configure(&mut config);
            config.policy = Arc::new(policy_with(tokenize_profile(fail_closed)));
            config.vault.backend = VaultBackend::Memory;
            let mut engine = AnalyzerEngine::new();
            engine
                .recognizer_registry_mut()
                .add_recognizer(Arc::new(BrokenRecognizer));
            let state = GatewayServer::with_engine(config, Arc::new(engine))
                .await
                .unwrap()
                .state();

            let response = post_json(
                create_router(state),
                surface.path(),
                surface.request(&corpus_text()),
            )
            .await;
            let label = format!("{surface:?} fail_closed={fail_closed}");
            assert_eq!(
                response.status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{label}: {}",
                response.body
            );
            assert_eq!(
                response.json()["error"]["type"],
                "redaction_error",
                "{label}"
            );
            assert!(upstream.bodies().is_empty(), "{label}: provider was called");
            assert_no_corpus(&label, &response.body, REQUEST_CORPUS);
        }
    }
}

/// A token store whose every operation fails.
#[derive(Debug)]
struct DownStore;

fn down() -> TokenMapError {
    TokenMapError::Unavailable("store is down".to_string())
}

#[async_trait::async_trait]
impl TokenMapStore for DownStore {
    fn backend_name(&self) -> &'static str {
        "memory"
    }

    async fn put(&self, _: &str, _: &str, _: &[TokenMapping]) -> Result<(), TokenMapError> {
        Err(down())
    }

    async fn get(&self, _: &str, _: &str) -> Result<Vec<TokenMapping>, TokenMapError> {
        Err(down())
    }

    async fn delete(&self, _: &str, _: &str) -> Result<(), TokenMapError> {
        Err(down())
    }

    async fn get_lineage(&self, _: &str, _: &str) -> Result<CredentialLineage, TokenMapError> {
        Err(down())
    }

    async fn put_lineage(
        &self,
        _: &str,
        _: &str,
        _: &CredentialLineage,
    ) -> Result<(), TokenMapError> {
        Err(down())
    }

    async fn health(&self) -> Result<(), TokenMapError> {
        Err(down())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unavailable_token_store_forwards_nothing_under_a_fail_closed_profile() {
    // With a session id the read fails first; without one the write fails.
    for session in [Some("resume"), None] {
        for surface in SURFACES {
            let upstream = recording_upstream().await;
            let mut config = upstream.config();
            surface.configure(&mut config);
            memory_tokenize(&mut config);
            let mut state = state_for(config).await;
            state.tokens = Arc::new(DownStore);

            let headers: Vec<(&str, &str)> = session
                .map(|id| vec![("x-censgate-session-id", id)])
                .unwrap_or_default();
            let response = post_json_with_headers(
                create_router(state),
                surface.path(),
                surface.request(&corpus_text()),
                &headers,
            )
            .await;
            let label = format!("{surface:?} session={session:?}");
            assert_eq!(
                response.status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{label}: {}",
                response.body
            );
            assert_eq!(
                response.json()["error"]["type"],
                "dependency_unavailable",
                "{label}"
            );
            assert!(upstream.bodies().is_empty(), "{label}: provider was called");
            assert_no_corpus(&label, &response.body, REQUEST_CORPUS);
        }
    }
}

#[test]
fn every_shipped_profile_except_permissive_fails_closed() {
    let config = ResolvedConfig::default();
    for (name, profile) in &config.policy.profiles {
        if name == "permissive" {
            continue;
        }
        assert!(
            profile.fail_closed,
            "shipped profile {name} must fail closed"
        );
    }
}
