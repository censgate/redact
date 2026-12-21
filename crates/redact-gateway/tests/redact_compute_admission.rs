//! Standalone redaction must not block runtime workers or outlive its permits.

mod support;

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use redact_core::{AnalyzerEngine, EntityType, Recognizer, RecognizerResult};
use redact_gateway::auth::ApiKeyAuthenticator;
use redact_gateway::routes::create_router;
use serde_json::json;
use support::*;
use tokio::sync::{Notify, Semaphore};

#[derive(Debug, Default)]
struct Gate {
    started: Notify,
    released: Mutex<bool>,
    wake: Condvar,
}

impl Gate {
    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.wake.notify_all();
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.release();
    }
}

#[derive(Debug)]
struct BlockingRecognizer(Arc<Gate>);

impl Recognizer for BlockingRecognizer {
    fn name(&self) -> &str {
        "blocking_test_recognizer"
    }

    fn supported_entities(&self) -> &[EntityType] {
        &[EntityType::Person]
    }

    fn analyze(&self, text: &str, _language: &str) -> anyhow::Result<Vec<RecognizerResult>> {
        if text.contains("hold") {
            self.0.started.notify_one();
            let released = self.0.released.lock().unwrap();
            let _guard = self
                .0
                .wake
                .wait_timeout_while(released, Duration::from_secs(10), |released| !*released)
                .unwrap();
        }
        Ok(Vec::new())
    }
}

async fn wait_for_admission(semaphore: &Semaphore, expected: usize) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while semaphore.available_permits() != expected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("admission did not reach expected state");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn canceled_compute_keeps_capacity_and_other_servers_remain_responsive() {
    let upstream = mock_json_upstream(chat_response("ok")).await;
    let config = config_for(&upstream);
    let mut state = state_for(config.clone()).await;
    let other = state_for(config).await;
    assert!(!Arc::ptr_eq(&state.redact_compute, &other.redact_compute));
    assert!(!Arc::ptr_eq(
        &state.redact_admission,
        &other.redact_admission
    ));

    let gate = Arc::new(Gate::default());
    let mut engine = AnalyzerEngine::new();
    engine
        .recognizer_registry_mut()
        .add_recognizer(Arc::new(BlockingRecognizer(gate.clone())));
    state.engine = Arc::new(engine);
    state.redact_compute = Arc::new(Semaphore::new(1));
    state.redact_admission = Arc::new(Semaphore::new(2));
    let router = create_router(state.clone());
    let started = Instant::now();
    let first_router = router.clone();
    let first = tokio::spawn(async move {
        post_json(first_router, "/v1/redact", json!({"text": "hold"})).await
    });
    tokio::time::timeout(Duration::from_secs(2), gate.started.notified())
        .await
        .expect("recognizer did not start");
    assert!(started.elapsed() < Duration::from_secs(2));
    first.abort();
    assert!(matches!(first.await, Err(err) if err.is_cancelled()));
    assert_eq!(state.redact_compute.available_permits(), 0);
    assert_eq!(state.redact_admission.available_permits(), 1);

    let queued_router = router.clone();
    let queued = tokio::spawn(async move {
        post_json(
            queued_router,
            "/v1/redact",
            json!({"text": "mail alice@example.com"}),
        )
        .await
    });
    wait_for_admission(&state.redact_admission, 0).await;
    let overloaded = post_json(router.clone(), "/v1/redact", json!({"text": "private"})).await;
    assert_eq!(overloaded.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!overloaded.body.contains("private"));
    assert!(!queued.is_finished());

    let independent = tokio::time::timeout(
        Duration::from_secs(2),
        post_json(
            create_router(other),
            "/v1/redact",
            json!({"text": "mail alice@example.com"}),
        ),
    )
    .await
    .expect("unrelated server was blocked");
    assert_eq!(independent.status, StatusCode::OK);
    assert_eq!(independent.json()["text"], "mail [EMAIL_ADDRESS]");

    gate.release();
    let response = tokio::time::timeout(Duration::from_secs(2), queued)
        .await
        .expect("queued request did not finish")
        .unwrap();
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.json()["text"], "mail [EMAIL_ADDRESS]");
    wait_for_admission(&state.redact_admission, 2).await;
    assert_eq!(state.redact_compute.available_permits(), 1);
}

#[tokio::test]
async fn waiting_for_compute_times_out_and_releases_admission() {
    let upstream = mock_json_upstream(chat_response("ok")).await;
    let mut state = state_for(config_for(&upstream)).await;
    state.redact_compute = Arc::new(Semaphore::new(1));
    state.redact_admission = Arc::new(Semaphore::new(1));
    let held = state.redact_compute.clone().acquire_owned().await.unwrap();
    let router = create_router(state.clone());
    tokio::time::pause();
    let canceled_router = router.clone();
    let canceled = tokio::spawn(async move {
        post_json(canceled_router, "/v1/redact", json!({"text": "private"})).await
    });
    wait_for_admission(&state.redact_admission, 0).await;
    canceled.abort();
    assert!(matches!(canceled.await, Err(err) if err.is_cancelled()));
    assert_eq!(state.redact_admission.available_permits(), 1);
    let request =
        tokio::spawn(
            async move { post_json(router, "/v1/redact", json!({"text": "private"})).await },
        );
    wait_for_admission(&state.redact_admission, 0).await;
    tokio::time::advance(Duration::from_secs(5)).await;
    let response = request.await.unwrap();
    assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response.body.contains("private"));
    assert_eq!(state.redact_admission.available_permits(), 1);
    drop(held);
}

#[tokio::test]
async fn authentication_precedes_admission() {
    let upstream = mock_json_upstream(chat_response("ok")).await;
    let mut state = state_for(config_for(&upstream)).await;
    state.auth = Arc::new(ApiKeyAuthenticator::new(&["valid-key".to_string()]));
    state.redact_admission = Arc::new(Semaphore::new(0));
    let response = post_json(
        create_router(state),
        "/v1/redact",
        json!({"text": "private"}),
    )
    .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert!(!response.body.contains("private"));
}
