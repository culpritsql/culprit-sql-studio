use super::*;
use culprit_auth::{BearerTokenProvider, DatabaseTokenProvider, PasswordCredential};
use culprit_model::{
    error::{ErrorCode, Result},
    t,
};
use culprit_notify::{AvailabilityAlertInput, DeduplicationState, RecordedTransport};
use serde_json::json;

mod capacity;
mod http_responses;

#[tokio::test]
async fn cancellation_retires_an_http_waiter_before_a_slot_is_available() {
    let permits = tokio::sync::Semaphore::new(1);
    let occupied = permits.acquire().await.unwrap();
    let cancellation = CancellationToken::new();
    let waiting = http_permit(&permits, &cancellation);
    tokio::pin!(waiting);
    tokio::select! {
        biased;
        _ = &mut waiting => panic!("a saturated permit pool admitted a second request"),
        _ = tokio::task::yield_now() => {}
    }
    cancellation.cancel();
    let result = tokio::time::timeout(Duration::from_secs(1), waiting).await.unwrap();
    assert_eq!(result.unwrap_err().detail, CollectionStop::Cancelled.error().detail);
    drop(occupied);
    assert_eq!(permits.available_permits(), 1);
}

fn fixture_evaluator() -> AlertEvaluator {
    AlertEvaluator::new_in(Default::default(), Arc::new(culprit_portable_roster::builtin_roster())).unwrap()
}

fn saved(dir: &Path) -> DeduplicationState {
    let loaded = DurableFileDeduplicationStore::read_snapshot(dir, &fixture_evaluator()).unwrap();
    assert!(!loaded.requires_replacement);
    loaded.state
}

struct WebhookCredentials;

impl CredentialResolver for WebhookCredentials {
    fn bearer(&self, _: &str) -> Result<Arc<dyn BearerTokenProvider>> {
        unreachable!()
    }

    fn database(&self, _: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
        unreachable!()
    }

    fn validate_password(&self, profile: &str) -> Result<()> {
        assert_eq!(profile, "test-key");
        Ok(())
    }

    fn password(&self, profile: &str) -> Result<PasswordCredential> {
        self.validate_password(profile)?;
        Ok(PasswordCredential { username: "bot".into(), password: "test-key".into() })
    }
}

fn availability_batch(resource_id: &str, state: &str) -> AlertBatchInput {
    availability_at(resource_id, state, "2026-11-25T12:00:00Z")
}

fn availability_at(resource_id: &str, state: &str, stamp: &str) -> AlertBatchInput {
    AlertBatchInput {
        evaluated_at: stamp.into(),
        availability: vec![AvailabilityAlertInput {
            resource_id: resource_id.into(),
            connection_alias: "shop".into(),
            database_name: None,
            environment: None,
            state: state.into(),
            input_read_complete: true,
            context_issues: vec![],
            observed_at: stamp.into(),
        }],
        ..Default::default()
    }
}

#[tokio::test]
async fn invalid_history_input_leaves_the_webhook_retry_queued_until_a_valid_run() {
    let dir = tempfile::tempdir().unwrap();
    let cfg: NotifierConfig = serde_json::from_value(json!({
        "state": dir.path(),
        "credentials": {},
        "routes": [{
            "name": "ops", "sink": "webhook", "categories": ["evidence-availability"], "min_severity": "warning",
            "settings": { "origin": "https://hooks.example.com", "signing_credential": "test-key" }
        }]
    }))
    .unwrap();
    let notifier = builtin_notifier();
    let cancellation = CancellationToken::new();
    let evaluate = async |batch: &AlertBatchInput, transport: &RecordedTransport| {
        cfg.evaluate_with_credentials(
            batch,
            NotifyRunOptions::new(false, std::sync::Arc::new(culprit_portable_roster::builtin_roster())),
            &notifier,
            &WebhookCredentials,
            transport,
            &cancellation,
        )
        .await
    };

    let unavailable = RecordedTransport::ok_json(500, &json!({}));
    let failure = evaluate(&availability_batch("shop", "stale"), &unavailable).await.unwrap_err();
    assert_eq!(failure.code, ErrorCode::QueryFailed);
    let path = dir.path().join("notify-dedup.json");
    let pending = std::fs::read(&path).unwrap();
    assert_eq!(saved(dir.path()).pending_deliveries.len(), 1);
    let healthy_sink = RecordedTransport::default();
    let invalid = availability_batch("new\tresource", "observed");
    let mut undated = availability_batch("shop", "observed");
    undated.availability[0].observed_at.clear();
    for rejected in [&invalid, &undated] {
        let error = evaluate(rejected, &healthy_sink).await.unwrap_err();
        assert!(healthy_sink.calls().is_empty());
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(std::fs::read(&path).unwrap(), pending);
    }

    let valid = availability_batch("new-resource", "observed");
    // The full journal size depends on existing history as well as this batch.
    let mut oversized = valid.clone();
    oversized.availability[0].connection_alias = "x".repeat(8 * 1024 * 1024);
    let error = evaluate(&oversized, &healthy_sink).await.unwrap_err();
    let mut candidate = saved(dir.path());
    AlertEvaluator::new_in(cfg.policy.clone(), Arc::new(culprit_portable_roster::builtin_roster()))
        .unwrap()
        .evaluate(&oversized, &mut candidate)
        .unwrap();
    let size =
        serde_json::to_vec_pretty(&json!({"format": "culprit.notify.v5", "state": candidate})).unwrap().len() + 1;
    assert_eq!(error.message, t!("notify.store.byte_limit", size = size.to_string(), limit = "8388608"));
    assert!(healthy_sink.calls().is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), pending);

    let retry = evaluate(&valid, &healthy_sink).await.unwrap();
    assert_eq!(retry.events_emitted, 0);
    assert_eq!(retry.deliveries.len(), 1);
    assert_eq!(retry.deliveries[0].status_code, 200);
    let saved = saved(dir.path());
    assert!(saved.pending_deliveries.is_empty());
    assert!(!saved.availability["new-resource"].degraded);
    assert!(evaluate(&valid, &healthy_sink).await.unwrap().deliveries.is_empty());
    let calls = healthy_sink.calls();
    assert_eq!(calls.len(), 1);
    assert!(
        calls[0].body.as_ref().unwrap().expose_secret()
            == unavailable.calls()[0].body.as_ref().unwrap().expose_secret()
    );

    // Invalid input is refused even before opening an incompatible journal for recovery.
    std::fs::write(&path, b"{}").unwrap();
    let error = evaluate(&invalid, &healthy_sink).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidInput);
    assert!(error.hint.is_none());
    assert_eq!(std::fs::read(&path).unwrap(), b"{}");
    assert_eq!(healthy_sink.calls().len(), 1);
}
