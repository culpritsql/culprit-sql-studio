use super::*;
use culprit_core::error::FailureClass;
use culprit_notify::{DeduplicationState, DispatchBatchResult, RedactedAlertEvent, ResponseBodyError};

const REQUEST_MARKER: &str = "alert-request-canary";
const PAGERDUTY_REQUEST_PATH: &str = "/v2/enqueue";
const HEADER_MARKER: &str = "alert-header-canary";
const BODY_MARKER: &str = "alert-body-canary";
const OBSERVED_AT: &str = "2026-11-25T12:00:00Z";

struct FixtureCredentials;

impl CredentialResolver for FixtureCredentials {
    fn bearer(&self, _: &str) -> Result<Arc<dyn BearerTokenProvider>> {
        unreachable!()
    }

    fn database(&self, _: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
        unreachable!()
    }

    fn validate_password(&self, _: &str) -> Result<()> {
        Ok(())
    }

    fn password(&self, profile: &str) -> Result<PasswordCredential> {
        let password = if profile == "secret-target" { format!("/hooks/{REQUEST_MARKER}") } else { "fixture".into() };
        Ok(PasswordCredential { username: "bot".into(), password: password.into() })
    }
}

fn route(kind: &str) -> NotificationRoute {
    let settings = match kind {
        "slack" => json!({"credential": "secret-target"}),
        "teams" => json!({"origin": "https://teams.example.com", "credential": "secret-target"}),
        "pagerduty" => json!({
            "origin": format!("https://{REQUEST_MARKER}.example.com"), "routing_key_credential": "fixture"
        }),
        "webhook" => json!({
            "origin": "https://hooks.example.com", "path": format!("/hooks/{REQUEST_MARKER}"),
            "signing_credential": "fixture"
        }),
        "github-issues" => json!({"owner": "example", "repo": REQUEST_MARKER, "token_credential": "fixture"}),
        _ => unreachable!("fixture settings for built-in sink"),
    };
    serde_json::from_value(json!({
        "name": "ops", "sink": kind, "categories": ["incident"], "settings": settings
    }))
    .unwrap()
}

async fn dispatch(
    sink: Arc<dyn NotificationSink>,
    response: ObservedHttpResponse,
) -> (DispatchBatchResult, DeduplicationState) {
    let routes = [route(sink.kind())];
    let notifier = Notifier::new().with_sink(sink);
    let mut state = DeduplicationState::default();
    let event: RedactedAlertEvent = serde_json::from_value(json!({
        "dedup_key": "shop", "category": "incident", "transition": "triggered", "severity": "high",
        "resource_alias": "shop", "headline": "Alert", "summary": "Example incident", "observed_at": OBSERVED_AT
    }))
    .unwrap();
    notifier.enqueue_events(&[event.sanitized()], &routes, OBSERVED_AT, &mut state).unwrap();
    let transport = RecordedTransport::with_observed_replies([Ok(response)]);
    let result = notifier
        .dispatch_pending(&mut state, &routes, &FixtureCredentials, &transport, &CollectionCancellation::default())
        .await;
    let calls = transport.calls();
    assert_eq!(calls.len(), 1);
    let target = calls[0].url.expose_secret();
    assert!(target.contains(REQUEST_MARKER));
    if routes[0].sink == "pagerduty" {
        assert!(target.ends_with(PAGERDUTY_REQUEST_PATH));
    }
    (result, state)
}

#[tokio::test]
async fn rejected_alerts_keep_the_whole_error_free_of_request_header_and_body_data() {
    for sink in builtin_sinks() {
        let mut reply = ureq::http::Response::builder()
            .status(429)
            .header("Retry-After", HEADER_MARKER)
            .body(ureq::Body::builder().data(format!("{{{BODY_MARKER}").into_bytes()))
            .unwrap();
        let reply = observe_notification_response(&mut reply, 64, chrono::Utc::now());
        let (outcome, state) = dispatch(sink, reply).await;
        assert!(outcome.deliveries.is_empty());
        assert_eq!(state.pending_deliveries.len(), 1);
        let [(_, error)] = outcome.failures.as_slice() else { panic!("expected one rejected delivery") };
        assert_eq!(
            error.diagnostic().unwrap().class,
            Some(FailureClass::Http(HttpFailure::Throttled { retry_after_seconds: None }))
        );
        let whole_error = format!("{error:?}");
        for marker in [REQUEST_MARKER, PAGERDUTY_REQUEST_PATH, HEADER_MARKER, BODY_MARKER] {
            assert!(!whole_error.contains(marker), "remote data entered the notification error");
        }
    }
}

#[tokio::test]
async fn only_documented_statuses_clear_pending_alerts_with_unreadable_bodies() {
    for sink in builtin_sinks() {
        let accepted = match sink.kind() {
            "slack" => [true, false, false],
            "pagerduty" => [false, true, false],
            "teams" => [false; 3],
            "webhook" => [true; 3],
            "github-issues" => continue,
            _ => unreachable!("fixture acknowledgement policy for built-in sink"),
        };
        for (status, acknowledged) in [200, 202, 204].into_iter().zip(accepted) {
            for failure in [ResponseBodyError::Interrupted, ResponseBodyError::TooLarge] {
                let response =
                    ObservedHttpResponse { status, body: Err(failure), failure: None, throttling: Default::default() };
                let (outcome, state) = dispatch(sink.clone(), response).await;
                assert_eq!(outcome.deliveries.len(), usize::from(acknowledged));
                assert_eq!(outcome.failures.len(), usize::from(!acknowledged));
                assert_eq!(state.pending_deliveries.len(), usize::from(!acknowledged));
            }
        }
    }
}
