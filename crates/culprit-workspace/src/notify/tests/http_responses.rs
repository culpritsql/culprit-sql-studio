use super::*;
use culprit_model::error::FailureClass;
use culprit_model::{
    error::{Error, ErrorCode, HttpFailure, Result},
    t,
};
use culprit_notify::{
    DeduplicationState, DispatchBatchResult, NotificationSink, OutboundHttpResponse, RedactedAlertEvent,
    ResponseBodyError,
};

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
    let route = route(sink.kind());
    dispatch_replies(sink, route, "triggered", [Ok(response)]).await
}

async fn dispatch_replies(
    sink: Arc<dyn NotificationSink>,
    route: NotificationRoute,
    transition: &str,
    replies: impl IntoIterator<Item = Result<ObservedHttpResponse>>,
) -> (DispatchBatchResult, DeduplicationState) {
    let routes = [route];
    let notifier = Notifier::new().with_sink(sink);
    let mut state = DeduplicationState::default();
    let event: RedactedAlertEvent = serde_json::from_value(json!({
        "dedup_key": "shop", "category": "incident", "transition": transition, "severity": "high",
        "resource_alias": "shop", "headline": "Alert", "summary": "Example incident", "observed_at": OBSERVED_AT
    }))
    .unwrap();
    notifier
        .enqueue_events(
            &[event.sanitized_in(&culprit_portable_roster::builtin_roster())],
            &routes,
            OBSERVED_AT,
            &mut state,
        )
        .unwrap();
    let replies: Vec<_> = replies.into_iter().collect();
    let expected_calls = replies.len();
    let transport = RecordedTransport::with_observed_replies(replies);
    let result = notifier
        .dispatch_pending(&mut state, &routes, &FixtureCredentials, &transport, &CancellationToken::new())
        .await;
    let calls = transport.calls();
    assert_eq!(calls.len(), expected_calls);
    for call in &calls {
        let target = call.url.expose_secret();
        assert!(target.contains(REQUEST_MARKER));
        if routes[0].sink == "pagerduty" {
            assert!(target.ends_with(PAGERDUTY_REQUEST_PATH));
        }
    }
    (result, state)
}

#[tokio::test]
async fn rejected_alerts_keep_the_whole_error_free_of_request_header_and_body_data() {
    for entry in BUILTIN_SINKS {
        let sink = (entry.build)();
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
    for entry in BUILTIN_SINKS {
        let sink = (entry.build)();
        let accepted = match sink.kind() {
            "slack" => [true, false, false],
            "pagerduty" => [false, true, false],
            "teams" | "webhook" => [true; 3],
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

fn sink(kind: &str) -> Arc<dyn NotificationSink> {
    let entry = BUILTIN_SINKS.iter().find(|entry| entry.kind == kind).unwrap();
    (entry.build)()
}

fn reply(status: u16, body: &[u8]) -> ObservedHttpResponse {
    OutboundHttpResponse { status, body: body.to_vec() }.into()
}

#[cfg(any(feature = "notify-slack", feature = "notify-teams"))]
fn throttled_reply(retry_after: &str) -> ObservedHttpResponse {
    let mut response = ureq::http::Response::builder()
        .status(429)
        .header("Retry-After", retry_after)
        .body(ureq::Body::builder().data(Vec::new()))
        .unwrap();
    observe_notification_response(&mut response, 64, chrono::Utc::now())
}

fn assert_delivered(outcome: DispatchBatchResult, state: DeduplicationState, status: u16) {
    assert!(state.pending_deliveries.is_empty());
    assert!(outcome.failures.is_empty());
    let [receipt] = outcome.deliveries.as_slice() else { panic!("expected an acknowledged delivery") };
    assert_eq!(receipt.status_code, status);
}

fn assert_pending(outcome: DispatchBatchResult, state: DeduplicationState) -> Error {
    assert_eq!(state.pending_deliveries.len(), 1);
    assert!(outcome.deliveries.is_empty());
    let [(_, error)] = <[_; 1]>::try_from(outcome.failures).expect("one rejected delivery");
    error
}

fn assert_http_rejection(outcome: DispatchBatchResult, state: DeduplicationState, class: HttpFailure) {
    let error = assert_pending(outcome, state);
    assert_eq!(error.diagnostic().and_then(|diagnostic| diagnostic.class), Some(FailureClass::Http(class)));
}

async fn assert_pending_reply(kind: &str, status: u16, body: &[u8], class: HttpFailure) {
    let (outcome, state) = dispatch(sink(kind), reply(status, body)).await;
    assert_http_rejection(outcome, state, class);
}

#[cfg(feature = "notify-slack")]
#[tokio::test]
async fn undocumented_slack_status_keeps_the_alert_pending() {
    assert_pending_reply("slack", 202, b"ok", HttpFailure::Other).await;
}

#[cfg(feature = "notify-pagerduty")]
#[tokio::test]
async fn undocumented_pagerduty_status_keeps_the_alert_pending() {
    assert_pending_reply("pagerduty", 200, br#"{"status":"success"}"#, HttpFailure::Other).await;
}

#[cfg(feature = "notify-slack")]
#[tokio::test]
async fn slack_documented_replies_control_the_queue() {
    let (outcome, state) = dispatch(sink("slack"), reply(200, b"ok")).await;
    assert_delivered(outcome, state, 200);
    for (status, body, class) in [
        (400, "invalid_payload", HttpFailure::Other),
        (400, "user_not_found", HttpFailure::Other),
        (403, "action_prohibited", HttpFailure::Authentication),
        (404, "channel_not_found", HttpFailure::Other),
        (410, "channel_is_archived", HttpFailure::Other),
        (500, "rollup_error", HttpFailure::Server),
    ] {
        assert_pending_reply("slack", status, body.as_bytes(), class).await;
    }

    let (outcome, state) = dispatch(sink("slack"), throttled_reply("17")).await;
    assert_http_rejection(outcome, state, HttpFailure::Throttled { retry_after_seconds: Some(17) });
}

#[cfg(feature = "notify-pagerduty")]
#[tokio::test]
async fn pagerduty_documented_replies_control_the_queue() {
    let (outcome, state) = dispatch(sink("pagerduty"), reply(202, br#"{"status":"success"}"#)).await;
    assert_delivered(outcome, state, 202);
    assert_pending_reply("pagerduty", 400, b"invalid JSON", HttpFailure::Other).await;
    assert_pending_reply("pagerduty", 429, b"", HttpFailure::Throttled { retry_after_seconds: None }).await;
    for status in 500..600 {
        assert_pending_reply("pagerduty", status, b"", HttpFailure::Server).await;
    }
    let error = Error::new(ErrorCode::ConnectionFailed, t!("notify.delivery.transport_failed"));
    let (outcome, state) = dispatch_replies(sink("pagerduty"), route("pagerduty"), "triggered", [Err(error)]).await;
    assert_eq!(assert_pending(outcome, state).code, ErrorCode::ConnectionFailed);
}

#[cfg(feature = "notify-teams")]
#[tokio::test]
async fn teams_workflows_acknowledges_the_http_success_class() {
    for status in 200..300 {
        let (outcome, state) = dispatch(sink("teams"), reply(status, b"")).await;
        assert_delivered(outcome, state, status);
    }
    for status in [202, 200] {
        let (outcome, state) = dispatch(sink("teams"), reply(status, br#"{"accepted":true}"#)).await;
        assert_delivered(outcome, state, status);
    }
}

#[cfg(feature = "notify-teams")]
#[tokio::test]
async fn teams_workflows_rejections_keep_the_alert_pending() {
    for (status, class) in [
        (400, HttpFailure::Other),
        (401, HttpFailure::Authentication),
        (403, HttpFailure::Authentication),
        (404, HttpFailure::Other),
        (408, HttpFailure::Other),
        (499, HttpFailure::Other),
    ] {
        assert_pending_reply("teams", status, b"", class).await;
    }
    for status in 500..600 {
        assert_pending_reply("teams", status, b"", HttpFailure::Server).await;
    }
    let (outcome, state) = dispatch(sink("teams"), throttled_reply("23")).await;
    assert_http_rejection(outcome, state, HttpFailure::Throttled { retry_after_seconds: Some(23) });
}

#[tokio::test]
async fn signed_webhook_uses_the_http_success_class() {
    // The Culprit receiver contract accepts the complete 2xx class.
    // https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3
    for status in 200..300 {
        let (outcome, state) = dispatch(sink("webhook"), reply(status, b"")).await;
        assert_delivered(outcome, state, status);
    }
    for (status, class) in [
        (199, HttpFailure::Other),
        (300, HttpFailure::Other),
        (401, HttpFailure::Authentication),
        (403, HttpFailure::Authentication),
        (429, HttpFailure::Throttled { retry_after_seconds: None }),
        (500, HttpFailure::Server),
    ] {
        assert_pending_reply("webhook", status, b"", class).await;
    }
}

#[cfg(feature = "notify-github")]
async fn github_issue_dispatch(
    transition: &str,
    replies: impl IntoIterator<Item = ObservedHttpResponse>,
) -> (DispatchBatchResult, DeduplicationState) {
    dispatch_replies(sink("github-issues"), route("github-issues"), transition, replies.into_iter().map(Ok)).await
}

#[cfg(feature = "notify-github")]
#[tokio::test]
async fn github_documents_acknowledgement_for_each_issue_operation() {
    // https://docs.github.com/en/rest/issues/issues?apiVersion=2022-11-28
    let empty_list = reply(200, b"[]");
    let repository = reply(200, br#"{"permissions":{"push":true}}"#);
    let label = reply(200, br#"{"name":"culprit"}"#);
    let issue = br#"{"number":7,"labels":["culprit"]}"#;
    let (outcome, state) =
        github_issue_dispatch("triggered", [empty_list.clone(), repository.clone(), label.clone(), reply(201, issue)])
            .await;
    assert_delivered(outcome, state, 201);
    for (status, class) in [
        (400, HttpFailure::Other),
        (403, HttpFailure::Authentication),
        (404, HttpFailure::Other),
        (410, HttpFailure::Other),
        (422, HttpFailure::Other),
        (429, HttpFailure::Throttled { retry_after_seconds: None }),
        (503, HttpFailure::Server),
        (202, HttpFailure::Other),
    ] {
        let (outcome, state) = github_issue_dispatch(
            "triggered",
            [empty_list.clone(), repository.clone(), label.clone(), reply(status, issue)],
        )
        .await;
        assert_http_rejection(outcome, state, class);
    }

    let listed_issue = reply(
        200,
        br#"[{"number":7,"body":"<!-- culprit-alert:culprit:incident:195f08b325e8e6514ff8b536f4ae6b55 -->"}]"#,
    );
    let (outcome, state) = github_issue_dispatch("triggered", [listed_issue.clone()]).await;
    assert_delivered(outcome, state, 200);
    for status in [301, 404, 422, 202] {
        let (outcome, state) = github_issue_dispatch("triggered", [reply(status, b"[]")]).await;
        assert_http_rejection(outcome, state, HttpFailure::Other);
    }

    let (outcome, state) = github_issue_dispatch("resolved", [listed_issue.clone(), reply(200, issue)]).await;
    assert_delivered(outcome, state, 200);
    for (status, class) in [
        (301, HttpFailure::Other),
        (403, HttpFailure::Authentication),
        (404, HttpFailure::Other),
        (410, HttpFailure::Other),
        (422, HttpFailure::Other),
        (503, HttpFailure::Server),
        (202, HttpFailure::Other),
    ] {
        let (outcome, state) = github_issue_dispatch("resolved", [listed_issue.clone(), reply(status, issue)]).await;
        assert_http_rejection(outcome, state, class);
    }
}
