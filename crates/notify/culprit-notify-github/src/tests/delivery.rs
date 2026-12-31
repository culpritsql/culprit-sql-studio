use super::{
    AlertSeverity, AlertTransition, HttpMethod, OutboundHttpResponse, RecordedTransport, config, creds, event,
    user_credentials,
};
use crate::{GitHubIssueSink, GitHubIssues, SINK_KIND};
use async_trait::async_trait;
use culprit_model::{Error, Result, t};
use culprit_notify::{NotificationSink, NotificationTransport, SinkDeliveryReceipt};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

fn reply(status: u16, body: Value) -> Result<OutboundHttpResponse> {
    Ok(OutboundHttpResponse { status, body: serde_json::to_vec(&body).unwrap() })
}

const REPO: &str = "https://api.github.com/repos/acme/orders-service";

#[tokio::test]
async fn finds_and_closes_the_31st_open_issue_without_opening_a_duplicate() {
    assert_finds_and_closes_issue(64).await;
}

#[tokio::test]
async fn finds_and_closes_an_issue_when_the_list_exceeds_64_kib() {
    assert_finds_and_closes_issue(8192).await;
}

async fn assert_finds_and_closes_issue(body_size: usize) {
    let sink = GitHubIssueSink::new();
    let cfg = config();
    let cancellation = CancellationToken::new();
    let issue_list = || {
        let issues: Vec<_> = (1..=31)
            .map(|number| {
                let body = if number == 31 {
                    "<!-- culprit-alert:culprit:high-finding:f7f9a17950b4a7749f73b7ee6e861dba -->\r\nexisting"
                        .to_string()
                } else {
                    format!("<!-- culprit-alert:other-{number} -->\n{}", "x".repeat(body_size))
                };
                json!({ "number": number, "body": body, "labels": [{ "name": "culprit" }] })
            })
            .collect();
        reply(200, json!(issues))
    };
    let transport = RecordedTransport::with_replies([
        issue_list(),
        issue_list(),
        reply(200, json!({"number":31,"state":"closed"})),
    ]);
    for transition in [AlertTransition::Triggered, AlertTransition::Resolved] {
        let receipt = sink
            .deliver(
                &event("shop", transition, AlertSeverity::High),
                &cfg,
                &user_credentials(),
                &transport,
                &cancellation,
            )
            .await
            .unwrap();
        assert_eq!(receipt.external_id.as_deref(), Some("31"));
    }
    let calls = transport.calls();
    assert_requests(
        &transport,
        &[(HttpMethod::Get, OPEN_ISSUES), (HttpMethod::Get, OPEN_ISSUES), (HttpMethod::Patch, "issues/31")],
    );
    assert_eq!(
        serde_json::from_slice::<Value>(calls[2].body.as_ref().unwrap().expose_secret()).unwrap(),
        json!({ "state": "closed", "state_reason": "completed" })
    );
}

#[tokio::test]
async fn an_issue_whose_incident_goes_on_elsewhere_says_so_before_it_closes() {
    let marker =
        GitHubIssueSink::fingerprint_marker(&event("shop", AlertTransition::GoesOn, AlertSeverity::Info).dedup_key);
    let transport = RecordedTransport::with_replies([
        reply(200, json!([{ "number": 31, "body": marker, "labels": [{ "name": "culprit" }] }])),
        reply(201, json!({"id":1})),
        reply(200, json!({"number":31,"state":"closed"})),
    ]);
    deliver(AlertTransition::GoesOn, &transport).await.unwrap();
    assert_requests(
        &transport,
        &[(HttpMethod::Get, OPEN_ISSUES), (HttpMethod::Post, "issues/31/comments"), (HttpMethod::Patch, "issues/31")],
    );
    let sent = |call: usize| -> Value {
        serde_json::from_slice(transport.calls()[call].body.as_ref().unwrap().expose_secret()).unwrap()
    };
    let said = sent(1)["body"].as_str().unwrap().replace('\\', "");
    assert!(said.contains("isn't over. It goes on in another incident"), "{said}");
    assert_eq!(sent(2), json!({ "state": "closed", "state_reason": "not_planned" }));
}

/// Nobody closes the issue of a deadlock by itself. If it's still open two days later, the next message has to be seen there.
#[tokio::test]
async fn an_open_issue_gets_a_comment_when_something_that_was_over_at_once_happens_again() {
    let marker =
        GitHubIssueSink::fingerprint_marker(&event("shop", AlertTransition::Happened, AlertSeverity::High).dedup_key);
    let transport = RecordedTransport::with_replies([
        reply(200, json!([{ "number": 31, "body": marker, "labels": [{ "name": "culprit" }] }])),
        reply(201, json!({"id":1})),
    ]);
    let receipt = deliver(AlertTransition::Happened, &transport).await.unwrap();
    assert_eq!(receipt.external_id.as_deref(), Some("31"));
    assert_requests(&transport, &[(HttpMethod::Get, OPEN_ISSUES), (HttpMethod::Post, "issues/31/comments")]);
}

async fn deliver(transition: AlertTransition, transport: &dyn NotificationTransport) -> Result<SinkDeliveryReceipt> {
    GitHubIssueSink::new()
        .deliver(
            &event("shop", transition, AlertSeverity::High),
            &config(),
            &user_credentials(),
            transport,
            &CancellationToken::new(),
        )
        .await
}

fn assert_requests(transport: &RecordedTransport, expected: &[(HttpMethod, &str)]) {
    let calls = transport.calls();
    assert_eq!(calls.len(), expected.len());
    for (call, (method, path)) in calls.iter().zip(expected) {
        assert_eq!(call.method, *method);
        assert_eq!(call.url.expose_secret(), if path.is_empty() { REPO.to_string() } else { format!("{REPO}/{path}") });
    }
}

fn push_permission() -> Result<OutboundHttpResponse> {
    reply(200, json!({"permissions":{"push":true}}))
}

const OPEN_ISSUES: &str = "issues?state=open&labels=culprit&per_page=100";

#[tokio::test]
async fn creates_a_missing_repository_label_before_opening_the_issue() {
    let transport = RecordedTransport::with_replies([
        reply(200, json!([])),
        push_permission(),
        reply(404, Value::Null),
        reply(201, json!({"name":"culprit"})),
        reply(201, json!({"number":42, "labels":[{"name":"Culprit"}]})),
    ]);
    let result = deliver(AlertTransition::Triggered, &transport).await.unwrap();
    assert_eq!(result.external_id.as_deref(), Some("42"));
    assert_eq!(result.warning, None);
    assert_requests(
        &transport,
        &[
            (HttpMethod::Get, OPEN_ISSUES),
            (HttpMethod::Get, ""),
            (HttpMethod::Get, "labels/culprit"),
            (HttpMethod::Post, "labels"),
            (HttpMethod::Post, "issues"),
        ],
    );
    let calls = transport.calls();
    let payload: Value = serde_json::from_slice(calls[3].body.as_ref().unwrap().expose_secret()).unwrap();
    assert_eq!(payload["name"], "culprit");
    let color = payload["color"].as_str().unwrap();
    assert!(color.len() == 6 && color.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[tokio::test]
async fn retry_cannot_open_an_issue_if_the_repository_label_cannot_be_created() {
    let attempt =
        || [reply(200, json!([])), push_permission(), reply(404, Value::Null), reply(403, json!("sensitive response"))];
    let transport = RecordedTransport::with_replies(attempt().into_iter().chain(attempt()));
    for _ in 0..2 {
        let err = deliver(AlertTransition::Triggered, &transport).await.unwrap_err();
        assert_eq!(err.message, t!("notify.github.label_creation_failed", label = "culprit", status = "403"));
    }
    let requests = [
        (HttpMethod::Get, OPEN_ISSUES),
        (HttpMethod::Get, ""),
        (HttpMethod::Get, "labels/culprit"),
        (HttpMethod::Post, "labels"),
    ];
    assert_requests(&transport, &[requests, requests].concat());
}

#[tokio::test]
async fn installation_checks_label_write_access_without_requiring_human_push() {
    let transport = RecordedTransport::with_replies([
        reply(200, json!({"name":"culprit"})),
        reply(403, json!("sensitive response")),
    ]);
    let cancellation = CancellationToken::new();
    let issues = GitHubIssues::new(REPO.into(), "ghs_installation".into(), &transport, &cancellation);
    let error = issues.create(&json!({})).await.unwrap_err();
    assert_eq!(error.message, t!("notify.github.label_access", label = "culprit", status = "403"));
    assert_eq!(error.hint, Some(t!("notify.github.forbidden_hint")));
    assert_requests(&transport, &[(HttpMethod::Get, "labels/culprit"), (HttpMethod::Patch, "labels/culprit")]);
}

#[tokio::test]
async fn an_archived_label_cannot_be_used_to_open_an_issue() {
    let transport = RecordedTransport::with_replies([
        reply(200, json!([])),
        push_permission(),
        reply(200, json!({"name":"culprit","archived_at":"2026-01-01T10:00:00Z"})),
    ]);
    let err = deliver(AlertTransition::Triggered, &transport).await.unwrap_err();
    assert_eq!(err.message, t!("notify.github.label_unavailable", label = "culprit"));
    assert_requests(
        &transport,
        &[(HttpMethod::Get, OPEN_ISSUES), (HttpMethod::Get, ""), (HttpMethod::Get, "labels/culprit")],
    );
}

#[tokio::test]
async fn repairs_a_dropped_label_by_number_without_replacing_other_labels() {
    let transport = RecordedTransport::with_replies([
        reply(200, json!({"name":"Culprit", "color":"eeeeee","description":"DB alerts"})),
        reply(200, json!({"name":"Culprit"})),
        reply(201, json!({"number":42, "labels":[{"name":"database"}]})),
        reply(200, json!([{"name":"database"},{"name":"culprit"}])),
    ]);
    let cancellation = CancellationToken::new();
    let issues = GitHubIssues::new(REPO.into(), "ghs_installation".into(), &transport, &cancellation);
    let result = issues.create(&json!({})).await.unwrap();
    assert_eq!(result.external_id.as_deref(), Some("42"));
    assert_eq!(result.warning, None);
    assert_requests(
        &transport,
        &[
            (HttpMethod::Get, "labels/culprit"),
            (HttpMethod::Patch, "labels/culprit"),
            (HttpMethod::Post, "issues"),
            (HttpMethod::Post, "issues/42/labels"),
        ],
    );
    let calls = transport.calls();
    assert_eq!(
        serde_json::from_slice::<Value>(calls[1].body.as_ref().unwrap().expose_secret()).unwrap(),
        json!({"new_name":"Culprit"})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(calls[3].body.as_ref().unwrap().expose_secret()).unwrap(),
        json!({"labels":["culprit"]})
    );
}

#[tokio::test]
async fn a_full_list_without_a_match_never_creates_or_acknowledges_absence() {
    let expected_paths: Vec<String> = (1..=crate::issues::MAX_OPEN_PAGES)
        .map(|page| if page == 1 { OPEN_ISSUES.to_string() } else { format!("{OPEN_ISSUES}&page={page}") })
        .collect();
    let expected: Vec<(HttpMethod, &str)> =
        expected_paths.iter().map(|path| (HttpMethod::Get, path.as_str())).collect();
    for transition in [AlertTransition::Triggered, AlertTransition::Resolved] {
        let issues: Vec<_> = (1..=100).map(|number| json!({"number":number,"body":null})).collect();
        let transport =
            RecordedTransport::with_replies((0..crate::issues::MAX_OPEN_PAGES).map(|_| reply(200, json!(issues))));
        let error = deliver(transition, &transport).await.unwrap_err();
        assert_eq!(error.message, t!("notify.github.lookup_limit", label = "culprit", limit = "2.0K"));
        assert!(error.message.contains("2.0K"));
        assert_requests(&transport, &expected);
    }
}

#[tokio::test]
async fn finds_and_closes_an_open_issue_on_a_later_page_and_creates_when_absent_past_100_issues() {
    let sink = GitHubIssueSink::new();
    let cfg = config();
    let cancellation = CancellationToken::new();
    let page_one: Vec<_> = (1..=100).map(|n| json!({"number": n, "body": "<!-- culprit-alert:other -->"})).collect();
    let page_two: Vec<_> = (101..=200).map(|n| json!({"number": n, "body": "<!-- culprit-alert:other -->"})).collect();
    let marker = "<!-- culprit-alert:culprit:high-finding:f7f9a17950b4a7749f73b7ee6e861dba -->";
    let mut page_three_with_match: Vec<_> =
        (201..=214).map(|n| json!({"number": n, "body": "<!-- culprit-alert:other -->"})).collect();
    page_three_with_match.push(json!({"number": 215, "body": format!("{marker}\nexisting")}));
    let page_three_without_match: Vec<_> =
        (201..=235).map(|n| json!({"number": n, "body": "<!-- culprit-alert:other -->"})).collect();

    let transport = RecordedTransport::with_replies([
        reply(200, json!(page_one)),
        reply(200, json!(page_two)),
        reply(200, json!(page_three_with_match)),
        reply(200, json!(page_one)),
        reply(200, json!(page_two)),
        reply(200, json!(page_three_with_match)),
        reply(200, json!({"number": 215, "state": "closed"})),
        reply(200, json!(page_one)),
        reply(200, json!(page_two)),
        reply(200, json!(page_three_without_match)),
        push_permission(),
        reply(200, json!({"name": "culprit"})),
        reply(201, json!({"number": 236, "labels": [{"name": "culprit"}]})),
    ]);

    for transition in [AlertTransition::Triggered, AlertTransition::Resolved] {
        let receipt = sink
            .deliver(
                &event("shop", transition, AlertSeverity::High),
                &cfg,
                &user_credentials(),
                &transport,
                &cancellation,
            )
            .await
            .unwrap();
        assert_eq!(receipt.external_id.as_deref(), Some("215"));
    }

    let created = sink
        .deliver(
            &event("shop", AlertTransition::Triggered, AlertSeverity::High),
            &cfg,
            &user_credentials(),
            &transport,
            &cancellation,
        )
        .await
        .unwrap();
    assert_eq!(created.external_id.as_deref(), Some("236"));

    let page2 = format!("{OPEN_ISSUES}&page=2");
    let page3 = format!("{OPEN_ISSUES}&page=3");
    assert_requests(
        &transport,
        &[
            (HttpMethod::Get, OPEN_ISSUES),
            (HttpMethod::Get, &page2),
            (HttpMethod::Get, &page3),
            (HttpMethod::Get, OPEN_ISSUES),
            (HttpMethod::Get, &page2),
            (HttpMethod::Get, &page3),
            (HttpMethod::Patch, "issues/215"),
            (HttpMethod::Get, OPEN_ISSUES),
            (HttpMethod::Get, &page2),
            (HttpMethod::Get, &page3),
            (HttpMethod::Get, ""),
            (HttpMethod::Get, "labels/culprit"),
            (HttpMethod::Post, "issues"),
        ],
    );
}

#[tokio::test]
async fn subsequent_issue_creations_reuse_confirmed_label_preflight_per_repository() {
    let sink = GitHubIssueSink::new();
    let cfg = config();
    let other_repo = json!({
        "owner": "acme",
        "repo": "billing-service",
        "token_credential": "gh_bot",
        "labels": ["database"]
    });
    let cancellation = CancellationToken::new();
    let transport = RecordedTransport::with_replies([
        // First create on acme/orders-service runs preflight (GET "", GET labels/culprit).
        reply(200, json!([])),
        push_permission(),
        reply(200, json!({"name": "culprit"})),
        reply(201, json!({"number": 10, "labels": [{"name": "culprit"}]})),
        // Second create on acme/orders-service skips preflight and posts directly after lookup.
        reply(200, json!([])),
        reply(201, json!({"number": 11, "labels": [{"name": "culprit"}]})),
        // First create on acme/billing-service still runs preflight for that repository.
        reply(200, json!([])),
        push_permission(),
        reply(200, json!({"name": "culprit"})),
        reply(201, json!({"number": 1, "labels": [{"name": "culprit"}]})),
    ]);

    let first = sink
        .deliver(
            &event("first", AlertTransition::Triggered, AlertSeverity::High),
            &cfg,
            &user_credentials(),
            &transport,
            &cancellation,
        )
        .await
        .unwrap();
    let second = sink
        .deliver(
            &event("second", AlertTransition::Triggered, AlertSeverity::High),
            &cfg,
            &user_credentials(),
            &transport,
            &cancellation,
        )
        .await
        .unwrap();
    let third = sink
        .deliver(
            &event("third", AlertTransition::Triggered, AlertSeverity::High),
            &other_repo,
            &user_credentials(),
            &transport,
            &cancellation,
        )
        .await
        .unwrap();
    assert_eq!(
        [first.external_id.as_deref(), second.external_id.as_deref(), third.external_id.as_deref()],
        [Some("10"), Some("11"), Some("1")]
    );
    let calls = transport.calls();
    assert_eq!(calls.len(), 10);
    assert_eq!(calls[4].url.expose_secret(), &format!("{REPO}/{OPEN_ISSUES}"));
    assert_eq!(calls[5].method, HttpMethod::Post);
    assert_eq!(calls[5].url.expose_secret(), &format!("{REPO}/issues"));
    assert_eq!(
        calls[6].url.expose_secret(),
        &format!("https://api.github.com/repos/acme/billing-service/{OPEN_ISSUES}")
    );
    assert_eq!(calls[7].url.expose_secret(), "https://api.github.com/repos/acme/billing-service");
    assert_eq!(calls[8].url.expose_secret(), "https://api.github.com/repos/acme/billing-service/labels/culprit");
    assert_eq!(calls[9].url.expose_secret(), "https://api.github.com/repos/acme/billing-service/issues");
}

#[tokio::test]
async fn the_last_issue_in_a_full_response_is_still_discoverable() {
    let mut issues: Vec<_> = (1..100).map(|number| json!({"number":number,"body":null})).collect();
    issues.push(
        json!({"number":100,"body":"<!-- culprit-alert:culprit:high-finding:f7f9a17950b4a7749f73b7ee6e861dba -->"}),
    );
    let transport = RecordedTransport::with_replies([reply(200, json!(issues))]);
    let receipt = deliver(AlertTransition::Triggered, &transport).await.unwrap();
    assert_eq!(receipt.external_id.as_deref(), Some("100"));
    assert_requests(&transport, &[(HttpMethod::Get, OPEN_ISSUES)]);
}

#[tokio::test]
async fn an_unreadable_list_is_not_evidence_that_the_issue_is_absent() {
    for body in [b"[".to_vec(), br#"[{"number":42}]"#.to_vec()] {
        let transport = RecordedTransport::with_replies([Ok(OutboundHttpResponse { status: 200, body })]);
        let err = deliver(AlertTransition::Triggered, &transport).await.unwrap_err();
        assert_eq!(err.message, t!("notify.github.invalid_list"));
        assert_requests(&transport, &[(HttpMethod::Get, OPEN_ISSUES)]);
    }
}

#[tokio::test]
async fn a_resolution_skips_a_pull_request_even_if_it_quotes_the_marker_on_its_first_line() {
    let transport = RecordedTransport::with_replies([reply(
        200,
        json!([{
            "number":42, "body":"<!-- culprit-alert:culprit:high-finding:f7f9a17950b4a7749f73b7ee6e861dba -->", "pull_request":{}
        }]),
    )]);
    let result = deliver(AlertTransition::Resolved, &transport).await.unwrap();
    assert_eq!(result.external_id, None);
    assert_requests(&transport, &[(HttpMethod::Get, OPEN_ISSUES)]);
}

#[tokio::test]
async fn a_transport_failure_during_repair_reports_the_created_issue() {
    let transport = RecordedTransport::with_replies([
        reply(200, json!([])),
        push_permission(),
        reply(200, json!({"name":"culprit"})),
        reply(201, json!({"number":42, "labels":[]})),
        Err(Error::internal("simulated transport failure")),
    ]);
    let result = deliver(AlertTransition::Triggered, &transport).await.unwrap();
    assert_eq!(result.external_id.as_deref(), Some("42"));
    assert_eq!(result.warning, Some(t!("notify.github.repair_label", number = "42", label = "culprit")));
    assert_eq!(transport.calls().len(), 5);
}

#[tokio::test]
async fn a_confirmed_create_without_an_issue_number_reports_the_need_for_inspection() {
    let transport = RecordedTransport::with_replies([
        reply(200, json!([])),
        push_permission(),
        reply(200, json!({"name":"culprit"})),
        Ok(OutboundHttpResponse { status: 201, body: b"{".to_vec() }),
    ]);
    let result = deliver(AlertTransition::Triggered, &transport).await.unwrap();
    assert_eq!(result.external_id, None);
    assert_eq!(result.warning, Some(t!("notify.github.created_unknown", label = "culprit")));
    assert_eq!(transport.calls().len(), 4);
}

#[tokio::test]
async fn a_page_over_the_byte_budget_fails_each_lookup_before_any_mutation() {
    // Whitespace keeps this valid JSON, so only the transport's byte limit can reject the page.
    let page = || {
        let mut bytes = b"[]".to_vec();
        bytes.resize(20 * 1024 * 1024 + 1, b' ');
        Ok(OutboundHttpResponse { status: 200, body: bytes })
    };
    let transport = RecordedTransport::with_replies([page(), page()]);
    for transition in [AlertTransition::Triggered, AlertTransition::Resolved] {
        let error = deliver(transition, &transport).await.unwrap_err();
        assert_eq!(error.message, t!("notify.github.list_too_large", limit = "20971520 B"));
        assert!(error.message.contains("20971520 B"));
    }
    assert_requests(&transport, &[(HttpMethod::Get, OPEN_ISSUES), (HttpMethod::Get, OPEN_ISSUES)]);
}

#[tokio::test]
async fn an_oversized_confirmed_create_is_delivered_with_an_inspection_warning() {
    let transport = RecordedTransport::with_replies([
        reply(200, json!([])),
        push_permission(),
        reply(200, json!({"name":"culprit"})),
        Ok(OutboundHttpResponse { status: 201, body: vec![b' '; 2 * 1024 * 1024 + 1] }),
    ]);
    let receipt = deliver(AlertTransition::Triggered, &transport).await.unwrap();
    assert_eq!(receipt.status_code, 201);
    assert_eq!(receipt.warning, Some(t!("notify.github.created_unknown", label = "culprit")));
    assert_eq!(transport.calls().len(), 4);
}

#[tokio::test]
async fn throttled_or_unavailable_label_creation_reports_the_operation_and_retry() {
    for status in [429, 503, 403] {
        let transport = RecordedTransport::with_replies([
            reply(200, json!([])),
            push_permission(),
            reply(404, Value::Null),
            reply(status, json!("sensitive response")),
        ]);
        let error = deliver(AlertTransition::Triggered, &transport).await.unwrap_err();
        assert!(error.message.contains(&status.to_string()) && error.message.contains("label"));
        assert!(!error.message.contains("sensitive response"));
        assert!(error.message.contains("retry"));
        if status == 403 {
            assert_eq!(error.hint, Some(t!("notify.github.forbidden_hint")));
            let hint = error.hint.unwrap();
            assert!(hint.contains("permission") && !hint.contains("rate limit"));
        } else {
            assert!(!error.message.contains("Grant"), "{}", error.message);
            assert!(error.hint.is_none());
        }
    }
}

#[tokio::test]
async fn only_an_observed_create_status_can_acknowledge_an_interrupted_transfer() {
    use culprit_notify::ObservedHttpResponse;
    use std::io::{self, Read};

    struct Disconnected;
    impl Read for Disconnected {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::ConnectionReset.into())
        }
    }

    let partial = || ObservedHttpResponse::read(201, b"{".as_slice().chain(Disconnected), 1024);
    for known_status in [true, false] {
        let before_create = [reply(200, json!([])), push_permission(), reply(200, json!({"name":"culprit"}))];
        let create = if known_status { Ok(partial()) } else { Err(Error::internal("no headers")) };
        let transport = RecordedTransport::with_observed_replies(
            before_create.map(|r| r.map(Into::into)).into_iter().chain([create]),
        );
        let result = deliver(AlertTransition::Triggered, &transport).await;
        if known_status {
            let receipt = result.unwrap();
            assert_eq!(receipt.status_code, 201);
            assert_eq!(receipt.warning, Some(t!("notify.github.created_unknown", label = "culprit")));
        } else {
            assert_eq!(result.unwrap_err().message, "no headers");
        }
        assert_eq!(transport.calls().len(), 4);
    }

    let transport = RecordedTransport::with_observed_replies([Ok(ObservedHttpResponse::read(
        200,
        b"[]".as_slice().chain(Disconnected),
        1024,
    ))]);
    assert!(deliver(AlertTransition::Triggered, &transport).await.is_err());
    assert_requests(&transport, &[(HttpMethod::Get, OPEN_ISSUES)]);
}

// An embedder implementing only send_http can return a complete, unbounded body.
struct BufferedTransport {
    recorded: RecordedTransport,
    oversized_path: &'static str,
}

impl BufferedTransport {
    fn new(oversized_path: &'static str) -> Self {
        Self {
            recorded: RecordedTransport::with_replies([
                reply(200, json!([])),
                push_permission(),
                reply(200, json!({"name":"culprit"})),
                reply(201, json!({"number":42, "labels":[{"name":"culprit"}]})),
            ]),
            oversized_path,
        }
    }
}

#[async_trait]
impl NotificationTransport for BufferedTransport {
    async fn send_http(
        &self,
        request: culprit_notify::OutboundHttpRequest<'_>,
        cancellation: &CancellationToken,
    ) -> Result<OutboundHttpResponse> {
        let pad_body = request.url.expose_secret().ends_with(self.oversized_path);
        let limit = request.max_response_bytes;
        let mut response = self.recorded.send_http(request, cancellation).await?;
        if pad_body {
            // Padding leaves a valid JSON document with one excess byte.
            response.body.resize(limit + 1, b' ');
        }
        Ok(response)
    }
}

async fn assert_oversized_buffered_lookup(transition: AlertTransition) {
    let transport = BufferedTransport::new(OPEN_ISSUES);
    let error = deliver(transition, &transport).await.unwrap_err();
    assert_eq!(error.message, t!("notify.github.list_too_large", limit = "20971520 B"));
    assert_requests(&transport.recorded, &[(HttpMethod::Get, OPEN_ISSUES)]);
}

#[tokio::test]
async fn oversized_buffered_lookup_stops_a_trigger() {
    assert_oversized_buffered_lookup(AlertTransition::Triggered).await;
}

#[tokio::test]
async fn oversized_buffered_lookup_stops_a_resolution() {
    assert_oversized_buffered_lookup(AlertTransition::Resolved).await;
}

#[tokio::test]
async fn oversized_buffered_create_acknowledges_creation_with_an_inspection_warning() {
    let transport = BufferedTransport::new("/issues");
    let receipt = deliver(AlertTransition::Triggered, &transport).await.unwrap();
    assert_eq!(receipt.status_code, 201);
    assert_eq!(receipt.external_id, None);
    assert_eq!(receipt.warning, Some(t!("notify.github.created_unknown", label = "culprit")));
    assert_requests(
        &transport.recorded,
        &[
            (HttpMethod::Get, OPEN_ISSUES),
            (HttpMethod::Get, ""),
            (HttpMethod::Get, "labels/culprit"),
            (HttpMethod::Post, "issues"),
        ],
    );
}

#[tokio::test]
async fn a_rejected_issue_create_after_label_preflight_explains_the_failure_and_stays_pending() {
    use culprit_notify::{DeduplicationState, NotificationRoute, Notifier};

    let notifier = Notifier::new().with_sink(Arc::new(GitHubIssueSink::new()));
    let routes: [NotificationRoute; 1] = [serde_json::from_value(json!({
        "name":"alerts", "sink":"github-issues", "categories":["high-finding"], "settings":config()
    }))
    .unwrap()];
    let mut state = DeduplicationState::default();
    let trigger = event("shop", AlertTransition::Triggered, AlertSeverity::High);
    notifier.enqueue_events(&[trigger], &routes, "2026-11-25T12:00:00Z", &mut state).unwrap();
    for status in [403, 429, 503] {
        let transport = RecordedTransport::with_replies([
            reply(200, json!([])),
            reply(200, json!({"name":"culprit"})),
            reply(200, json!({"name":"culprit"})),
            reply(status, json!("sensitive response")),
        ]);
        let outcome = notifier
            .dispatch_pending(&mut state, &routes, &creds("ghs_installation"), &transport, &CancellationToken::new())
            .await;
        assert_requests(
            &transport,
            &[
                (HttpMethod::Get, OPEN_ISSUES),
                (HttpMethod::Get, "labels/culprit"),
                (HttpMethod::Patch, "labels/culprit"),
                (HttpMethod::Post, "issues"),
            ],
        );
        assert!(outcome.deliveries.is_empty());
        assert_eq!(outcome.failures.len(), 1);
        assert_eq!(state.pending_deliveries.len(), 1);
        assert_eq!(
            state.pending_deliveries[0].event.dedup_key,
            "culprit:high-finding:f7f9a17950b4a7749f73b7ee6e861dba"
        );
        let error = &outcome.failures[0].1;
        assert_eq!(
            error.message,
            format!("GitHub could not create the alert issue (HTTP {status}). Check GitHub's status and retry.")
        );
        assert_eq!(error.hint, (status == 403).then(|| t!("notify.github.forbidden_hint")));
    }
}

#[tokio::test]
async fn rejected_git_hub_statuses_keep_typed_transport_facts_and_curated_errors() {
    use culprit_model::error::{FailureClass, HttpFailure};
    use culprit_notify::ObservedHttpResponse;

    let throttled = HttpFailure::Throttled { retry_after_seconds: Some(23) };
    for (status, observed, expected) in
        [(401, None, HttpFailure::Authentication), (429, Some(throttled), throttled), (503, None, HttpFailure::Server)]
    {
        let rejected = RecordedTransport::with_observed_replies([Ok(ObservedHttpResponse {
            status,
            body: Ok(b"private response".to_vec()),
            failure: observed,
            throttling: Default::default(),
        })]);
        let error = deliver(AlertTransition::Triggered, &rejected).await.unwrap_err();
        assert_eq!(error.code, culprit_model::ErrorCode::QueryFailed);
        assert_eq!(error.message, t!("notify.delivery.http_failed", sink = SINK_KIND, status = status.to_string()));
        assert_eq!(error.hint, None);
        assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(expected)));
    }

    let forbidden = RecordedTransport::with_replies([
        reply(200, json!([])),
        push_permission(),
        reply(404, Value::Null),
        reply(403, json!("private response")),
    ]);
    let error = deliver(AlertTransition::Triggered, &forbidden).await.unwrap_err();
    assert_eq!(error.code, culprit_model::ErrorCode::QueryFailed);
    assert_eq!(error.message, t!("notify.github.label_creation_failed", label = "culprit", status = "403"));
    assert_eq!(error.hint.as_deref(), Some(t!("notify.github.forbidden_hint").as_str()));
    assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(HttpFailure::Authentication)));
}

#[tokio::test]
async fn throttled_issue_lookup_keeps_oversized_and_interrupted_body_errors_and_retry_delay() {
    use culprit_model::error::{FailureClass, HttpFailure};
    use culprit_notify::{ObservedHttpResponse, ResponseBodyError};

    let throttled = HttpFailure::Throttled { retry_after_seconds: Some(23) };
    for (body_error, expected) in [
        (ResponseBodyError::TooLarge, t!("notify.github.list_too_large", limit = "20971520 B")),
        (ResponseBodyError::Interrupted, t!("notify.delivery.transport_failed")),
    ] {
        let baseline = RecordedTransport::with_observed_replies([Ok(ObservedHttpResponse {
            status: 200,
            body: Err(body_error),
            failure: None,
            throttling: Default::default(),
        })]);
        let observed = RecordedTransport::with_observed_replies([Ok(ObservedHttpResponse {
            status: 429,
            body: Err(body_error),
            failure: Some(throttled),
            throttling: Default::default(),
        })]);
        let baseline = deliver(AlertTransition::Triggered, &baseline).await.unwrap_err();
        let error = deliver(AlertTransition::Triggered, &observed).await.unwrap_err();
        assert_eq!(error.message, expected);
        assert_eq!(serde_json::to_value(&error).unwrap(), serde_json::to_value(&baseline).unwrap());
        assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(throttled)));
        assert_requests(&observed, &[(HttpMethod::Get, OPEN_ISSUES)]);
    }
}

#[tokio::test]
async fn github_forbidden_reports_throttling_only_with_rate_limit_facts() {
    use culprit_model::error::{FailureClass, HttpFailure};
    use culprit_notify::{HttpThrottling, ObservedHttpResponse};

    let injected = HttpFailure::Throttled { retry_after_seconds: Some(u32::MAX) };
    for (retry_after_seconds, exhausted_reset_seconds, observed_class, expected) in [
        (None, None, HttpFailure::Authentication, None),
        (Some(23), None, HttpFailure::Authentication, Some(23)),
        (None, Some(42), HttpFailure::Authentication, Some(42)),
        (Some(23), Some(42), HttpFailure::Authentication, Some(23)),
        (None, None, injected, None),
        (Some(u32::MAX), None, injected, Some(86_400)),
        (None, Some(u32::MAX), injected, Some(86_400)),
    ] {
        let response = ObservedHttpResponse {
            status: 403,
            body: Ok(b"private response".to_vec()),
            failure: Some(observed_class),
            throttling: HttpThrottling::new(retry_after_seconds, exhausted_reset_seconds),
        };
        let (failure, hint) = match expected {
            Some(seconds) => {
                (HttpFailure::Throttled { retry_after_seconds: Some(seconds) }, t!("notify.github.rate_limited_hint"))
            }
            None => (HttpFailure::Authentication, t!("notify.github.forbidden_hint")),
        };
        let replies = [
            reply(200, json!([])).map(Into::into),
            push_permission().map(Into::into),
            reply(404, Value::Null).map(Into::into),
            Ok(response.clone()),
        ];
        for (transport, message) in [
            (
                RecordedTransport::with_observed_replies([Ok(response)]),
                t!("notify.delivery.http_failed", sink = SINK_KIND, status = "403"),
            ),
            (
                RecordedTransport::with_observed_replies(replies),
                t!("notify.github.label_creation_failed", label = "culprit", status = "403"),
            ),
        ] {
            let error = deliver(AlertTransition::Triggered, &transport).await.unwrap_err();
            assert_eq!(error.message, message);
            assert_eq!(error.hint.as_deref(), Some(hint.as_str()));
            assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(failure)));
        }
    }
}

#[tokio::test]
async fn an_injected_forbidden_class_cannot_select_the_throttled_lookup_body_error() {
    use culprit_model::error::{FailureClass, HttpFailure};
    use culprit_notify::{ObservedHttpResponse, ResponseBodyError};

    let transport = RecordedTransport::with_observed_replies([Ok(ObservedHttpResponse {
        status: 403,
        body: Err(ResponseBodyError::Interrupted),
        failure: Some(HttpFailure::Throttled { retry_after_seconds: Some(u32::MAX) }),
        throttling: Default::default(),
    })]);
    let error = deliver(AlertTransition::Triggered, &transport).await.unwrap_err();
    assert_eq!(error.hint, Some(t!("notify.github.forbidden_hint")));
    assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(HttpFailure::Authentication)));
}
