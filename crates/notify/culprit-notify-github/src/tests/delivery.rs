use super::*;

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
    let cancellation = CollectionCancellation::default();
    let issue_list = || {
        let issues: Vec<_> = (1..=31)
            .map(|number| {
                let body = if number == 31 {
                    "<!-- culprit-alert:shop -->\r\nexisting".to_string()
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

async fn deliver(transition: AlertTransition, transport: &dyn NotificationTransport) -> Result<SinkDeliveryReceipt> {
    GitHubIssueSink::new()
        .deliver(
            &event("shop", transition, AlertSeverity::High),
            &config(),
            &user_credentials(),
            transport,
            &CollectionCancellation::default(),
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
    let cancellation = CollectionCancellation::default();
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
    let cancellation = CollectionCancellation::default();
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
    for transition in [AlertTransition::Triggered, AlertTransition::Resolved] {
        let issues: Vec<_> = (1..=100).map(|number| json!({"number":number,"body":null})).collect();
        let transport = RecordedTransport::with_replies([reply(200, json!(issues))]);
        let error = deliver(transition, &transport).await.unwrap_err();
        assert_eq!(error.message, t!("notify.github.lookup_limit", label = "culprit", limit = "100"));
        assert!(error.message.contains("100"));
        assert_requests(&transport, &[(HttpMethod::Get, OPEN_ISSUES)]);
    }
}

#[tokio::test]
async fn the_last_issue_in_a_full_response_is_still_discoverable() {
    let mut issues: Vec<_> = (1..100).map(|number| json!({"number":number,"body":null})).collect();
    issues.push(json!({"number":100,"body":"<!-- culprit-alert:shop -->"}));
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
            "number":42, "body":"<!-- culprit-alert:shop -->", "pull_request":{}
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
            assert!(hint.contains("rate limit") && hint.contains("permission"));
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
        cancellation: &CollectionCancellation,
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
            .dispatch_pending(
                &mut state,
                &routes,
                &Creds("ghs_installation".into()),
                &transport,
                &CollectionCancellation::default(),
            )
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
        assert_eq!(state.pending_deliveries[0].event.dedup_key, "shop");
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
    use culprit_core::error::{FailureClass, HttpFailure};
    use culprit_notify::ObservedHttpResponse;

    let throttled = HttpFailure::Throttled { retry_after_seconds: Some(23) };
    let rejected = RecordedTransport::with_observed_replies([Ok(ObservedHttpResponse {
        status: 429,
        body: Ok(b"private response".to_vec()),
        failure: Some(throttled),
    })]);
    let error = deliver(AlertTransition::Triggered, &rejected).await.unwrap_err();
    assert_eq!(error.code, culprit_core::ErrorCode::QueryFailed);
    assert_eq!(error.message, t!("notify.delivery.http_failed", sink = SINK_KIND, status = "429"));
    assert_eq!(error.hint, None);
    assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(throttled)));

    let forbidden = RecordedTransport::with_replies([
        reply(200, json!([])),
        push_permission(),
        reply(404, Value::Null),
        reply(403, json!("private response")),
    ]);
    let error = deliver(AlertTransition::Triggered, &forbidden).await.unwrap_err();
    assert_eq!(error.code, culprit_core::ErrorCode::QueryFailed);
    assert_eq!(error.message, t!("notify.github.label_creation_failed", label = "culprit", status = "403"));
    assert_eq!(error.hint.as_deref(), Some(t!("notify.github.forbidden_hint").as_str()));
    assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(HttpFailure::Authentication)));
}

#[tokio::test]
async fn throttled_issue_lookup_keeps_oversized_and_interrupted_body_errors_and_retry_delay() {
    use culprit_core::error::{FailureClass, HttpFailure};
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
        })]);
        let observed = RecordedTransport::with_observed_replies([Ok(ObservedHttpResponse {
            status: 429,
            body: Err(body_error),
            failure: Some(throttled),
        })]);
        let baseline = deliver(AlertTransition::Triggered, &baseline).await.unwrap_err();
        let error = deliver(AlertTransition::Triggered, &observed).await.unwrap_err();
        assert_eq!(error.message, expected);
        assert_eq!(serde_json::to_value(&error).unwrap(), serde_json::to_value(&baseline).unwrap());
        assert_eq!(error.diagnostic().unwrap().class, Some(FailureClass::Http(throttled)));
        assert_requests(&observed, &[(HttpMethod::Get, OPEN_ISSUES)]);
    }
}
