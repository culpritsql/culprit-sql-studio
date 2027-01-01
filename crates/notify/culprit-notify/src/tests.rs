use super::{
    AlertBatchInput, AlertCategory, AlertEvaluationPolicy, AlertEvaluator, AlertSeverity, AlertTransition,
    AlertedStatement, AvailabilityAlertInput, CaseStatement, DeduplicationState, DeduplicationStore,
    DurableFileDeduplicationStore, FindingAlertInput, HttpMethod, HttpThrottling, IncidentAlertInput,
    MAX_ALERT_RESPONSE_BYTES, MemoryDeduplicationStore, NotificationRoute, NotificationSink, NotificationTransport,
    Notifier, ObservedHttpResponse, OutboundHttpRequest, OutboundHttpResponse, PendingRouteDelivery, RecordedCall,
    RecordedTransport, RedactedAlertEvent, RegressionAlertInput, ResponseBodyError, SanitizedAlertEvent,
    SinkDeliveryReceipt, deterministic_dedup_key, resolve_secret_endpoint, store,
    test_support::StaticSecretCredentials,
};
use async_trait::async_trait;
use culprit_auth::CredentialResolver;
use culprit_model::{
    Error, ErrorCode, Result, Secret,
    derived_diagnosis::{AnsweredStatementKind as Kind, DerivedAttributionStatus},
    t,
};
use std::{collections::BTreeSet, sync::Arc};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn recorded_calls_are_independent_owned_snapshots() {
    let transport = RecordedTransport::default();
    let request = OutboundHttpRequest {
        method: HttpMethod::Post,
        url: "https://example.test/events".into(),
        headers: vec![("Content-Type", "application/json".into()), ("Authorization", "fixture".into())],
        body: Some(Secret::new(b"{}".to_vec())),
        max_response_bytes: 10,
    };
    transport.send_http(request, &CancellationToken::new()).await.unwrap();

    let mut snapshots: Vec<RecordedCall> = transport.calls();
    let mut first = snapshots.pop().unwrap();
    first.header_names.clear();
    let url = first.url;
    let body = first.body.unwrap();
    let (_, content_type) = first.non_secret_headers.pop().unwrap();
    let next = transport.calls().pop().unwrap();
    assert_eq!(next.method, HttpMethod::Post);
    assert_eq!(next.header_names, ["Content-Type", "Authorization"]);
    assert_eq!(next.non_secret_headers.len(), 1);
    assert_eq!(next.non_secret_headers[0].0, "Content-Type");
    assert!(url.expose_secret() == next.url.expose_secret() && url.expose_secret() == "https://example.test/events");
    assert!(body.expose_secret() == next.body.unwrap().expose_secret() && body.expose_secret() == b"{}");
    assert!(content_type.expose_secret() == next.non_secret_headers[0].1.expose_secret());
    assert!(content_type.expose_secret() == "application/json");
}

mod clocks;
mod dispatch;
mod incident_history;
mod lifecycle_validation;
mod limits;
mod moments;
mod resource_history;

fn fixture_evaluator() -> AlertEvaluator {
    AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap()
}

fn postgres_only() -> Arc<culprit_model::Roster> {
    Arc::new(culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap())
}

#[tokio::test]
async fn transports_requiring_a_complete_body_preserve_the_read_failure() {
    let transport = RecordedTransport::with_observed_replies([
        Ok(ObservedHttpResponse { status: 201, body: Ok(vec![0; 11]), failure: None, throttling: Default::default() }),
        Ok(ObservedHttpResponse {
            status: 202,
            body: Err(ResponseBodyError::Interrupted),
            failure: None,
            throttling: Default::default(),
        }),
    ]);
    for message in [t!("notify.delivery.response_too_large"), t!("notify.delivery.response_interrupted")] {
        let request = OutboundHttpRequest {
            method: HttpMethod::Post,
            url: "https://example.test/events".into(),
            headers: vec![],
            body: None,
            max_response_bytes: 10,
        };
        let error = transport.send_http(request, &CancellationToken::new()).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::Internal);
        assert_eq!(error.message, message);
    }
}

fn fake_credentials(profile: &str, secret: &str) -> StaticSecretCredentials {
    StaticSecretCredentials::single(profile, secret)
}

struct CustomSink;

#[async_trait]
impl NotificationSink for CustomSink {
    fn kind(&self) -> &'static str {
        "custom-test"
    }
    fn validate_config(&self, config: &serde_json::Value, credentials: &dyn CredentialResolver) -> Result<()> {
        let cred = config.get("credential").and_then(|v| v.as_str()).ok_or_else(|| Error::invalid("missing cred"))?;
        credentials.validate_password(cred)
    }
    async fn deliver(
        &self,
        event: &SanitizedAlertEvent,
        config: &serde_json::Value,
        credentials: &dyn CredentialResolver,
        transport: &dyn NotificationTransport,
        cancellation: &CancellationToken,
    ) -> Result<SinkDeliveryReceipt> {
        let cred = config.get("credential").and_then(|v| v.as_str()).unwrap();
        let secret = credentials.password(cred)?;
        let body = serde_json::to_vec(event).unwrap();
        let resp = transport
            .send_http(
                OutboundHttpRequest {
                    method: HttpMethod::Post,
                    url: "https://hooks.example.com/custom".into(),
                    headers: vec![(
                        "Authorization",
                        Secret::new(format!("Bearer {}", secret.password.expose_secret())),
                    )],
                    body: Some(Secret::new(body)),
                    max_response_bytes: MAX_ALERT_RESPONSE_BYTES,
                },
                cancellation,
            )
            .await?;
        Ok(SinkDeliveryReceipt {
            sink_kind: self.kind().into(),
            status_code: resp.status,
            external_id: Some("id-1".into()),
            warning: None,
        })
    }
}

fn sample_incident(revision: &str, lifecycle: &str, first_obs: &str, obs_until: &str) -> IncidentAlertInput {
    IncidentAlertInput {
        engine: culprit_model::EngineId::from_static("mssql"),
        target_id: "db:mssql:orders".into(),
        original_scope_id: "scope-1".into(),
        original_source: "mssql.activity".into(),
        episode_id: "ep-42".into(),
        controller_version: 1,
        revision: revision.into(),
        lifecycle: lifecycle.into(),
        first_recorded_observation: first_obs.into(),
        observed_until: obs_until.into(),
        connection_alias: "orders-prod".into(),
        database_name: Some("orders".into()),
        environment: Some("production".into()),
        title: "Blocking chain on dbo.Orders".into(),
        victim_summary: "12 sessions blocked waiting for KEY lock".into(),
        statement: Some(statement(Kind::Responsible, "UPDATE dbo.Orders SET Status = 'PAID' WHERE CustomerId = 99812")),
        developer_action: "Commit the open transaction promptly.".into(),
        verification: "Verify blocked sessions drop to zero.".into(),
        goes_on_in: None,
        goes_on_at: None,
        happened: None,
    }
}

#[test]
fn alert_batches_require_an_engine_on_each_database_observation() {
    let at = "2026-11-25T12:00:00Z";
    let batch = AlertBatchInput {
        evaluated_at: at.into(),
        incidents: vec![sample_incident("1", "active", at, at)],
        findings: vec![sample_finding("index", at)],
        regressions: vec![sample_regression(at)],
        availability: vec![sample_availability(at)],
        ..Default::default()
    };
    let saved = serde_json::to_value(batch).unwrap();
    serde_json::from_value::<AlertBatchInput>(saved.clone()).unwrap();
    for kind in ["incidents", "findings", "regressions"] {
        let mut missing = saved.clone();
        missing[kind][0].as_object_mut().unwrap().remove("engine");
        assert!(serde_json::from_value::<AlertBatchInput>(missing).is_err(), "{kind}");
    }
}

#[test]
fn incident_sql_is_withheld_without_an_admitted_owner() {
    let at = "2026-11-25T12:00:00Z";
    let roster = postgres_only();
    let evaluator = AlertEvaluator::new_in(AlertEvaluationPolicy::default(), Arc::clone(&roster)).unwrap();
    let mut state = DeduplicationState::default();
    let availability = evaluator
        .evaluate(
            &AlertBatchInput {
                evaluated_at: at.into(),
                availability: vec![sample_availability(at)],
                ..Default::default()
            },
            &mut state,
        )
        .unwrap();
    assert_eq!(availability.len(), 1);
    let kept = state.clone();
    let refuse = |batch: AlertBatchInput| {
        let mut next = kept.clone();
        let error = evaluator.evaluate(&batch, &mut next).expect_err("an unadmitted alert engine refuses the batch");
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(next, kept);
    };
    refuse(AlertBatchInput {
        evaluated_at: at.into(),
        incidents: vec![sample_incident("1", "active", at, at)],
        availability: vec![sample_availability(at)],
        ..Default::default()
    });
    refuse(AlertBatchInput {
        evaluated_at: at.into(),
        findings: vec![sample_finding("index", at)],
        ..Default::default()
    });
    refuse(AlertBatchInput { evaluated_at: at.into(), regressions: vec![sample_regression(at)], ..Default::default() });

    let incident = sample_incident("1", "active", at, at);
    let withheld = RedactedAlertEvent {
        dedup_key: incident.dedup_key(),
        category: AlertCategory::Incident,
        transition: AlertTransition::Triggered,
        severity: AlertSeverity::Critical,
        engine: Some(incident.engine.clone()),
        resource_alias: incident.connection_alias.clone(),
        database_name: incident.database_name.clone(),
        environment: incident.environment.clone(),
        headline: incident.title.clone(),
        summary: incident.victim_summary.clone(),
        statement: incident.statement.clone().map(AlertedStatement::Case),
        course: None,
        victim_summary: Some(incident.victim_summary.clone()),
        developer_action: Some(incident.developer_action.clone()),
        verification: Some(incident.verification.clone()),
        proximity_marks: Vec::new(),
        observed_at: incident.observed_until.clone(),
        deep_link: None,
    }
    .sanitized_in(&roster);
    assert!(withheld.statement.is_none());
}

#[test]
fn incident_deduplication_ignores_revision_updates_suppresses_backfill_and_emits_matching_resolution() {
    let evaluator = AlertEvaluator::new(AlertEvaluationPolicy {
        novelty_horizon_seconds: 900,
        min_consecutive_windows: 2,
        archive_viewer_origin: Some("https://archives.example.com".into()),
    })
    .unwrap();
    let mut state = DeduplicationState::default();

    // 1. Backfilled episode older than 900s novelty horizon is suppressed without paging.
    let mut backfill = sample_incident("1", "active", "2026-11-25T10:00:00Z", "2026-11-25T10:01:00Z");
    backfill.episode_id = "ep-old".into();
    let out = evaluator
        .evaluate(
            &AlertBatchInput {
                evaluated_at: "2026-11-25T12:00:00Z".into(),
                incidents: vec![backfill.clone()],
                ..Default::default()
            },
            &mut state,
        )
        .unwrap();
    assert!(out.is_empty());

    // 2. Fresh active episode triggers exactly once and redacts SQL literals.
    let first = evaluator
        .evaluate(
            &AlertBatchInput {
                evaluated_at: "2026-11-25T12:00:00Z".into(),
                incidents: vec![sample_incident("1", "active", "2026-11-25T11:58:00Z", "2026-11-25T11:59:00Z")],
                ..Default::default()
            },
            &mut state,
        )
        .unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].transition, AlertTransition::Triggered);
    let source = sample_incident("1", "active", "2026-11-25T11:58:00Z", "2026-11-25T11:59:00Z");
    assert_eq!(first[0].dedup_key, source.dedup_key());
    assert!(!sql(&first[0]).contains("99812"));
    assert!(!sql(&first[0]).contains("PAID"));
    assert_eq!(first[0].deep_link.as_deref(), Some("https://archives.example.com"));

    // 3. Revision 2 enrichment of the same episode does NOT re-alert.
    let second = evaluator
        .evaluate(
            &AlertBatchInput {
                evaluated_at: "2026-11-25T12:01:00Z".into(),
                incidents: vec![sample_incident("2", "active", "2026-11-25T11:58:00Z", "2026-11-25T12:00:30Z")],
                ..Default::default()
            },
            &mut state,
        )
        .unwrap();
    assert!(second.is_empty());

    // 4. Lifecycle transition to "resolved" emits Resolved with the exact same dedup_key.
    let resolved = evaluator
        .evaluate(
            &AlertBatchInput {
                evaluated_at: "2026-11-25T12:05:00Z".into(),
                incidents: vec![sample_incident("3", "resolved", "2026-11-25T11:58:00Z", "2026-11-25T12:04:30Z")],
                ..Default::default()
            },
            &mut state,
        )
        .unwrap();
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].transition, AlertTransition::Resolved);
    assert_eq!(resolved[0].dedup_key, first[0].dedup_key);
}

fn sample_finding(title: &str, until: &str) -> FindingAlertInput {
    FindingAlertInput {
        engine: culprit_model::EngineId::from_static("mssql"),
        resource_id: "res-1".into(),
        finding_id: "missing-index:dbo.Orders(CustomerId)".into(),
        check_id: "missing-index".into(),
        severity: "high".into(),
        actionability: "needs-attention".into(),
        inactive: false,
        observed_from: "2026-11-25T11:00:00Z".into(),
        observed_until: until.into(),
        connection_alias: "orders-prod".into(),
        database_name: Some("orders".into()),
        environment: Some("production".into()),
        title: title.into(),
        summary: "44% of database time spent scanning dbo.Orders.".into(),
        statement: Some(statement(Kind::Supported, "SELECT * FROM dbo.Orders WHERE CustomerId = 42")),
        developer_action: Some("CREATE INDEX ix_orders_customer ON dbo.Orders (CustomerId) WITH (ONLINE = ON);".into()),
        verification: Some("Re-scan after index build.".into()),
    }
}

fn sample_regression(until: &str) -> RegressionAlertInput {
    RegressionAlertInput {
        engine: culprit_model::EngineId::from_static("mssql"),
        resource_id: "res-1".into(),
        regression_id: "query-regression:q99".into(),
        observed_until: until.into(),
        connection_alias: "orders-prod".into(),
        database_name: Some("orders".into()),
        environment: Some("production".into()),
        title: "Query q99 slowed 4.1x after plan switch".into(),
        summary: "Mean duration rose from 8ms to 33ms.".into(),
        query_sql: Some("SELECT OrderId FROM dbo.Orders WHERE TenantId = 'acme'".into()),
        developer_action: Some("Inspect compiled parameter values.".into()),
        verification: Some("Compare plan 68 vs plan 69.".into()),
        proximity_marks: vec!["deploy v2.14.0 (2026-11-25T11:50:00Z)".into()],
    }
}

fn sample_availability(stamp: &str) -> AvailabilityAlertInput {
    AvailabilityAlertInput {
        resource_id: "res-2".into(),
        connection_alias: "billing-prod".into(),
        database_name: Some("billing".into()),
        environment: Some("production".into()),
        state: "stale".into(),
        input_read_complete: false,
        context_issues: vec!["collector-lag".into()],
        observed_at: stamp.into(),
    }
}

fn stage_routed_batch(batch: AlertBatchInput) -> DeduplicationState {
    let evaluator =
        AlertEvaluator::new(AlertEvaluationPolicy { min_consecutive_windows: 1, ..Default::default() }).unwrap();
    let route = NotificationRoute {
        name: "ops".into(),
        sink: "custom-test".into(),
        categories: [AlertCategory::Incident, AlertCategory::HighFinding, AlertCategory::EvidenceAvailability].into(),
        min_severity: AlertSeverity::Warning,
        send_resolutions: true,
        settings: serde_json::Value::Null,
    };
    evaluator
        .evaluate_for_routes(batch.validate_history_keys().unwrap(), Default::default(), &Notifier::new(), &[route])
        .unwrap()
        .1
}

#[test]
fn an_invalid_history_identity_rejects_the_whole_batch_before_recording_an_observation() {
    let stamp = "2026-11-25T12:00:00Z";
    let evaluator = AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap();
    let incident = sample_incident("1", "active", stamp, stamp);
    let base = AlertBatchInput { evaluated_at: stamp.into(), incidents: vec![incident.clone()], ..Default::default() };
    let mut invalid_incident = incident;
    invalid_incident.episode_id.push('\t');
    let mut invalid_finding = sample_finding("Slow orders", stamp);
    invalid_finding.finding_id.clear();
    let mut invalid_regression = sample_regression(stamp);
    invalid_regression.resource_id.push('\n');
    let mut invalid_availability = sample_availability(stamp);
    invalid_availability.resource_id.clear();
    for batch in [
        AlertBatchInput { incidents: vec![base.incidents[0].clone(), invalid_incident], ..base.clone() },
        AlertBatchInput { findings: vec![invalid_finding], ..base.clone() },
        AlertBatchInput { regressions: vec![invalid_regression], ..base.clone() },
        AlertBatchInput { availability: vec![invalid_availability], ..base.clone() },
        AlertBatchInput { assessed_finding_resources: BTreeSet::from(["bad\tresource".into()]), ..base },
    ] {
        let mut state = DeduplicationState::default();
        let error = evaluator.evaluate(&batch, &mut state).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(state, DeduplicationState::default());
    }
}

#[test]
fn finding_hysteresis_and_separate_availability_routing_stay_independent() {
    let evaluator = AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap();
    let mut state = DeduplicationState::default();

    let title = "Missing index on shop's orders\nCustomerId";

    // Window 1: recorded, below min_consecutive_windows=2.
    let w1 = evaluator
        .evaluate(
            &AlertBatchInput {
                evaluated_at: "2026-11-25T12:00:00Z".into(),
                findings: vec![sample_finding(title, "2026-11-25T11:59:00Z")],
                availability: vec![sample_availability("2026-11-25T12:00:00Z")],
                ..Default::default()
            },
            &mut state,
        )
        .unwrap();
    assert_eq!(w1.len(), 1);
    assert_eq!(w1[0].category, AlertCategory::EvidenceAvailability);
    assert_eq!(w1[0].transition, AlertTransition::AvailabilityDegraded);
    assert_eq!(w1[0].dedup_key, deterministic_dedup_key(AlertCategory::EvidenceAvailability, &["res-2"]));

    // Window 2: consecutive window triggers high finding alert.
    let w2 = evaluator
        .evaluate(
            &AlertBatchInput {
                evaluated_at: "2026-11-25T12:05:00Z".into(),
                findings: vec![sample_finding(title, "2026-11-25T12:04:00Z")],
                ..Default::default()
            },
            &mut state,
        )
        .unwrap();
    assert_eq!(w2.len(), 1);
    assert_eq!(w2[0].category, AlertCategory::HighFinding);
    assert_eq!(w2[0].transition, AlertTransition::Triggered);
    assert_eq!(
        w2[0].dedup_key,
        deterministic_dedup_key(AlertCategory::HighFinding, &["res-1", "missing-index:dbo.Orders(CustomerId)"])
    );

    // Complete evaluation of res-1 without the finding resolves it.
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).unwrap();
    store.save(&state).unwrap();
    drop(store);
    let store = DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).unwrap();
    let mut loaded = store.load().unwrap();
    assert!(!loaded.requires_replacement);
    assert_eq!(loaded.state.findings["res-1"]["missing-index:dbo.Orders(CustomerId)"].headline, title);
    let cleared = AlertBatchInput {
        evaluated_at: "2026-11-25T12:10:00Z".into(),
        assessed_finding_resources: BTreeSet::from(["res-1".to_string()]),
        ..Default::default()
    };
    let w3 = evaluator.evaluate(&cleared, &mut state).unwrap();
    let after_restart = evaluator.evaluate(&cleared, &mut loaded.state).unwrap();
    let expected_title = "High-severity finding";
    assert!(!serde_json::to_string(&w2).unwrap().contains("Missing index on shop"));
    assert_eq!(w2[0].headline, expected_title);
    assert_eq!(w3[0].headline, expected_title);
    assert_eq!(after_restart, w3);
    assert_eq!(w3.len(), 1);
    assert_eq!(w3[0].category, AlertCategory::HighFinding);
    assert_eq!(w3[0].transition, AlertTransition::Resolved);
    assert_eq!(w3[0].dedup_key, w2[0].dedup_key);
}

#[tokio::test]
async fn pluggable_notifier_validates_offline_routes_by_category_and_persists_durable_dedup_journal() {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).unwrap();
    assert!(
        DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).is_err(),
        "exclusive lock prevents dual writers"
    );

    let creds = fake_credentials("custom_token", "super-secret-value");
    let notifier = Notifier::new().with_sink(Arc::new(CustomSink));
    let routes = vec![
        NotificationRoute {
            name: "db_oncall".into(),
            sink: "custom-test".into(),
            categories: BTreeSet::from([AlertCategory::Incident, AlertCategory::Regression]),
            min_severity: AlertSeverity::High,
            send_resolutions: true,
            settings: serde_json::json!({ "credential": "custom_token" }),
        },
        NotificationRoute {
            name: "collector_ops".into(),
            sink: "custom-test".into(),
            categories: BTreeSet::from([AlertCategory::EvidenceAvailability]),
            min_severity: AlertSeverity::Warning,
            send_resolutions: true,
            settings: serde_json::json!({ "credential": "custom_token" }),
        },
    ];
    notifier.validate_routes(&routes, &creds).unwrap();

    let evaluator = AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap();
    let mut state = store.load().unwrap().state;
    let events = evaluator
        .evaluate(
            &AlertBatchInput {
                evaluated_at: "2026-11-25T12:00:00Z".into(),
                regressions: vec![sample_regression("2026-11-25T11:59:00Z")],
                ..Default::default()
            },
            &mut state,
        )
        .unwrap();
    store.save(&state).unwrap();
    assert_eq!(store.load().unwrap().state, state);

    assert_eq!(
        events[0].dedup_key,
        deterministic_dedup_key(AlertCategory::Regression, &["res-1", "query-regression:q99"])
    );
    let transport = RecordedTransport::default();
    let outcomes = notifier.dispatch(&events, &routes, &creds, &transport, &CancellationToken::new()).await.unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].route, "db_oncall");
    let calls = transport.calls();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].non_secret_headers.is_empty(), "Authorization header is never logged in non-secret headers");
}

#[test]
fn secret_endpoint_resolution_enforces_https_origin_pinning_and_rejects_host_redirects() {
    assert_eq!(
        resolve_secret_endpoint("https://hooks.slack.com", &"/services/T1/B2/XYZ".into()).unwrap().expose_secret(),
        "https://hooks.slack.com/services/T1/B2/XYZ"
    );
    assert_eq!(
        resolve_secret_endpoint("https://hooks.slack.com", &"https://hooks.slack.com/services/T1/B2/XYZ".into())
            .unwrap()
            .expose_secret(),
        "https://hooks.slack.com/services/T1/B2/XYZ"
    );
    assert!(resolve_secret_endpoint("http://hooks.slack.com", &"/services/T1".into()).is_err());
    assert!(
        resolve_secret_endpoint("https://hooks.slack.com", &"https://evil.example.com/services/T1".into()).is_err()
    );
    assert!(resolve_secret_endpoint("https://hooks.slack.com", &"//evil.example.com/services/T1".into()).is_err());
    assert!(resolve_secret_endpoint("https://hooks.slack.com", &"/services/../admin".into()).is_err());
}

#[test]
fn a_pending_delivery_waits_for_its_unavailable_engine_without_replacing_the_journal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("notify-dedup.json");
    let stamp = "2026-11-25T12:00:00Z";
    let state = stage_routed_batch(AlertBatchInput {
        evaluated_at: stamp.into(),
        incidents: vec![sample_incident("1", "active", stamp, stamp)],
        ..Default::default()
    });
    assert_eq!(state.pending_deliveries.len(), 1);
    let full = fixture_evaluator();
    DurableFileDeduplicationStore::open(dir.path(), &full).unwrap().save(&state).unwrap();
    let original = std::fs::read(&path).unwrap();

    let limited = AlertEvaluator::new_in(Default::default(), postgres_only()).unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &limited).unwrap();
    for result in [store.load(), DurableFileDeduplicationStore::read_snapshot(dir.path(), &limited)] {
        let Err(error) = result else { panic!("an unavailable owner must block replay") };
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(error.hint, Some(t!("notify.store.preserved")));
    }
    assert_eq!(std::fs::read(&path).unwrap(), original);
    let restored = DurableFileDeduplicationStore::read_snapshot(dir.path(), &full).unwrap();
    assert!(!restored.requires_replacement);
    assert_eq!(restored.state, state);
}

#[test]
fn an_unversioned_or_invalid_journal_is_replaced_as_a_whole() {
    use serde_json::{Value, json};

    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).unwrap();
    let path = dir.path().join("notify-dedup.json");
    let empty = DeduplicationState::default();
    store.save(&empty).unwrap();
    let empty_journal = std::fs::read(&path).unwrap();
    let saved: Value = serde_json::from_slice(&empty_journal).unwrap();
    assert_eq!(saved["format"], "culprit.notify.v7");
    assert_eq!(saved["state"]["assessed_until"], json!({}));
    assert!(!store.load().unwrap().requires_replacement);
    let stamp = "2026-11-25T12:00:00Z";
    let mut state = store.load().unwrap().state;
    let mut finding = sample_finding("Slow orders", stamp);
    finding.finding_id = "slow-query:shop|orders".into();
    let batch = AlertBatchInput {
        evaluated_at: stamp.into(),
        incidents: vec![sample_incident("1", "active", stamp, stamp)],
        findings: vec![finding],
        regressions: vec![sample_regression(stamp)],
        availability: vec![sample_availability(stamp)],
        ..Default::default()
    };
    let event = AlertEvaluator::new(AlertEvaluationPolicy::default())
        .unwrap()
        .evaluate(&batch, &mut state)
        .unwrap()
        .into_iter()
        .find(|event| event.category == AlertCategory::Incident)
        .unwrap();
    state.pending_deliveries.push(PendingRouteDelivery {
        opening_ended: false,
        route: "ops".into(),
        queued_at: stamp.into(),
        event,
    });
    store.save(&state).unwrap();
    let reloaded = store.load().unwrap();
    assert!(!reloaded.requires_replacement);
    assert_eq!(reloaded.state, state);
    assert!(reloaded.state.findings["res-1"].contains_key("slow-query:shop|orders"));
    let current: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(current["format"], "culprit.notify.v7");
    assert!(current["state"]["pending_deliveries"][0].get("opening_ended").is_none());
    let mut invalid_writer_state = state.clone();
    invalid_writer_state.episodes.values_mut().next().unwrap().updated_at = "yesterday".into();
    assert!(store.save(&invalid_writer_state).is_err());
    let mut invalid_writer_state = state.clone();
    invalid_writer_state.availability.get_mut("res-2").unwrap().updated_at.clear();
    assert!(store.save(&invalid_writer_state).is_err());
    let mut invalid_writer_state = state.clone();
    invalid_writer_state.findings.get_mut("res-1").unwrap().values_mut().next().unwrap().consecutive_windows = 0;
    assert!(store.save(&invalid_writer_state).is_err());
    let mut invalid_writer_state = state.clone();
    invalid_writer_state.availability.insert("bad\tresource".into(), state.availability["res-2"].clone());
    assert!(store.save(&invalid_writer_state).is_err());
    let mut invalid_writer_state = state.clone();
    let pending = &mut invalid_writer_state.pending_deliveries[0];
    let mut event: RedactedAlertEvent = serde_json::from_value(serde_json::to_value(&pending.event).unwrap()).unwrap();
    event.observed_at = "private text".into();
    pending.event = event.sanitized_in(&culprit_portable_roster::builtin_roster());
    assert!(pending.event.observed_at.is_empty());
    assert!(store.save(&invalid_writer_state).is_err());
    assert_eq!(store.load().unwrap().state, state);
    // The unversioned writer stored its history and pending deliveries directly in the root object.
    let old = json!({
        "episodes": {}, "findings": {}, "regressions": { "shop|q1": stamp }, "availability": {},
        "pending_deliveries": [{
            "route": "ops", "queued_at": stamp,
            "event": { "dedup_key": "old-key", "category": "regression", "transition": "triggered",
                "severity": "high", "resource_alias": "shop", "headline": "old alert", "summary": "old summary",
                "observed_at": stamp }
        }]
    });
    let mut invalid = vec![serde_json::to_vec(&old).unwrap(), b"{".to_vec()];
    // Ended-opening provenance is meaningful only on a trigger for history that can resolve.
    for (category, transition) in [
        ("regression", "triggered"),
        ("incident", "resolved"),
        ("evidence-availability", "availability-recovered"),
        ("evidence-availability", "triggered"),
    ] {
        let mut bad = state.clone();
        let item = &mut bad.pending_deliveries[0];
        let mut raw = serde_json::to_value(&item.event).unwrap();
        raw["category"] = json!(category);
        raw["transition"] = json!(transition);
        item.event = serde_json::from_value::<RedactedAlertEvent>(raw)
            .unwrap()
            .sanitized_in(&culprit_portable_roster::builtin_roster());
        item.opening_ended = true;
        assert!(store.save(&bad).is_err());
        assert_eq!(store.load().unwrap().state, state);
        invalid.push(serde_json::to_vec(&json!({"format":current["format"],"state":bad})).unwrap());
    }
    let mut mixed = current.clone();
    mixed["state"]["pending_deliveries"]
        .as_array_mut()
        .unwrap()
        .push(current["state"]["pending_deliveries"][0].clone());
    mixed["state"]["pending_deliveries"][1]["route"] = json!("fallback-ops");
    std::fs::write(&path, serde_json::to_vec(&mixed).unwrap()).unwrap();
    let valid_pair = store.load().unwrap();
    assert!(!valid_pair.requires_replacement);
    assert_eq!(valid_pair.state.pending_deliveries.len(), 2);
    for (pointer, value) in [
        ("/state/pending_deliveries/1/route", json!("bad route")),
        ("/state/pending_deliveries/1/route", json!("x".repeat(129))),
        ("/state/pending_deliveries/1/queued_at", json!("2026-11-25\n12:00:00Z")),
        ("/state/pending_deliveries/1/queued_at", json!("yesterday")),
        ("/state/pending_deliveries/1/queued_at", json!("2026-11-25T12:00:00−01:00")),
        ("/state/pending_deliveries/1/queued_at", json!(format!("2026-11-25T12:00:00.{}Z", "0".repeat(45)))),
        ("/format", json!("culprit.notify.v5")),
        ("/format", json!("culprit.notify.v8")),
        ("/state/episodes/0/0/target_id", json!("bad\nresource")),
        ("/state/episodes/0/0/episode_id", json!("bad\tscope")),
        ("/state/episodes/0/1/first_observed_at", json!("yesterday")),
        ("/state/episodes/0/1/updated_at", json!("bad\tstamp")),
        ("/state/episodes/0/1/updated_at", json!("")),
        ("/state/findings/res-1/slow-query:shop|orders/engine", Value::Null),
        ("/state/findings/res-1/slow-query:shop|orders/engine", json!("")),
        ("/state/findings/res-1/slow-query:shop|orders/last_window_until", json!("")),
        ("/state/findings/res-1/slow-query:shop|orders/consecutive_windows", json!(0)),
        ("/state/availability/res-2/updated_at", json!("bad\tstamp")),
        ("/state/availability/res-2/updated_at", json!("yesterday")),
        ("/state/pending_deliveries/0/event/headline", json!("line\nbreak")),
        ("/state/pending_deliveries/0/event/summary", json!("x".repeat(1025))),
        ("/state/pending_deliveries/0/event/engine", Value::Null),
        ("/state/pending_deliveries/0/event/observed_at", json!("")),
        ("/state/pending_deliveries/0/event/deep_link", json!("http://example.org")),
        ("/state/pending_deliveries/0/event/proximity_marks", json!(vec!["mark"; 9])),
    ] {
        let mut bad = mixed.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        invalid.push(serde_json::to_vec(&bad).unwrap());
    }
    for pointer in ["", "/state", "/state/pending_deliveries/0", "/state/pending_deliveries/0/event"] {
        let mut bad = current.clone();
        bad.pointer_mut(pointer).unwrap()["unknown"] = json!(true);
        invalid.push(serde_json::to_vec(&bad).unwrap());
    }
    for key in ["", "bad\tresource"] {
        let mut bad = current.clone();
        bad["state"]["availability"][key] = current["state"]["availability"]["res-2"].clone();
        invalid.push(serde_json::to_vec(&bad).unwrap());
    }
    for (resource, id) in resource_history::INVALID_PAIRS {
        let mut bad_findings = state.clone();
        let finding = state.findings["res-1"]["slow-query:shop|orders"].clone();
        bad_findings.findings.entry(resource.into()).or_default().insert(id.into(), finding);
        let mut bad_regressions = state.clone();
        bad_regressions.regressions.entry(resource.into()).or_default().insert(id.into(), stamp.into());
        for bad in [bad_findings, bad_regressions] {
            assert!(store.save(&bad).is_err());
            assert_eq!(store.load().unwrap().state, valid_pair.state);
            invalid.push(serde_json::to_vec(&json!({"format": current["format"], "state": bad})).unwrap());
        }
    }
    let mut duplicate = current.clone();
    duplicate["state"]["episodes"].as_array_mut().unwrap().push(current["state"]["episodes"][0].clone());
    invalid.push(serde_json::to_vec(&duplicate).unwrap());
    for record in ["/state/episodes/0/1", "/state/availability/res-2"] {
        let mut forged = current.clone();
        forged.pointer_mut(record).unwrap()["dedup_key"] = json!("another-key");
        invalid.push(serde_json::to_vec(&forged).unwrap());
    }
    let mut too_many = current.clone();
    too_many["state"]["regressions"]["shop"] = (0..store::MAX_TRACKED_KEYS)
        .map(|index| (format!("q{index}"), json!(stamp)))
        .collect::<serde_json::Map<_, _>>()
        .into();
    invalid.push(serde_json::to_vec(&too_many).unwrap());
    for required in ["moments", "troubles", "assessed_until", "regressions"] {
        let mut incomplete = current.clone();
        incomplete["state"].as_object_mut().unwrap().remove(required);
        invalid.push(serde_json::to_vec(&incomplete).unwrap());
    }
    for bytes in invalid {
        std::fs::write(&path, &bytes).unwrap();
        let loaded = store.load().unwrap();
        assert!(loaded.requires_replacement);
        assert_eq!(loaded.state, empty);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        store.commit_update(&loaded.state, true, |_| Ok(true)).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), empty_journal);
    }
}

#[tokio::test]
async fn enqueue_refuses_an_invalid_queue_time_before_changing_a_pending_delivery() {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).unwrap();
    let mut state = store.load().unwrap().state;
    let max_stamp = format!("2026-11-25T12:00:00.{}Z", "0".repeat(43));
    let long_stamp = format!("2026-11-25T12:00:00.{}Z", "0".repeat(44));
    let batch = AlertBatchInput {
        evaluated_at: max_stamp.clone(),
        incidents: vec![sample_incident("1", "active", &max_stamp, &max_stamp)],
        ..Default::default()
    };
    let events = AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap().evaluate(&batch, &mut state).unwrap();
    assert_eq!(events.len(), 1);
    let notifier = Notifier::new().with_sink(Arc::new(CustomSink));
    let route = NotificationRoute {
        name: "ops".into(),
        sink: "custom-test".into(),
        categories: BTreeSet::from([AlertCategory::Incident]),
        min_severity: AlertSeverity::High,
        send_resolutions: true,
        settings: serde_json::json!({ "credential": "test_token" }),
    };
    let routes = std::slice::from_ref(&route);
    notifier.enqueue_events(&events, routes, &max_stamp, &mut state).unwrap();
    assert_eq!(state.pending_deliveries[0].queued_at, max_stamp);
    let before = state.clone();
    let other_route = [NotificationRoute { name: "new-ops".into(), ..route.clone() }];
    for rejected in [long_stamp.as_str(), "2026-11-25T12:00:00−01:00"] {
        let error = notifier.enqueue_events(&events, &other_route, rejected, &mut state).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(state, before);
    }
    store.save(&state).unwrap();
    drop(store);
    let store = DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).unwrap();
    let mut loaded = store.load().unwrap();
    assert!(!loaded.requires_replacement);
    assert_eq!(loaded.state, before);
    let delivery = notifier
        .dispatch_pending(
            &mut loaded.state,
            routes,
            &fake_credentials("test_token", "test-value"),
            &RecordedTransport::default(),
            &CancellationToken::new(),
        )
        .await;
    assert!(delivery.failures.is_empty());
    assert_eq!(delivery.deliveries.len(), 1);
    assert_eq!(delivery.deliveries[0].route, "ops");
}

#[test]
fn failed_replacement_preserves_the_journal_without_a_discard_notice() {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).unwrap();
    let path = dir.path().join("notify-dedup.json");
    let old = b"{}";
    std::fs::write(&path, old).unwrap();
    let candidate = store.load().unwrap();
    assert!(candidate.requires_replacement);
    let error = store
        .commit_using(
            &candidate.state,
            true,
            |_| Ok(true),
            |destination, replacement| {
                assert_eq!(destination, path);
                assert!(!replacement.is_empty());
                Err(std::io::ErrorKind::PermissionDenied.into())
            },
        )
        .unwrap_err();
    assert_eq!(error.message, t!("notify.store.failed"));
    assert_eq!(error.hint, Some(t!("notify.store.preserved")));
    assert_eq!(std::fs::read(path).unwrap(), old);
}

#[test]
fn a_journal_write_never_unlinks_a_preexisting_legacy_temp_name() {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).unwrap();
    let unrelated = dir.path().join(".notify-dedup.json.new");
    std::fs::write(&unrelated, b"other owner").unwrap();
    store.save(&DeduplicationState::default()).unwrap();
    assert_eq!(std::fs::read(unrelated).unwrap(), b"other owner");
    assert!(!store.load().unwrap().requires_replacement);
}

#[test]
fn the_operator_can_observe_the_old_bytes_at_the_discard_decision() {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).unwrap();
    let path = dir.path().join("notify-dedup.json");
    std::fs::write(&path, b"{}").unwrap();
    let candidate = store.load().unwrap();
    assert!(candidate.requires_replacement);
    let error =
        store.commit_update(&candidate.state, true, |_| Err(std::io::ErrorKind::BrokenPipe.into())).unwrap_err();
    assert_eq!(error.hint, Some(t!("notify.store.preserved")));
    assert_eq!(std::fs::read(&path).unwrap(), b"{}");
    let notice = store
        .commit_update(&candidate.state, true, |message| {
            assert_eq!(message, t!("notify.store.discarded"));
            assert_eq!(std::fs::read(&path).unwrap(), b"{}");
            Ok(true)
        })
        .unwrap();
    assert_eq!(notice, Some(t!("notify.store.discarded")));
    assert!(!store.load().unwrap().requires_replacement);
}

#[cfg(unix)]
#[test]
fn directory_sync_failure_after_replacement_reports_the_discard_once() {
    use std::{fs, os::unix::fs::PermissionsExt};

    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).unwrap();
    let path = dir.path().join("notify-dedup.json");
    fs::write(&path, b"{}").unwrap();
    let permissions = fs::metadata(dir.path()).unwrap().permissions();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o300)).unwrap();
    // A privileged process can still read this directory and complete the sync.
    let can_read_directory = fs::File::open(dir.path()).is_ok();
    let candidate = store.load().unwrap();
    assert!(candidate.requires_replacement);
    let result = store.commit_update(&candidate.state, true, |_| Ok(true));
    fs::set_permissions(dir.path(), permissions).unwrap();
    if can_read_directory {
        result.unwrap();
    } else {
        let error = result.expect_err("directory sync should fail after rename");
        assert_eq!(error.message, t!("notify.store.failed"));
        assert_eq!(error.hint, Some(t!("notify.store.discarded")));
    }
    assert_ne!(fs::read(path).unwrap(), b"{}");
    let loaded = store.load().unwrap();
    assert!(!loaded.requires_replacement);
    assert_eq!(loaded.state, DeduplicationState::default());
}

#[tokio::test]
async fn retry_after_restart_delivers_the_exact_evaluated_text() {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).unwrap();
    let stamp = "2026-11-25T12:00:00Z";
    let mut incident = sample_incident("1", "active", stamp, "2026-11-25T13:00:00+01:00");
    incident.title = r#"shop's "orders" in \archive"#.into();
    incident.title.push_str("\norders");
    let batch = AlertBatchInput { evaluated_at: stamp.into(), incidents: vec![incident], ..Default::default() };
    let mut state = store.load().unwrap().state;
    let events = AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap().evaluate(&batch, &mut state).unwrap();
    let [event] = events.as_slice() else { panic!("expected one incident") };
    assert_eq!(event.headline, "Database incident");
    assert!(!serde_json::to_string(event).unwrap().contains("archive"));
    let expected = serde_json::to_value(event).unwrap();
    let routes = [NotificationRoute {
        name: "ops".into(),
        sink: "custom-test".into(),
        categories: BTreeSet::from([AlertCategory::Incident]),
        min_severity: AlertSeverity::High,
        send_resolutions: true,
        settings: serde_json::json!({ "credential": "test_token" }),
    }];
    let notifier = Notifier::new().with_sink(Arc::new(CustomSink));
    let creds = fake_credentials("test_token", "test-value");
    let transport = RecordedTransport::with_replies([Err(Error::new(ErrorCode::ConnectionFailed, "offline"))]);
    let cancellation = CancellationToken::new();
    notifier.enqueue_events(&events, &routes, stamp, &mut state).unwrap();
    let failed = notifier.dispatch_pending(&mut state, &routes, &creds, &transport, &cancellation).await;
    assert_eq!(failed.failures.len(), 1);
    assert!(failed.deliveries.is_empty());
    store.save(&state).unwrap();
    drop(store);

    let store = DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).unwrap();
    let mut recovered = store.load().unwrap().state;
    let tracked = recovered.episodes.values().next().unwrap();
    assert_eq!(tracked.updated_at, stamp);
    assert!(tracked.headline.ends_with("\norders"));
    assert_eq!(recovered, state);
    let retried = notifier.dispatch_pending(&mut recovered, &routes, &creds, &transport, &cancellation).await;
    assert!(retried.failures.is_empty());
    assert_eq!(retried.deliveries.len(), 1);
    assert!(recovered.pending_deliveries.is_empty());
    let calls = transport.calls();
    assert_eq!(calls.len(), 2);
    let payload = |index: usize| {
        serde_json::from_slice::<serde_json::Value>(calls[index].body.as_ref().unwrap().expose_secret()).unwrap()
    };
    assert_eq!(payload(0)["headline"], payload(1)["headline"]);
    assert_eq!(payload(1)["headline"], event.headline);
    assert_eq!(payload(0), expected);
    assert!(calls[0].body.as_ref().unwrap().expose_secret() == calls[1].body.as_ref().unwrap().expose_secret());
}

#[tokio::test]
async fn failing_route_does_not_starve_later_routes_or_duplicate_succeeded_routes_on_retry() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct FlakySink {
        kind_name: &'static str,
        fail: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl NotificationSink for FlakySink {
        fn kind(&self) -> &'static str {
            self.kind_name
        }
        fn validate_config(&self, _config: &serde_json::Value, _credentials: &dyn CredentialResolver) -> Result<()> {
            Ok(())
        }
        async fn deliver(
            &self,
            _event: &SanitizedAlertEvent,
            _config: &serde_json::Value,
            _credentials: &dyn CredentialResolver,
            _transport: &dyn NotificationTransport,
            _cancellation: &CancellationToken,
        ) -> Result<SinkDeliveryReceipt> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                return Err(Error::new(ErrorCode::ConnectionFailed, "webhook down"));
            }
            Ok(SinkDeliveryReceipt {
                sink_kind: self.kind_name.into(),
                status_code: 200,
                external_id: None,
                warning: None,
            })
        }
    }

    let slack_calls = Arc::new(AtomicUsize::new(0));
    let webhook_calls = Arc::new(AtomicUsize::new(0));
    let pagerduty_calls = Arc::new(AtomicUsize::new(0));
    let webhook_fail = Arc::new(AtomicBool::new(true));

    let notifier = Notifier::new()
        .with_sink(Arc::new(FlakySink {
            kind_name: "slack-test",
            fail: Arc::new(AtomicBool::new(false)),
            calls: slack_calls.clone(),
        }))
        .with_sink(Arc::new(FlakySink {
            kind_name: "webhook-test",
            fail: webhook_fail.clone(),
            calls: webhook_calls.clone(),
        }))
        .with_sink(Arc::new(FlakySink {
            kind_name: "pagerduty-test",
            fail: Arc::new(AtomicBool::new(false)),
            calls: pagerduty_calls.clone(),
        }));

    let routes = vec![
        NotificationRoute {
            name: "first_slack".into(),
            sink: "slack-test".into(),
            categories: BTreeSet::from([AlertCategory::Incident]),
            min_severity: AlertSeverity::High,
            send_resolutions: true,
            settings: serde_json::json!({}),
        },
        NotificationRoute {
            name: "middle_webhook".into(),
            sink: "webhook-test".into(),
            categories: BTreeSet::from([AlertCategory::Incident]),
            min_severity: AlertSeverity::High,
            send_resolutions: true,
            settings: serde_json::json!({}),
        },
        NotificationRoute {
            name: "last_pagerduty".into(),
            sink: "pagerduty-test".into(),
            categories: BTreeSet::from([AlertCategory::Incident]),
            min_severity: AlertSeverity::High,
            send_resolutions: true,
            settings: serde_json::json!({}),
        },
    ];

    let store = MemoryDeduplicationStore::new();
    let evaluator = AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap();
    let batch = AlertBatchInput {
        evaluated_at: "2026-11-25T12:00:00Z".into(),
        incidents: vec![sample_incident("1", "active", "2026-11-25T11:58:00Z", "2026-11-25T11:59:00Z")],
        ..Default::default()
    };

    // Attempt 1: middle_webhook fails, but both first_slack and last_pagerduty still deliver and are recorded.
    let mut state = store.load().unwrap().state;
    let events = evaluator.evaluate(&batch, &mut state).unwrap();
    assert_eq!(events.len(), 1);
    notifier.enqueue_events(&events, &routes, &batch.evaluated_at, &mut state).unwrap();
    let first_pass = notifier
        .dispatch_pending(
            &mut state,
            &routes,
            &StaticSecretCredentials::default(),
            &RecordedTransport::default(),
            &CancellationToken::new(),
        )
        .await;
    store.save(&state).unwrap();

    assert_eq!(first_pass.deliveries.len(), 2);
    assert_eq!(first_pass.failures.len(), 1);
    assert_eq!(first_pass.failures[0].0, "middle_webhook");
    assert_eq!(slack_calls.load(Ordering::SeqCst), 1);
    assert_eq!(webhook_calls.load(Ordering::SeqCst), 1);
    assert_eq!(pagerduty_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.pending_deliveries.len(), 1);
    assert_eq!(state.pending_deliveries[0].route, "middle_webhook");

    // Attempt 2 (retry): webhook recovers; ONLY middle_webhook is called, with zero duplicate deliveries to Slack or PagerDuty.
    webhook_fail.store(false, Ordering::SeqCst);
    let mut retry_state = store.load().unwrap().state;
    let retry_events = evaluator.evaluate(&batch, &mut retry_state).unwrap();
    assert!(retry_events.is_empty(), "evaluator does not re-emit already-transitioned episode");
    notifier.enqueue_events(&retry_events, &routes, "2026-11-25T12:01:00Z", &mut retry_state).unwrap();
    let second_pass = notifier
        .dispatch_pending(
            &mut retry_state,
            &routes,
            &StaticSecretCredentials::default(),
            &RecordedTransport::default(),
            &CancellationToken::new(),
        )
        .await;
    store.save(&retry_state).unwrap();

    assert!(second_pass.failures.is_empty());
    assert_eq!(second_pass.deliveries.len(), 1);
    assert_eq!(second_pass.deliveries[0].route, "middle_webhook");
    assert_eq!(slack_calls.load(Ordering::SeqCst), 1, "Slack must not receive duplicate alerts on retry");
    assert_eq!(pagerduty_calls.load(Ordering::SeqCst), 1, "PagerDuty must not receive duplicate alerts on retry");
    assert_eq!(webhook_calls.load(Ordering::SeqCst), 2);
    assert!(store.load().unwrap().state.pending_deliveries.is_empty());
}

#[test]
fn throttle_observations_bound_both_delays_at_construction() {
    let facts = HttpThrottling::new(Some(u32::MAX), Some(u32::MAX));
    assert_eq!(facts.retry_after_seconds(), Some(86_400));
    assert_eq!(facts.exhausted_reset_seconds(), Some(86_400));
}

#[test]
fn an_alert_names_its_resource_and_its_database_on_one_short_line() {
    let roster = culprit_portable_roster::builtin_roster();
    let named = |resource: &str, database: Option<&str>| {
        let event: RedactedAlertEvent = serde_json::from_value(serde_json::json!({
            "dedup_key": "shop", "category": "incident", "transition": "resolved", "severity": "high",
            "engine": "postgres", "resource_alias": resource, "database_name": database, "environment": null,
            "headline": "", "summary": "", "statement": null, "victim_summary": null, "developer_action": null,
            "verification": null, "observed_at": "2026-01-01T00:00:00Z", "deep_link": null,
        }))
        .unwrap();
        event.sanitized_in(&roster)
    };
    let event = named("orders-prod", Some("orders"));
    assert_eq!((&*event.resource_alias, event.database_name.as_deref()), ("orders-prod", Some("orders")));
    assert_eq!(event.summary, "The active incident episode on orders-prod has resolved.");
    assert_eq!(named("orders-prod", None).database_name, None);
    for (raw, shown) in [
        ("shop\nprod\u{202e}", "shop prod".into()),
        ("Server=shop;Password=PRIVATE", "Server=shop;Password=…".into()),
        (&*"é".repeat(200), "é".repeat(128) + "…"),
        ("\n", culprit_model::REDACTED_PLACEHOLDER.into()),
    ] {
        let event = named(raw, Some(raw));
        assert_eq!((&event.resource_alias, event.database_name.as_ref()), (&shown, Some(&shown)));
        assert_eq!(named(&shown, None).resource_alias, shown, "a queued alert reads back as it was");
    }
}

#[test]
fn alert_prose_fields_redact_sql_and_literals_using_engine_grammar() {
    let roster = culprit_portable_roster::builtin_roster();

    let pg_event = RedactedAlertEvent {
        dedup_key: "culprit:incident:pg-prose".into(),
        category: AlertCategory::Incident,
        transition: AlertTransition::Triggered,
        severity: AlertSeverity::Critical,
        engine: Some(culprit_model::EngineId::from_static("postgres")),
        resource_alias: "orders-prod".into(),
        database_name: Some("orders".into()),
        environment: Some("production".into()),
        headline: "Lock wait on `SELECT * FROM orders WHERE email = 'canary-head@example.test'`".into(),
        summary: "Compiled for $$canary-dollar-summary$$ and tenant 12345678-1234-1234-1234-123456789abc".into(),
        statement: Some(AlertedStatement::Comparison {
            sql: "SELECT * FROM orders WHERE secret = 'canary-sql'".into(),
        }),
        course: None,
        victim_summary: Some("Blocked on 'canary-victim-literal'".into()),
        developer_action: Some("Review predicate `WHERE token = 'canary-action-literal'`".into()),
        verification: Some("Confirm `SELECT 1 WHERE k = 'canary-verify-literal'` drops".into()),
        proximity_marks: vec!["deploy marker for 'canary-mark-literal'".into()],
        observed_at: "2026-11-25T12:00:00Z".into(),
        deep_link: None,
    }
    .sanitized_in(&roster);
    let pg_json = serde_json::to_string(&pg_event).unwrap();
    for canary in [
        "canary-head@example.test",
        "canary-dollar-summary",
        "12345678-1234-1234-1234-123456789abc",
        "canary-sql",
        "canary-victim-literal",
        "canary-action-literal",
        "canary-verify-literal",
        "canary-mark-literal",
    ] {
        assert!(!pg_json.contains(canary), "postgres alert prose leaked {canary}: {pg_json}");
    }
    assert_eq!(pg_event.headline, "Database incident");
    assert_eq!(pg_event.summary, "Open the saved observation in Culprit to review the evidence and next steps.");

    let mysql_event = RedactedAlertEvent {
        dedup_key: "culprit:high-finding:mysql-prose".into(),
        category: AlertCategory::HighFinding,
        transition: AlertTransition::Triggered,
        severity: AlertSeverity::High,
        engine: Some(culprit_model::EngineId::from_static("mysql")),
        resource_alias: "billing-prod".into(),
        database_name: Some("billing".into()),
        environment: Some("production".into()),
        headline: r#"Slow lookup on "canary-mysql-dq""#.into(),
        summary: r#"Predicate `WHERE code = "canary-mysql-code"` scanned table"#.into(),
        statement: None,
        course: None,
        victim_summary: None,
        developer_action: None,
        verification: None,
        proximity_marks: Vec::new(),
        observed_at: "2026-11-25T12:00:00Z".into(),
        deep_link: None,
    }
    .sanitized_in(&roster);
    let mysql_json = serde_json::to_string(&mysql_event).unwrap();
    assert!(!mysql_json.contains("canary-mysql-dq"), "mysql double-quoted prose leaked: {mysql_json}");
    assert!(!mysql_json.contains("canary-mysql-code"), "mysql code-span prose leaked: {mysql_json}");
}

#[test]
fn alert_prose_fields_are_withheld_when_engine_is_missing_or_unadmitted() {
    let pg_only = postgres_only();
    for engine in [None, Some(culprit_model::EngineId::from_static("mssql"))] {
        let sanitized = RedactedAlertEvent {
            dedup_key: "culprit:incident:unadmitted".into(),
            category: AlertCategory::Incident,
            transition: AlertTransition::Triggered,
            severity: AlertSeverity::Critical,
            engine,
            resource_alias: "orders-prod".into(),
            database_name: Some("orders".into()),
            environment: Some("production".into()),
            headline: "Incident on 'canary-unknown-head'".into(),
            summary: "Details with 'canary-unknown-summary'".into(),
            statement: Some(AlertedStatement::Comparison { sql: "SELECT 'canary-unknown-sql'".into() }),
            course: None,
            victim_summary: Some("Victim 'canary-unknown-victim'".into()),
            developer_action: Some("Fix 'canary-unknown-action'".into()),
            verification: Some("Verify 'canary-unknown-verify'".into()),
            proximity_marks: vec!["Mark 'canary-unknown-mark'".into()],
            observed_at: "2026-11-25T12:00:00Z".into(),
            deep_link: None,
        }
        .sanitized_in(&pg_only);
        assert!(sanitized.statement.is_none());
        assert!(sanitized.headline.is_empty(), "headline must be withheld: {:?}", sanitized.headline);
        assert!(sanitized.summary.is_empty(), "summary must be withheld: {:?}", sanitized.summary);
        assert!(sanitized.victim_summary.is_none());
        assert!(sanitized.developer_action.is_none());
        assert!(sanitized.verification.is_none());
        assert!(sanitized.proximity_marks.is_empty());
        let json = serde_json::to_string(&sanitized).unwrap();
        assert!(!json.contains("canary-unknown"), "unadmitted event leaked prose: {json}");
    }

    // Tampered journal with engine=null and non-empty prose must be rejected on load.
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).unwrap();
    let forged = serde_json::json!({
        "format": "culprit.notify.v7",
        "state": {
            "episodes": [],
            "moments": [],
            "troubles": {},
            "assessed_until": {},
            "findings": {},
            "regressions": {},
            "availability": {},
            "pending_deliveries": [{
                "route": "ops",
                "queued_at": "2026-11-25T12:00:00Z",
                "event": {
                    "dedup_key": "culprit:regression:forged",
                    "category": "regression",
                    "transition": "triggered",
                    "severity": "high",
                    "engine": null,
                    "resource_alias": "orders-prod",
                    "database_name": null,
                    "environment": null,
                    "headline": "Forged 'canary-forged-prose'",
                    "summary": "Unredacted summary",
                    "statement": null,
                    "victim_summary": null,
                    "developer_action": null,
                    "verification": null,
                    "proximity_marks": [],
                    "observed_at": "2026-11-25T12:00:00Z",
                    "deep_link": null
                }
            }]
        }
    });
    std::fs::write(dir.path().join("notify-dedup.json"), serde_json::to_vec(&forged).unwrap()).unwrap();
    let loaded = store.load().unwrap();
    assert!(loaded.requires_replacement, "engine=null journal event with unwithheld prose must be rejected");
}

fn statement(kind: Kind, sql: &str) -> CaseStatement {
    let status = match kind {
        Kind::Responsible => DerivedAttributionStatus::StatementConfirmed,
        Kind::Supported | Kind::SupportedBatch => DerivedAttributionStatus::CandidatesOnly,
        Kind::Possible => DerivedAttributionStatus::Narrowed,
        Kind::InRing | Kind::InRingBatch => DerivedAttributionStatus::Ring,
        Kind::InLine | Kind::Suffered | Kind::Current | Kind::Previous => DerivedAttributionStatus::Unestablished,
    };
    CaseStatement { sql: sql.into(), kind, status }
}

fn sql(event: &SanitizedAlertEvent) -> &str {
    event.statement.as_ref().unwrap().sql()
}

/// Whoever reads an alert at night takes the statement in it for the cause. So it says what the case says about it, and a
/// batch that claims more than its own status is corrected.
#[test]
fn an_alert_calls_a_statement_responsible_only_if_its_case_has_proven_it() {
    let at = "2026-11-25T12:00:00Z";
    let label = |statement: Option<CaseStatement>| {
        let mut incident = sample_incident("1", "active", at, at);
        incident.statement = statement;
        let batch = AlertBatchInput { evaluated_at: at.into(), incidents: vec![incident], ..Default::default() };
        let evaluator = AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap();
        let event = evaluator.evaluate(&batch, &mut DeduplicationState::default()).unwrap().remove(0);
        event.statement.as_ref().map(AlertedStatement::label)
    };
    for (kind, shown) in [
        (Kind::Responsible, "Responsible statement"),
        (Kind::Supported, "This statement may be responsible, not confirmed"),
        (
            Kind::SupportedBatch,
            "This batch may be responsible, not confirmed. Which of its statements it was isn't known",
        ),
        (Kind::Possible, "One of a few statements that may be responsible"),
        (
            Kind::InRing,
            "This statement and at least one more waited for each other, so none could go on. None of them alone is responsible",
        ),
        (
            Kind::InRingBatch,
            "This batch and at least one more waited for each other, so none could go on. Which of its statements waited isn't known",
        ),
        (
            Kind::InLine,
            "The others stood in line behind this statement, which waited itself. That doesn't make it responsible",
        ),
        (Kind::Suffered, "This statement waited or failed"),
        (Kind::Current, "A session that took part was running this statement"),
        (Kind::Previous, "A session that took part ran this statement last"),
    ] {
        assert_eq!(label(Some(statement(kind, "SELECT 1"))).as_deref(), Some(shown));
    }
    let boasts =
        CaseStatement { status: DerivedAttributionStatus::ActorOnly, ..statement(Kind::Responsible, "SELECT 1") };
    assert_eq!(label(Some(boasts)).as_deref(), Some("This statement may be responsible, not confirmed"));
    // In a deadlock nobody is the one, so not even a suspicion stands there.
    for kind in [Kind::Responsible, Kind::Supported, Kind::SupportedBatch, Kind::Possible] {
        let blames = CaseStatement { status: DerivedAttributionStatus::Ring, ..statement(kind, "SELECT 1") };
        assert_eq!(label(Some(blames)).as_deref(), Some("A session that took part was running this statement"));
    }
    assert_eq!(label(None), None);
}

/// Most statements have more than one line, and an alert has one for them.
#[test]
fn an_alert_shows_a_statement_of_several_lines_on_one() {
    let at = "2026-11-25T12:00:00Z";
    let shown_as = |kind: Kind, statement: &str| {
        let mut incident = sample_incident("1", "active", at, at);
        incident.statement = Some(self::statement(kind, statement));
        let batch = AlertBatchInput { evaluated_at: at.into(), incidents: vec![incident], ..Default::default() };
        let evaluator = AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap();
        let event = evaluator.evaluate(&batch, &mut DeduplicationState::default()).unwrap().remove(0);
        // A waiting alert is read back only when its words are still what the facts give.
        let saved = serde_json::to_string(&event).unwrap();
        let again: RedactedAlertEvent = serde_json::from_str(&saved).unwrap();
        assert_eq!(
            serde_json::to_string(&again.sanitized_in(&culprit_portable_roster::builtin_roster())).unwrap(),
            saved
        );
        sql(&event).to_owned()
    };
    let shown = |statement: &str| shown_as(Kind::Responsible, statement);
    assert_eq!(
        shown_as(
            Kind::SupportedBatch,
            "BEGIN TRANSACTION;\nUPDATE dbo.Orders SET Status = 'PAID' WHERE CustomerId = 99812"
        ),
        "BEGIN TRANSACTION; UPDATE dbo.Orders SET Status = '?' WHERE CustomerId = ?"
    );
    assert_eq!(
        shown("UPDATE dbo.Orders\n   SET Status = 'PAID'\n WHERE CustomerId = 99812"),
        "UPDATE dbo.Orders SET Status = '?' WHERE CustomerId = ?"
    );
    let long = shown(&format!("SELECT Id\n  FROM dbo.Orders\n WHERE Id IN ({})", "99812,\n".repeat(2_000)));
    assert!(long.starts_with("SELECT Id FROM dbo.Orders WHERE Id IN (?,") && long.ends_with('…'), "{long}");
    assert!(long.chars().count() <= 2_048 && !long.contains("99812"), "{long}");
}

#[test]
fn an_availability_alert_says_the_state_and_no_other_word_of_the_batch() {
    let evaluator = AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap();
    let headline = |state: &str| {
        let mut availability = sample_availability("2026-11-25T12:00:00Z");
        availability.state = state.into();
        availability.context_issues = ["login-alice", "tenant-4217", "host-web-2"].map(String::from).to_vec();
        let batch = AlertBatchInput {
            evaluated_at: "2026-11-25T12:00:00Z".into(),
            availability: vec![availability],
            ..Default::default()
        };
        let events = evaluator.evaluate(&batch, &mut DeduplicationState::default()).unwrap();
        let wire = serde_json::to_string(&events).unwrap();
        for private in ["alice", "4217", "web-2"] {
            assert!(!wire.contains(private), "{wire}");
        }
        events[0].headline.clone()
    };
    let title = |state: &str| format!("Evidence availability degraded on billing-prod ({state})");
    assert_eq!(headline("stale"), title("stale"));
    assert_eq!(headline("collector-failing"), title("collector-failing"));
    assert_eq!(headline("observed"), title("partial"), "current evidence with a gap");
    assert_eq!(headline("stale for alice"), title(culprit_model::REDACTED_PLACEHOLDER));

    // The words are written again from the facts when a waiting alert is read back.
    let batch = AlertBatchInput {
        evaluated_at: "2026-11-25T12:00:00Z".into(),
        availability: vec![sample_availability("2026-11-25T12:00:00Z")],
        ..Default::default()
    };
    let state = stage_routed_batch(batch);
    assert_eq!(state.pending_deliveries[0].event.headline, title("stale"));
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).unwrap();
    store.save(&state).unwrap();
    assert_eq!(store.load().unwrap().state, state);
}

#[test]
fn alert_publication_shows_two_names_withholds_other_text_and_rejects_it_on_journal_replay() {
    const PRIVATE: &str = "QqPrivateAlert7cX2";
    let at = "2026-11-25T12:00:00Z";
    let mut incident = sample_incident("1", "active", at, at);
    incident.environment = Some(PRIVATE.into());
    incident.title = PRIVATE.into();
    incident.victim_summary = PRIVATE.into();
    incident.developer_action = PRIVATE.into();
    incident.verification = PRIVATE.into();
    incident.statement =
        Some(statement(Kind::Responsible, &format!("SELECT id FROM orders WHERE token = '{PRIVATE}'")));
    let mut availability = sample_availability(at);
    availability.context_issues = vec![PRIVATE.into()];
    availability.state = PRIVATE.into();
    let mut regression = sample_regression(at);
    regression.proximity_marks = vec![PRIVATE.into()];
    let batch = AlertBatchInput {
        evaluated_at: at.into(),
        incidents: vec![incident],
        availability: vec![availability],
        regressions: vec![regression],
        ..Default::default()
    };
    let evaluator = AlertEvaluator::new(AlertEvaluationPolicy {
        archive_viewer_origin: Some("https://archive.example.org".into()),
        ..Default::default()
    })
    .unwrap();
    let events = evaluator.evaluate(&batch, &mut DeduplicationState::default()).unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].resource_alias, "orders-prod");
    assert!(events[2].headline.contains(&events[2].resource_alias));
    for event in &events {
        let wire = serde_json::to_string(event).unwrap();
        assert!(!wire.contains(PRIVATE), "{wire}");
        assert!(!event.headline.is_empty() && !event.summary.is_empty());
        assert_eq!(event.deep_link.as_deref(), Some("https://archive.example.org"));
    }
    assert!(sql(&events[0]).contains("orders"));
    assert!(events[2].headline.contains("Evidence availability degraded"));

    let state = stage_routed_batch(batch);
    assert_eq!(state.pending_deliveries.len(), 2);
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &fixture_evaluator()).unwrap();
    store.save(&state).unwrap();
    assert_eq!(store.load().unwrap().state, state);
    let path = dir.path().join("notify-dedup.json");
    let stored: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let pending = &stored["state"]["pending_deliveries"];
    assert!(!pending.to_string().contains(PRIVATE));
    let forged: [(&str, serde_json::Value); 6] = [
        ("headline", PRIVATE.into()),
        ("summary", PRIVATE.into()),
        ("developer_action", PRIVATE.into()),
        ("resource_alias", format!("orders;Pwd={PRIVATE}").into()),
        ("statement", serde_json::json!({ "from": "comparison", "sql": format!("SELECT '{PRIVATE}'") })),
        ("deep_link", format!("https://archive.example.org/?resource={PRIVATE}").into()),
    ];
    for (field, text) in forged {
        let mut edited = stored.clone();
        edited["state"]["pending_deliveries"][0]["event"][field] = text;
        std::fs::write(&path, serde_json::to_vec(&edited).unwrap()).unwrap();
        let loaded = store.load().unwrap();
        assert!(loaded.requires_replacement && loaded.state.pending_deliveries.is_empty(), "{field}");
    }
}
