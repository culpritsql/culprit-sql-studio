use super::*;
use culprit_model::{
    error::{Error, Result},
    t,
};
use culprit_notify::{DeduplicationState, FindingAlertInput, RegressionAlertInput, store::TrackedFinding};
use std::collections::BTreeSet;

const STAMP: &str = "2026-11-25T12:00:00Z";
const EARLIER: &str = "2026-11-25T11:58:00Z";
const CLEARED: &str = "2026-11-25T11:59:00Z";
const HISTORY_LIMIT: usize = 16_384;

fn config(directory: &Path) -> NotifierConfig {
    serde_json::from_value(json!({
        "state": directory, "credentials": {},
        "routes": [{"name": "ops", "sink": "webhook", "categories": ["regression", "high-finding"],
            "settings": {"origin": "https://hooks.example.com", "signing_credential": "test-key"}}]
    }))
    .unwrap()
}

fn regression_batch(count: usize) -> AlertBatchInput {
    let regressions = (0..count)
        .map(|id| RegressionAlertInput {
            engine: Some(culprit_portable_roster::engine_ids::POSTGRES),
            resource_id: "shop".into(),
            regression_id: id.to_string(),
            observed_until: STAMP.into(),
            connection_alias: "shop".into(),
            database_name: None,
            environment: None,
            title: "Slow query".into(),
            summary: String::new(),
            query_sql: None,
            developer_action: None,
            verification: None,
            proximity_marks: vec![],
        })
        .collect();
    AlertBatchInput { evaluated_at: STAMP.into(), regressions, ..Default::default() }
}

async fn run(
    cfg: &NotifierConfig,
    batch: &AlertBatchInput,
    dry: bool,
    transport: &dyn NotificationTransport,
) -> Result<NotifyRunReport> {
    cfg.evaluate_with_credentials(
        batch,
        NotifyRunOptions::new(dry, Arc::new(culprit_portable_roster::builtin_roster())),
        &builtin_notifier(),
        &WebhookCredentials,
        transport,
        &CancellationToken::new(),
    )
    .await
}

fn saved(dir: &Path) -> DeduplicationState {
    DurableFileDeduplicationStore::preview(dir, &fixture_evaluator())
}

fn save(dir: &Path, state: &DeduplicationState) {
    DurableFileDeduplicationStore::open(dir, &fixture_evaluator()).unwrap().save(state).unwrap();
}

fn finding(id: String) -> FindingAlertInput {
    serde_json::from_value(json!({"engine": culprit_portable_roster::engine_ids::POSTGRES, "resource_id":"shop", "finding_id":id, "check_id":"slow", "severity":"high",
        "actionability":"needs-attention","inactive":false,"observed_from":STAMP,"observed_until":STAMP,
        "connection_alias":"shop","title":"","summary":""}))
    .unwrap()
}

fn sent_events(transport: &RecordedTransport) -> Vec<serde_json::Value> {
    transport
        .calls()
        .into_iter()
        .map(|call| {
            let mut payload: serde_json::Value = serde_json::from_slice(call.body.unwrap().expose_secret()).unwrap();
            payload["event"].take()
        })
        .collect()
}

fn open_findings(count: usize) -> DeduplicationState {
    let tracked = TrackedFinding {
        delivered: true,
        consecutive_windows: 1,
        last_window_until: EARLIER.into(),
        alerted: true,
        engine: Some(culprit_portable_roster::engine_ids::POSTGRES),
        resource_alias: "shop".into(),
        database_name: None,
        environment: None,
        headline: String::new(),
    };
    let mut state = DeduplicationState::default();
    let records = state.findings.entry("shop".into()).or_default();
    for index in 1..count {
        records.insert(index.to_string(), tracked.clone());
    }
    records.insert("keep".into(), tracked);
    state
}

#[tokio::test]
async fn repeated_regression_at_end_of_large_input_is_sent_once() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let mut state = DeduplicationState::default();
    state
        .regressions
        .insert("newer".into(), (0..HISTORY_LIMIT).map(|id| (id.to_string(), "2026-11-25T13:00:00Z".into())).collect());
    save(dir.path(), &state);
    let count = 8_193;
    let mut input = regression_batch(count);
    input.regressions.push(input.regressions[0].clone());
    let transport = RecordedTransport::default();
    let result = run(&cfg, &input, false, &transport).await.unwrap();
    let sent = sent_events(&transport);
    assert_eq!(sent.len(), count);
    assert_eq!(sent.iter().map(|event| event["dedup_key"].as_str().unwrap()).collect::<BTreeSet<_>>().len(), count);
    assert_eq!(result.events_emitted, count);
}

#[tokio::test]
async fn degradation_recovery_and_second_degradation_arrive_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.routes[0].categories.insert(culprit_notify::AlertCategory::EvidenceAvailability);
    cfg.routes[0].min_severity = culprit_notify::AlertSeverity::Warning;
    let mut batch = regression_batch(0);
    let first = "2026-11-25T11:58:00Z";
    let clear = "2026-11-25T11:59:00Z";
    for (state, alias, observed_at) in
        [("stale", "first", first), ("observed", "clear", clear), ("stale", "second", STAMP)]
    {
        let mut input = availability_batch("shop", state);
        input.availability[0].connection_alias = alias.into();
        input.availability[0].observed_at = observed_at.into();
        batch.availability.extend(input.availability);
    }
    let transport = RecordedTransport::default();
    let result = run(&cfg, &batch, false, &transport).await.unwrap();
    assert_eq!(result.events_emitted, 3);
    let sent = sent_events(&transport);
    let key = culprit_notify::deterministic_dedup_key(culprit_notify::AlertCategory::EvidenceAvailability, &["shop"]);
    for event in &sent {
        assert_eq!(event["resource_alias"], culprit_model::REDACTED_PLACEHOLDER);
        assert_eq!(event["dedup_key"], key);
    }
    let sequence: Vec<_> =
        sent.iter().map(|e| (e["transition"].as_str().unwrap(), e["observed_at"].as_str().unwrap())).collect();
    assert_eq!(
        sequence,
        [("availability-degraded", first), ("availability-recovered", clear), ("availability-degraded", STAMP)]
    );
    assert!(saved(dir.path()).availability["shop"].delivered);
}

#[tokio::test]
async fn complete_assessment_at_history_limit_uses_net_open_findings() {
    let dir = tempfile::tempdir().unwrap();
    save(dir.path(), &open_findings(HISTORY_LIMIT));
    let mut cfg = config(dir.path());
    cfg.policy.min_consecutive_windows = 1;
    cfg.routes[0].send_resolutions = false;
    let batch = AlertBatchInput {
        evaluated_at: STAMP.into(),
        assessed_finding_resources: ["shop".into()].into(),
        findings: (0..4097).map(|id| finding(format!("new-{id}"))).collect(),
        ..Default::default()
    };
    let transport = RecordedTransport::default();
    let result = run(&cfg, &batch, false, &transport).await.unwrap();
    assert_eq!(result.events_emitted, HISTORY_LIMIT + 4097);
    assert_eq!(transport.calls().len(), 4097);
    let state = saved(dir.path());
    assert_eq!(state.findings["shop"].len(), 4097);
    assert!(state.findings["shop"].iter().all(|(id, f)| id.starts_with("new-") && f.delivered));
}

#[tokio::test]
async fn unrouted_degradations_are_evictable_while_a_routed_degradation_stays_resolvable() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let mut input = availability_at("protected", "stale", EARLIER);
    cfg.routes[0].categories.insert(culprit_notify::AlertCategory::EvidenceAvailability);
    cfg.routes[0].min_severity = culprit_notify::AlertSeverity::Warning;
    let transport = RecordedTransport::default();
    let trigger = run(&cfg, &input, false, &transport).await.unwrap();
    assert_eq!(trigger.deliveries.len(), 1);
    cfg.routes[0].categories.remove(&culprit_notify::AlertCategory::EvidenceAvailability);
    let mut newer = input.availability.pop().unwrap();
    newer.observed_at = "2026-11-25T12:01:00Z".into();
    input.availability =
        (0..16384).map(|i| AvailabilityAlertInput { resource_id: i.to_string(), ..newer.clone() }).collect();
    input.regressions = regression_batch(1).regressions;
    let preview = run(&cfg, &input, true, &transport).await.unwrap();
    assert_eq!(preview.events_emitted, 16385);
    assert_eq!(transport.calls().len(), 1);
    let result = run(&cfg, &input, false, &transport).await.unwrap();
    assert_eq!(result.deliveries.len(), 1);
    let saved = DurableFileDeduplicationStore::preview(dir.path(), &fixture_evaluator());
    assert_eq!(saved.availability.len(), 16384);
    assert!(saved.availability["protected"].degraded);
    cfg.routes[0].categories.insert(culprit_notify::AlertCategory::EvidenceAvailability);
    let result = run(&cfg, &availability_batch("protected", "observed"), false, &transport).await.unwrap();
    assert_eq!(result.deliveries[0].dedup_key, trigger.deliveries[0].dedup_key);
}

#[tokio::test]
async fn acknowledging_a_previous_recovery_leaves_an_unrouted_reopening_evictable() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.routes[0].categories.insert(culprit_notify::AlertCategory::EvidenceAvailability);
    cfg.routes[0].min_severity = culprit_notify::AlertSeverity::Warning;
    for (status, stamp) in [("stale", EARLIER), ("observed", CLEARED)] {
        let offline = RecordedTransport::ok_json(503, &json!({}));
        run(&cfg, &availability_at("shop", status, stamp), false, &offline).await.unwrap_err();
    }
    let mut waiting = saved(dir.path());
    let protected = culprit_notify::store::TrackedAvailability {
        delivered: true,
        degraded: true,
        ..waiting.availability["shop"].clone()
    };
    waiting.availability.extend((0..HISTORY_LIMIT).map(|id| (id.to_string(), protected.clone())));
    waiting.enforce_bounds().unwrap();
    assert!(!waiting.availability.contains_key("shop"));
    assert_eq!(waiting.pending_deliveries.len(), 2);

    cfg.routes[0].categories.remove(&culprit_notify::AlertCategory::EvidenceAvailability);
    let online = RecordedTransport::default();
    let reopened = run(&cfg, &availability_batch("shop", "stale"), false, &online).await.unwrap();
    assert_eq!(reopened.events_emitted, 1);
    assert_eq!(reopened.deliveries.len(), 2);
    let state = saved(dir.path());
    assert!(state.pending_deliveries.is_empty());
    assert!(state.availability["shop"].degraded);
    assert!(!state.availability["shop"].delivered);
}

// A partial acknowledgement can fall between two openings of the same identity.
async fn check_partial_acknowledgement(routed_reopening: bool) {
    use culprit_notify::AlertCategory::EvidenceAvailability;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.routes[0].categories.insert(EvidenceAvailability);
    cfg.routes[0].min_severity = culprit_notify::AlertSeverity::Warning;
    for (status, stamp) in [("stale", EARLIER), ("observed", CLEARED)] {
        let offline = RecordedTransport::ok_json(503, &json!({}));
        run(&cfg, &availability_at("shop", status, stamp), false, &offline).await.unwrap_err();
    }
    if !routed_reopening {
        cfg.routes[0].categories.remove(&EvidenceAvailability);
    }
    let partial = RecordedTransport::with_replies([
        Ok(OutboundHttpResponse { status: 200, body: vec![] }),
        Err(Error::internal("offline")),
    ]);
    run(&cfg, &availability_batch("shop", "stale"), false, &partial).await.unwrap_err();
    assert_eq!(partial.calls().len(), 2);
    let mut state = saved(dir.path());
    assert_eq!(state.pending_deliveries.len(), 1 + usize::from(routed_reopening));
    assert!(state.pending_deliveries[0].event.transition.is_resolution());
    assert!(!state.availability["shop"].delivered, "only the old trigger was acknowledged");
    let protected =
        culprit_notify::store::TrackedAvailability { delivered: true, ..state.availability["shop"].clone() };
    state.availability.extend((0..HISTORY_LIMIT - 1).map(|id| (id.to_string(), protected.clone())));
    save(dir.path(), &state);

    cfg.routes[0].categories.insert(EvidenceAvailability);
    let fresh = availability_batch("fresh", "stale");
    let online = RecordedTransport::default();
    if routed_reopening {
        // Even before acknowledgement the newer opening is protected by its own pending trigger.
        let error = run(&cfg, &fresh, false, &online).await.unwrap_err();
        assert_eq!(error.message, t!("notify.store.history_limit", limit = "16384"));
        assert!(online.calls().is_empty());
    }
    let drained = run(&cfg, &regression_batch(0), false, &online).await.unwrap();
    assert_eq!(drained.deliveries.len(), 1 + usize::from(routed_reopening));
    assert_eq!(saved(dir.path()).availability["shop"].delivered, routed_reopening);
    if routed_reopening {
        let error = run(&cfg, &fresh, false, &online).await.unwrap_err();
        assert_eq!(error.message, t!("notify.store.history_limit", limit = "16384"));
    } else {
        assert_eq!(run(&cfg, &fresh, false, &online).await.unwrap().deliveries.len(), 1);
        assert!(!saved(dir.path()).availability.contains_key("shop"));
    }
}

#[tokio::test]
async fn partial_acknowledgement_leaves_an_unrouted_reopening_evictable() {
    check_partial_acknowledgement(false).await;
}

#[tokio::test]
async fn partial_acknowledgement_keeps_a_routed_reopening_protected() {
    check_partial_acknowledgement(true).await;
}

#[tokio::test]
async fn an_unrouted_recovery_still_ends_its_pending_trigger_lifecycle() {
    use culprit_notify::AlertCategory::EvidenceAvailability;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.routes[0].categories.insert(EvidenceAvailability);
    cfg.routes[0].min_severity = culprit_notify::AlertSeverity::Warning;
    let fail = || RecordedTransport::ok_json(503, &json!({}));
    run(&cfg, &availability_at("shop", "stale", EARLIER), false, &fail()).await.unwrap_err();
    cfg.routes[0].categories.remove(&EvidenceAvailability);
    run(&cfg, &availability_at("shop", "observed", CLEARED), false, &fail()).await.unwrap_err();
    let queued = saved(dir.path()).pending_deliveries;
    assert_eq!(queued.len(), 1);
    assert!(queued[0].opening_ended);

    let result = run(&cfg, &availability_batch("shop", "stale"), false, &RecordedTransport::default()).await.unwrap();
    assert_eq!(result.deliveries.len(), 1);
    assert!(!saved(dir.path()).availability["shop"].delivered);
}

#[tokio::test]
async fn refused_upgrade_preserves_original_until_first_accepted_run() {
    let dir = tempfile::tempdir().unwrap();
    let journal = dir.path().join("notify-dedup.json");
    let old = br#"{"format":"culprit.notify.v3","state":{"episodes":{},"findings":{},"regressions":{},"availability":{},"pending_deliveries":[]}}"#;
    std::fs::write(&journal, old).unwrap();
    let cfg = config(dir.path());
    let transport = RecordedTransport::default();
    let mut batch = availability_batch("shop", "observed");
    batch.availability[0].connection_alias = "x".repeat(8 * 1024 * 1024);
    batch.regressions = regression_batch(1).regressions;
    let preview = run(&cfg, &batch, true, &transport).await.unwrap_err();
    let real = run(&cfg, &batch, false, &transport).await.unwrap_err();
    assert_eq!(preview.message, real.message);
    assert!(real.message.contains("8388608"));
    assert_eq!(real.hint, Some(t!("notify.store.preserved")));
    assert_eq!(std::fs::read(&journal).unwrap(), old);
    assert!(transport.calls().is_empty());
    for (dry, warning) in [(true, None), (false, Some(t!("notify.store.discarded"))), (false, None)] {
        assert_eq!(run(&cfg, &regression_batch(1), dry, &transport).await.unwrap().warning, warning);
        if dry {
            assert_eq!(std::fs::read(&journal).unwrap(), old);
        }
    }
    assert_eq!(transport.calls().len(), 1);
}

#[tokio::test]
async fn dry_and_real_refuse_protected_history_until_a_clearance() {
    let dir = tempfile::tempdir().unwrap();
    let mut state = open_findings(HISTORY_LIMIT);
    let clearing = state.findings.get_mut("shop").unwrap().remove("keep").unwrap();
    state.findings.insert("clearing".into(), [("keep".into(), clearing)].into());
    save(dir.path(), &state);
    let journal = dir.path().join("notify-dedup.json");
    let before = std::fs::read(&journal).unwrap();
    let mut cfg = config(dir.path());
    cfg.policy.min_consecutive_windows = 1;
    let mut batch = regression_batch(0);
    let mut new = finding("slow".into());
    new.resource_id = "new".into();
    batch.findings.push(new);
    let transport = RecordedTransport::default();
    for dry in [true, false] {
        let result = run(&cfg, &batch, dry, &transport).await.unwrap_err();
        assert_eq!(result.message, t!("notify.store.history_limit", limit = "16384"));
        assert!(std::fs::read(&journal).unwrap() == before);
        assert!(transport.calls().is_empty());
    }
    batch.assessed_finding_resources.insert("clearing".into());
    let accepted = run(&cfg, &batch, false, &transport).await.unwrap();
    let transitions: Vec<_> = accepted.deliveries.iter().map(|d| d.transition).collect();
    use culprit_notify::AlertTransition::{Resolved, Triggered};
    assert_eq!(transitions, [Triggered, Resolved]);
}

struct CrashBeforeSend;
#[async_trait]
impl NotificationTransport for CrashBeforeSend {
    async fn send_http(&self, _: OutboundHttpRequest<'_>, _: &CancellationToken) -> Result<OutboundHttpResponse> {
        std::process::exit(79)
    }
}

async fn crash_at_first_send(test: &str, marker: &str, directory: &Path) -> std::process::Output {
    let mut command = culprit_process::fixture::test_process_command(test);
    command.env(marker, directory);
    let output = culprit_process::run_output_within(command, culprit_process::fixture::FIXTURE_TIMEOUT).await.unwrap();
    assert_eq!(output.status.code(), Some(79));
    output
}

#[tokio::test]
async fn crash_after_upgrade_exposes_the_discard_before_the_first_send() {
    const CHILD: &str = "CULPRIT_NOTIFY_UPGRADE_CRASH_DIRECTORY";
    if let Some(directory) = std::env::var_os(CHILD) {
        run(&config(Path::new(&directory)), &regression_batch(1), false, &CrashBeforeSend).await.unwrap();
        panic!("expected process exit at first send");
    }
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let mut old = regression_batch(1);
    old.regressions[0].regression_id = "previous".into();
    run(&cfg, &old, false, &RecordedTransport::ok_json(503, &json!({}))).await.unwrap_err();
    let path = dir.path().join("notify-dedup.json");
    let mut previous: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    previous["format"] = json!("culprit.notify.v3");
    previous["state"]["episodes"] = json!({});
    std::fs::write(&path, serde_json::to_vec(&previous).unwrap()).unwrap();

    let child = crash_at_first_send(
        "notify::tests::capacity::crash_after_upgrade_exposes_the_discard_before_the_first_send",
        CHILD,
        dir.path(),
    )
    .await;
    assert_eq!(saved(dir.path()).pending_deliveries.len(), 1);
    assert!(!saved(dir.path()).regressions["shop"].contains_key("previous"));
    let stderr = String::from_utf8(child.stderr).unwrap();
    assert_eq!(stderr.matches(&t!("notify.store.discarded")).count(), 1, "{stderr}");
    let retry = run(&cfg, &regression_batch(0), false, &RecordedTransport::default()).await.unwrap();
    assert_eq!(retry.deliveries.len(), 1);
    assert!(retry.warning.is_none());
}

#[tokio::test]
async fn crash_after_save_replays_all_4097_clearances_in_order() {
    const CHILD: &str = "CULPRIT_NOTIFY_CRASH_DIRECTORY";
    let mut batch = regression_batch(0);
    batch.assessed_finding_resources.insert("shop".into());
    if let Some(directory) = std::env::var_os(CHILD) {
        run(&config(Path::new(&directory)), &batch, false, &CrashBeforeSend).await.unwrap();
        panic!("expected process exit at first send");
    }
    let dir = tempfile::tempdir().unwrap();
    save(dir.path(), &open_findings(4097));
    crash_at_first_send(
        "notify::tests::capacity::crash_after_save_replays_all_4097_clearances_in_order",
        CHILD,
        dir.path(),
    )
    .await;
    let state = saved(dir.path());
    assert_eq!(state.pending_deliveries.len(), 4097);
    assert!(state.findings.is_empty());
    let expected: Vec<_> = state.pending_deliveries.iter().map(|item| &item.event.dedup_key).collect();
    assert_eq!(expected.iter().collect::<BTreeSet<_>>().len(), 4097);
    let cfg = config(dir.path());
    let transport = RecordedTransport::default();
    let retry = run(&cfg, &batch, false, &transport).await.unwrap();
    assert_eq!(retry.events_emitted, 0);
    let sent = sent_events(&transport);
    assert_eq!(sent.iter().map(|e| e["dedup_key"].as_str().unwrap()).collect::<Vec<_>>(), expected);
    assert!(sent.iter().all(|event| event["transition"] == "resolved"));
    assert!(saved(dir.path()).pending_deliveries.is_empty());
    assert!(run(&cfg, &batch, false, &transport).await.unwrap().deliveries.is_empty());
}

#[tokio::test]
async fn duplicate_finding_ids_are_discarded_once_on_the_first_accepted_real_run() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let live = open_findings(1);
    let mut cleared = live.findings["shop"]["keep"].clone();
    cleared.alerted = false;
    cleared.delivered = false;
    let open = serde_json::to_string(&live.findings["shop"]["keep"]).unwrap();
    let closed = serde_json::to_string(&cleared).unwrap();
    let clean = serde_json::to_string(&live).unwrap();
    let duplicated = clean.replace(&format!("\"keep\":{open}"), &format!("\"keep\":{open},\"keep\":{closed}"));
    assert_ne!(duplicated, clean);
    let bytes = format!(r#"{{"format":"culprit.notify.v4","state":{duplicated}}}"#);
    let journal = dir.path().join("notify-dedup.json");
    std::fs::write(&journal, &bytes).unwrap();
    let batch = AlertBatchInput {
        evaluated_at: STAMP.into(),
        assessed_finding_resources: ["shop".into()].into(),
        ..Default::default()
    };
    let transport = RecordedTransport::default();
    for (dry, warning) in [(true, None), (false, Some(t!("notify.store.discarded"))), (false, None)] {
        let run = run(&cfg, &batch, dry, &transport).await.unwrap();
        assert_eq!(run.warning, warning);
        assert!(run.deliveries.is_empty());
        if dry {
            assert_eq!(std::fs::read(&journal).unwrap(), bytes.as_bytes());
        }
    }
}

#[tokio::test]
async fn full_offline_route_does_not_block_an_independent_healthy_route() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let mut offline = cfg.routes[0].clone();
    offline.name = "offline".into();
    offline.categories = [culprit_notify::AlertCategory::Regression].into();
    cfg.routes[0].categories = [culprit_notify::AlertCategory::EvidenceAvailability].into();
    cfg.routes[0].min_severity = culprit_notify::AlertSeverity::Warning;
    cfg.routes.push(offline);
    let fail = || RecordedTransport::ok_json(503, &json!({}));
    run(&cfg, &regression_batch(4096), false, &fail()).await.unwrap_err();
    let before = saved(dir.path()).pending_deliveries;
    assert_eq!(before.len(), 4096);
    // Only the first call fails. All further retries for that route must wait until the next run.
    let mixed = fail();
    run(&cfg, &availability_batch("shop", "stale"), false, &mixed).await.unwrap_err();
    let calls = sent_events(&mixed);
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0]["dedup_key"], before[0].event.dedup_key);
    assert_eq!(calls[1]["transition"], "availability-degraded");
    assert!(saved(dir.path()).pending_deliveries == before);
    let online = RecordedTransport::default();
    let recovered = run(&cfg, &regression_batch(0), false, &online).await.unwrap();
    assert_eq!(
        recovered.deliveries.iter().map(|d| &d.dedup_key).collect::<Vec<_>>(),
        before.iter().map(|d| &d.event.dedup_key).collect::<Vec<_>>()
    );
    assert!(saved(dir.path()).pending_deliveries.is_empty());
}
