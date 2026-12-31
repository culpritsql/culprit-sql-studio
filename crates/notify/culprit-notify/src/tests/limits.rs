use super::{
    AlertBatchInput, AlertCategory, AlertEvaluationPolicy, AlertEvaluator, AlertSeverity, AlertTransition,
    AvailabilityAlertInput, CustomSink, DeduplicationState, DeduplicationStore, DurableFileDeduplicationStore,
    IncidentAlertInput, MemoryDeduplicationStore, NotificationRoute, Notifier, RecordedTransport,
    StaticSecretCredentials, sample_availability, sample_finding, sample_incident, sample_regression,
    stage_routed_batch, store,
};
use crate::store::{MAX_TRACKED_KEYS, TrackedFinding};
use culprit_model::Error;
use std::{collections::BTreeMap, sync::Arc};
use tokio_util::sync::CancellationToken;

const STAMP: &str = "2026-11-25T12:00:00Z";
const LATER: &str = "2026-11-25T12:05:00Z";

fn tracking(alerted: bool, stamp: &str) -> TrackedFinding {
    TrackedFinding {
        delivered: false,
        consecutive_windows: 1,
        last_window_until: stamp.into(),
        alerted,
        engine: culprit_portable_roster::engine_ids::POSTGRES,
        resource_alias: "shop".into(),
        database_name: None,
        environment: None,
        headline: String::new(),
    }
}

#[tokio::test]
async fn history_pressure_preserves_a_failed_trigger_through_retry_and_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &super::fixture_evaluator()).unwrap();
    let mut state = DeduplicationState::default();
    let evaluator = AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap();
    let mut batch = AlertBatchInput {
        evaluated_at: STAMP.into(),
        findings: vec![sample_finding("Slow orders", "2026-11-25T11:59:00Z")],
        ..Default::default()
    };
    assert!(evaluator.evaluate(&batch, &mut state).unwrap().is_empty());
    batch.findings[0].observed_until = STAMP.into();
    let opened = evaluator.evaluate(&batch, &mut state).unwrap();
    assert_eq!(opened.len(), 1);
    let notifier = Notifier::new().with_sink(Arc::new(CustomSink));
    let routes = [NotificationRoute {
        name: "ops".into(),
        sink: "custom-test".into(),
        categories: [AlertCategory::HighFinding].into(),
        min_severity: AlertSeverity::High,
        send_resolutions: true,
        settings: serde_json::json!({"credential":"test"}),
    }];
    let creds = StaticSecretCredentials::single("test", "value");
    let cancel = CancellationToken::new();
    notifier.enqueue_events(&opened, &routes, STAMP, &mut state).unwrap();
    store.save(&state).unwrap();
    let offline = RecordedTransport::with_replies([Err(Error::internal("offline"))]);
    assert_eq!(notifier.dispatch_pending(&mut state, &routes, &creds, &offline, &cancel).await.failures.len(), 1);
    store.save(&state).unwrap();
    let mut retry = store.load().unwrap().state;
    retry
        .findings
        .insert("newer".into(), (0..MAX_TRACKED_KEYS).map(|id| (id.to_string(), tracking(false, LATER))).collect());
    let quiet = AlertBatchInput { evaluated_at: LATER.into(), ..Default::default() };
    assert!(evaluator.evaluate(&quiet, &mut retry).unwrap().is_empty());
    store.save(&retry).unwrap();
    let mut retry = store.load().unwrap().state;
    let online = RecordedTransport::default();
    let sent = notifier.dispatch_pending(&mut retry, &routes, &creds, &online, &cancel).await;
    assert_eq!(sent.deliveries.len(), 1);
    assert_eq!(sent.deliveries[0].dedup_key, opened[0].dedup_key);
    store.save(&retry).unwrap();
    let clear = AlertBatchInput { assessed_finding_resources: ["res-1".into()].into(), ..quiet };
    let resolved = evaluator.evaluate(&clear, &mut store.load().unwrap().state).unwrap();
    assert_eq!(resolved.len(), 1, "the retried trigger must still resolve");
    assert_eq!(resolved[0].transition, AlertTransition::Resolved);
    assert_eq!(resolved[0].dedup_key, opened[0].dedup_key);
}

#[test]
fn history_pressure_orders_instants_then_identity_across_offsets_and_fractions() {
    let mut state = DeduplicationState::default();
    let mut records: BTreeMap<_, _> =
        (0..MAX_TRACKED_KEYS - 2).map(|id| (format!("recent-{id}"), "2026-11-26T00:00:00Z".into())).collect();
    for (id, stamp) in [
        ("old", "2026-11-25T13:05:00+01:00"),
        ("equal-a", "2026-11-25T13:06:00.100000+01:00"),
        ("equal-b", "2026-11-25T12:06:00.1Z"),
        ("one-nanosecond-later", "2026-11-25T12:06:00.100000001Z"),
    ] {
        records.insert(id.into(), stamp.into());
    }
    state.regressions.insert("shop".into(), records);
    state.enforce_bounds().unwrap();
    let kept = &state.regressions["shop"];
    assert_eq!(kept.len(), MAX_TRACKED_KEYS);
    assert!(!kept.contains_key("old"));
    assert!(!kept.contains_key("equal-a"));
    assert!(kept.contains_key("equal-b"));
    assert!(kept.contains_key("one-nanosecond-later"));
}

#[test]
fn newly_queued_regressions_survive_eviction_until_delivery() {
    let evaluator = AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap();
    let mut state = DeduplicationState::default();
    let regression = sample_regression(STAMP);
    state.regressions.insert(
        regression.resource_id.clone(),
        (0..MAX_TRACKED_KEYS).map(|id| (id.to_string(), LATER.to_owned())).collect(),
    );
    let batch = AlertBatchInput { evaluated_at: STAMP.into(), regressions: vec![regression], ..Default::default() };
    let routes = [NotificationRoute {
        name: "ops".into(),
        sink: "custom-test".into(),
        categories: [AlertCategory::Regression].into(),
        min_severity: AlertSeverity::High,
        send_resolutions: false,
        settings: serde_json::Value::Null,
    }];
    let (events, mut state) = evaluator
        .evaluate_for_routes(batch.validate_history_keys().unwrap(), state, &Notifier::new(), &routes)
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(state.pending_deliveries.len(), 1);
    assert_eq!(state.pending_deliveries[0].event, events[0]);
    assert!(evaluator.evaluate(&batch, &mut state).unwrap().is_empty());
}

#[test]
fn open_incidents_and_degraded_resources_outlive_newer_closed_records() {
    let incident = sample_incident("1", "active", STAMP, STAMP);
    let identity = incident.canonical_storage_key();
    let mut availability = sample_availability(STAMP);
    let resource = availability.resource_id.clone();
    let mut state = DeduplicationState::default();
    let evaluator = AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap();
    let batch = AlertBatchInput {
        evaluated_at: STAMP.into(),
        incidents: vec![incident.clone()],
        availability: vec![availability.clone()],
        ..Default::default()
    };
    let opened = evaluator.evaluate(&batch, &mut state).unwrap();
    state.episodes.get_mut(&identity).unwrap().delivered = true;
    state.availability.get_mut(&resource).unwrap().delivered = true;
    let mut closed = state.episodes[&identity].clone();
    closed.delivered = false;
    closed.status = store::EpisodeAlertStatus::Resolved;
    closed.updated_at = LATER.into();
    let mut healthy = state.availability[&resource].clone();
    healthy.degraded = false;
    healthy.delivered = false;
    healthy.updated_at = LATER.into();
    for i in 0..MAX_TRACKED_KEYS {
        let id = store::IncidentIdentity { episode_id: i.to_string(), ..identity.clone() };
        state.episodes.insert(id, closed.clone());
        state.availability.insert(i.to_string(), healthy.clone());
    }
    state.enforce_bounds().unwrap();
    availability.state = "observed".into();
    availability.input_read_complete = true;
    availability.context_issues.clear();
    let conflicting =
        AlertBatchInput { evaluated_at: LATER.into(), availability: vec![availability.clone()], ..Default::default() };
    assert!(evaluator.evaluate(&conflicting, &mut state).unwrap().is_empty());
    assert!(state.availability[&resource].degraded);
    availability.observed_at = LATER.into();
    let cleared = AlertBatchInput {
        evaluated_at: LATER.into(),
        incidents: vec![IncidentAlertInput { lifecycle: "resolved".into(), observed_until: LATER.into(), ..incident }],
        availability: vec![availability],
        ..Default::default()
    };
    let resolutions = evaluator.evaluate(&cleared, &mut state).unwrap();
    assert_eq!(resolutions.len(), 2);
    assert_eq!(resolutions[0].transition, AlertTransition::Resolved);
    assert_eq!(resolutions[1].transition, AlertTransition::AvailabilityRecovered);
    for (resolution, trigger) in resolutions.iter().zip(opened) {
        assert_eq!(resolution.dedup_key, trigger.dedup_key);
    }
}

#[test]
fn both_stores_round_trip_more_than_4096_deliveries() {
    let dir = tempfile::tempdir().unwrap();
    let durable = DurableFileDeduplicationStore::open(dir.path(), &super::fixture_evaluator()).unwrap();
    let memory = MemoryDeduplicationStore::new();
    let degraded = sample_availability(STAMP);
    let state = stage_routed_batch(AlertBatchInput {
        evaluated_at: STAMP.into(),
        availability: (0..4097)
            .map(|id| AvailabilityAlertInput { resource_id: id.to_string(), ..degraded.clone() })
            .collect(),
        ..Default::default()
    });
    assert_eq!(state.pending_deliveries.len(), 4097);
    for store in [&durable as &dyn DeduplicationStore, &memory] {
        store.save(&state).unwrap();
        assert!(store.load().unwrap().state == state);
    }
}

#[test]
fn journal_byte_limit_includes_the_final_newline_on_read_and_write() {
    const LIMIT: usize = 8 * 1024 * 1024;
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &super::fixture_evaluator()).unwrap();
    let path = dir.path().join("notify-dedup.json");
    let mut state = DeduplicationState::default();
    let mut record = tracking(false, STAMP);
    record.headline.clear();
    state.findings.insert("shop".into(), [("slow".into(), record)].into());
    store.save(&state).unwrap();
    let overhead = std::fs::metadata(&path).unwrap().len() as usize;
    state.findings.get_mut("shop").unwrap().get_mut("slow").unwrap().headline = "x".repeat(LIMIT - overhead);
    store.save(&state).unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len(), LIMIT);
    assert_eq!(bytes.last(), Some(&b'\n'));
    assert!(store.load().unwrap().state == state);

    state.findings.get_mut("shop").unwrap().get_mut("slow").unwrap().headline.push('x');
    let err = store.save(&state).unwrap_err();
    assert_eq!(
        err.message,
        culprit_model::t!("notify.store.byte_limit", size = (LIMIT + 1).to_string(), limit = LIMIT.to_string())
    );
    assert!(std::fs::read(&path).unwrap() == bytes);
    bytes.push(b' ');
    std::fs::write(&path, bytes).unwrap();
    assert!(store.load().unwrap().requires_replacement);
}

#[test]
fn duplicate_object_keys_discard_the_whole_journal() {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &super::fixture_evaluator()).unwrap();
    let path = dir.path().join("notify-dedup.json");
    let mut state = DeduplicationState::default();
    state.findings.insert("shop".into(), [("slow".into(), tracking(true, STAMP))].into());
    state.regressions.insert("shop".into(), [("query".into(), STAMP.into())].into());
    let shape = serde_json::json!({"format":"culprit.notify.v7","state":state});
    let clean = serde_json::to_string(&shape).unwrap();
    for (key, value) in [
        ("slow", &shape["state"]["findings"]["shop"]["slow"]),
        ("query", &shape["state"]["regressions"]["shop"]["query"]),
        ("shop", &shape["state"]["findings"]["shop"]),
    ] {
        let member = format!("\"{key}\":{value}");
        let damaged = clean.replace(&member, &format!("{member},{member}"));
        assert_ne!(damaged, clean);
        std::fs::write(&path, damaged.as_bytes()).unwrap();
        let snapshot = DurableFileDeduplicationStore::read_snapshot(dir.path(), &super::fixture_evaluator()).unwrap();
        assert!(snapshot.requires_replacement);
        assert_eq!(snapshot.state, DeduplicationState::default());
        assert_eq!(std::fs::read(&path).unwrap(), damaged.as_bytes());
        assert!(store.load().unwrap().requires_replacement);
    }
}

#[test]
fn availability_eviction_breaks_equal_instants_by_resource_identity() {
    let evaluator = AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap();
    let mut state = DeduplicationState::default();
    let mut sample = sample_availability(LATER);
    sample.state = "observed".into();
    sample.input_read_complete = true;
    sample.context_issues.clear();
    let batch = AlertBatchInput { evaluated_at: LATER.into(), availability: vec![sample], ..Default::default() };
    evaluator.evaluate(&batch, &mut state).unwrap();
    let dated = state.availability.pop_first().unwrap().1;
    for i in 0..MAX_TRACKED_KEYS - 1 {
        state.availability.insert(i.to_string(), dated.clone());
    }
    for (resource, stamp) in [("a", "2026-11-25T13:00:00+01:00"), ("b", STAMP), ("c", STAMP)] {
        state
            .availability
            .insert(resource.into(), store::TrackedAvailability { updated_at: stamp.into(), ..dated.clone() });
    }
    state.enforce_bounds().unwrap();
    assert_eq!(state.availability.len(), MAX_TRACKED_KEYS);
    assert!(!state.availability.contains_key("a"));
    assert!(!state.availability.contains_key("b"));
    assert!(state.availability.contains_key("c"));
}

#[test]
fn the_oldest_moments_and_troubles_go_first() {
    let (old, new) = (STAMP.to_owned(), LATER.to_owned());
    let identity = |id: String| store::IncidentIdentity {
        episode_id: id,
        ..sample_incident("1", "happened", STAMP, STAMP).canonical_storage_key()
    };
    let seen = |until: &String| store::SeenMoments { times: 1, until: until.clone() };
    let told = |until: &String| store::ToldTrouble { told_at: Some(until.clone()), since: 0, until: until.clone() };
    let mut state = DeduplicationState::default();
    state.moments.insert(identity("a".into()), seen(&old));
    state.troubles.insert("a".into(), told(&old));
    for id in 0..MAX_TRACKED_KEYS {
        state.moments.insert(identity(id.to_string()), seen(&new));
        state.troubles.insert(id.to_string(), told(&new));
    }
    state.enforce_bounds().unwrap();
    assert_eq!([state.moments.len(), state.troubles.len()], [MAX_TRACKED_KEYS; 2]);
    assert!(!state.moments.contains_key(&identity("a".into())) && !state.troubles.contains_key("a"));
}
