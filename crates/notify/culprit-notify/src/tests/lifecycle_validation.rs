use super::{
    AlertBatchInput, AlertCategory, AlertEvaluator, AlertSeverity, AvailabilityAlertInput, CustomSink,
    DeduplicationState, DeduplicationStore, DurableFileDeduplicationStore, NotificationRoute, Notifier,
    OutboundHttpResponse, PendingRouteDelivery, RecordedTransport, StaticSecretCredentials, sample_availability,
    sample_finding, sample_incident, stage_routed_batch, store,
};
use culprit_model::Error;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

const STAMP: &str = "2026-11-25T12:00:00Z";

fn alternating() -> DeduplicationState {
    let degraded = sample_availability(STAMP);
    let healthy = AvailabilityAlertInput {
        state: "observed".into(),
        input_read_complete: true,
        context_issues: vec![],
        observed_at: "2026-11-25T11:59:00Z".into(),
        ..degraded.clone()
    };
    let mut state = stage_routed_batch(AlertBatchInput {
        evaluated_at: STAMP.into(),
        availability: vec![sample_availability("2026-11-25T11:58:00Z"), healthy, degraded],
        ..Default::default()
    });
    assert_eq!(state.pending_deliveries.len(), 3);
    // Historical journals can contain two openings with exactly the same event and queue timestamp.
    state.pending_deliveries[0].event = state.pending_deliveries[2].event.clone();
    state
}

fn rejects_on_write_and_read(bad: &DeduplicationState) {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &super::fixture_evaluator()).unwrap();
    let path = dir.path().join("notify-dedup.json");
    store.save(&DeduplicationState::default()).unwrap();
    let previous = std::fs::read(&path).unwrap();
    let write_refused = store.save(bad).is_err();
    let preserved = std::fs::read(&path).unwrap() == previous;
    let raw = serde_json::to_vec(&serde_json::json!({"format":"culprit.notify.v4","state":bad})).unwrap();
    std::fs::write(&path, raw).unwrap();
    let unreadable = store.load().unwrap().requires_replacement;
    assert!(
        write_refused && preserved && unreadable,
        "write refused: {write_refused}, old bytes kept: {preserved}, read refused: {unreadable}"
    );
}

#[test]
fn an_unmarked_opening_cannot_precede_a_queued_recovery_even_on_another_route() {
    let mut bad = alternating();
    bad.pending_deliveries.pop();
    bad.pending_deliveries[0].opening_ended = false;
    bad.pending_deliveries[1].route = "recoveries".into();
    rejects_on_write_and_read(&bad);
}

#[test]
fn an_unmarked_opening_cannot_precede_an_ended_trigger_even_on_another_route() {
    let mut bad = alternating();
    bad.pending_deliveries.remove(1);
    bad.pending_deliveries.swap(0, 1);
    bad.pending_deliveries[1].route = "other".into();
    rejects_on_write_and_read(&bad);
}

#[test]
fn one_route_cannot_have_two_unmarked_triggers_for_the_same_opening() {
    let mut bad = alternating();
    bad.pending_deliveries.push(bad.pending_deliveries.last().unwrap().clone());
    rejects_on_write_and_read(&bad);
}

#[test]
fn each_unmarked_trigger_needs_its_own_open_history() {
    let live = stage_routed_batch(AlertBatchInput {
        evaluated_at: STAMP.into(),
        incidents: vec![sample_incident("1", "active", STAMP, STAMP)],
        findings: vec![sample_finding("slow", STAMP)],
        availability: vec![sample_availability(STAMP)],
        ..Default::default()
    });
    assert_eq!(live.pending_deliveries.len(), 3);
    for category in [AlertCategory::Incident, AlertCategory::HighFinding, AlertCategory::EvidenceAvailability] {
        let mut bad = live.clone();
        let mut missing = live.clone();
        match category {
            AlertCategory::Incident => {
                bad.episodes.values_mut().next().unwrap().status = store::EpisodeAlertStatus::Resolved;
                let (mut identity, record) = missing.episodes.pop_first().unwrap();
                identity.episode_id.push_str("-other");
                missing.episodes.insert(identity, record);
            }
            AlertCategory::HighFinding => {
                bad.findings.values_mut().next().unwrap().values_mut().next().unwrap().alerted = false;
                let records = missing.findings.values_mut().next().unwrap();
                let (id, record) = records.pop_first().unwrap();
                records.insert(format!("{id}-other"), record);
            }
            AlertCategory::EvidenceAvailability => {
                bad.availability.values_mut().next().unwrap().degraded = false;
                let (resource, record) = missing.availability.pop_first().unwrap();
                missing.availability.insert(format!("{resource}-other"), record);
            }
            _ => unreachable!(),
        }
        rejects_on_write_and_read(&bad);
        rejects_on_write_and_read(&missing);
    }
}

#[test]
fn copies_of_the_current_trigger_share_one_event_and_queue_timestamp() {
    let bad_copy = |other: PendingRouteDelivery| {
        let mut state = alternating();
        state.pending_deliveries.push(other);
        rejects_on_write_and_read(&state);
    };
    let mut other = alternating().pending_deliveries.pop().unwrap();
    other.route = "backup".into();
    let mut later = other.clone();
    later.queued_at = "2026-11-25T13:00:00Z".into();
    bad_copy(later);

    // A private alias never becomes an event field. Change the observed instant while keeping
    // both the opening's correlation key and the route's queue timestamp unchanged.
    let mut degraded = sample_availability("2026-11-25T11:59:59Z");
    degraded.connection_alias = "another alias".into();
    other.event = stage_routed_batch(AlertBatchInput {
        evaluated_at: STAMP.into(),
        availability: vec![degraded],
        ..Default::default()
    })
    .pending_deliveries
    .pop()
    .unwrap()
    .event;
    let original = alternating().pending_deliveries.pop().unwrap();
    assert_eq!(other.event.dedup_key, original.event.dedup_key);
    assert_eq!(other.event.resource_alias, culprit_model::REDACTED_PLACEHOLDER);
    assert_ne!(other.event.observed_at, original.event.observed_at);
    bad_copy(other);
}

#[test]
fn another_identity_cannot_split_copies_of_one_opening() {
    let mut state = alternating();
    let mut copy = state.pending_deliveries.last().unwrap().clone();
    copy.route = "backup".into();
    let mut unrelated = stage_routed_batch(AlertBatchInput {
        evaluated_at: STAMP.into(),
        availability: vec![AvailabilityAlertInput { resource_id: "other".into(), ..sample_availability(STAMP) }],
        ..Default::default()
    });
    state.availability.append(&mut unrelated.availability);
    state.pending_deliveries.append(&mut unrelated.pending_deliveries);
    state.pending_deliveries.push(copy);
    rejects_on_write_and_read(&state);
}

#[test]
fn the_last_queued_trigger_may_have_ended_despite_open_history() {
    let mut state = alternating();
    state.pending_deliveries.last_mut().unwrap().opening_ended = true;
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &super::fixture_evaluator()).unwrap();
    store.save(&state).unwrap();
    let reloaded = store.load().unwrap();
    assert!(!reloaded.requires_replacement);
    assert_eq!(reloaded.state, state);
}

#[tokio::test]
async fn alternating_openings_round_trip_with_partial_acknowledgements_and_route_changes() {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &super::fixture_evaluator()).unwrap();
    let round_trip = |state: DeduplicationState| {
        store.save(&state).unwrap();
        let reloaded = store.load().unwrap();
        assert!(!reloaded.requires_replacement);
        assert_eq!(reloaded.state, state);
        reloaded.state
    };
    let triggers = NotificationRoute {
        name: "primary".into(),
        sink: "custom-test".into(),
        categories: [AlertCategory::EvidenceAvailability].into(),
        min_severity: AlertSeverity::Warning,
        send_resolutions: false,
        settings: serde_json::json!({"credential":"test"}),
    };
    let mut routes = [
        triggers.clone(),
        NotificationRoute { name: "backup".into(), ..triggers.clone() },
        NotificationRoute {
            name: "recoveries".into(),
            min_severity: AlertSeverity::Critical,
            send_resolutions: true,
            ..triggers
        },
    ];
    let notifier = Notifier::new().with_sink(Arc::new(CustomSink));
    let credentials = StaticSecretCredentials::single("test", "token");
    let evaluator = AlertEvaluator::new(Default::default()).unwrap();
    let mut minute = 0;
    let mut stage = |states: &[&str], state: DeduplicationState, routes: &[NotificationRoute]| {
        notifier.validate_routes(routes, &credentials).unwrap();
        let mut batch = AlertBatchInput { evaluated_at: STAMP.into(), ..Default::default() };
        for observation in states {
            minute += 1;
            let mut item = sample_availability(&format!("2026-11-25T11:{minute:02}:00Z"));
            if *observation == "observed" {
                item.state = "observed".into();
                item.input_read_complete = true;
                item.context_issues.clear();
            }
            batch.availability.push(item);
        }
        let (_, queued) =
            evaluator.evaluate_for_routes(batch.validate_history_keys().unwrap(), state, &notifier, routes).unwrap();
        round_trip(queued)
    };
    let dispatch = async |mut state: DeduplicationState, routes: &[NotificationRoute], transport: RecordedTransport| {
        notifier.dispatch_pending(&mut state, routes, &credentials, &transport, &CancellationToken::new()).await;
        round_trip(state)
    };
    let check = |state: &DeduplicationState, expected: &[(&str, bool)], delivered| {
        let pending: Vec<_> = state.pending_deliveries.iter().map(|d| (d.route.as_str(), d.opening_ended)).collect();
        assert_eq!(pending, expected);
        assert_eq!(state.availability["res-2"].delivered, delivered);
    };
    let offline = || Err(Error::internal("offline"));
    let state = stage(&["stale", "observed", "stale", "observed", "stale"], Default::default(), &routes);
    let state = dispatch(state, &routes, RecordedTransport::with_replies([offline(), offline()])).await;
    check(
        &state,
        &[
            ("primary", true),
            ("backup", true),
            ("primary", true),
            ("backup", true),
            ("primary", false),
            ("backup", false),
        ],
        false,
    );

    routes[1].name = "replacement".into();
    let state = stage(&[], state, &routes);
    check(&state, &[("primary", true), ("primary", true), ("primary", false)], false);
    let partial = RecordedTransport::with_replies([Ok(OutboundHttpResponse { status: 200, body: vec![] }), offline()]);
    let state = dispatch(state, &routes, partial).await;
    check(&state, &[("primary", true), ("primary", false)], false);

    let state = stage(&["observed", "stale"], state, &routes);
    let state = dispatch(state, &routes, RecordedTransport::with_replies([offline()])).await;
    check(&state, &[("primary", true), ("primary", true), ("primary", false)], true);
    let state = stage(&[], state, &routes);
    let state = dispatch(state, &routes, RecordedTransport::default()).await;
    check(&state, &[], true);
}
