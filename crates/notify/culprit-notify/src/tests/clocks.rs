use super::{
    AlertBatchInput, AlertEvaluationPolicy, AlertEvaluator, AlertTransition, AvailabilityAlertInput,
    DeduplicationState, DeduplicationStore, DurableFileDeduplicationStore, fixture_evaluator, sample_availability,
    sample_finding, sample_incident, sample_regression,
};

const BEFORE: &str = "2026-11-25T11:59:00Z";
const NOON: &str = "2026-11-25T12:00:00Z";
const OFFSET: &str = "2026-11-25T13:00:00.000+01:00";
const LATER: &str = "2026-11-25T12:04:00Z";

fn findings(stamps: &[&str]) -> AlertBatchInput {
    AlertBatchInput {
        evaluated_at: LATER.into(),
        findings: stamps.iter().map(|stamp| sample_finding("slow", stamp)).collect(),
        ..Default::default()
    }
}

fn healthy(stamp: &str) -> AvailabilityAlertInput {
    AvailabilityAlertInput {
        state: "observed".into(),
        input_read_complete: true,
        context_issues: vec![],
        ..sample_availability(stamp)
    }
}

fn availability(rows: Vec<AvailabilityAlertInput>) -> AlertBatchInput {
    AlertBatchInput { evaluated_at: LATER.into(), availability: rows, ..Default::default() }
}

#[test]
fn windows_are_distinct_instants_in_observation_order() {
    let evaluator = fixture_evaluator();
    let mut baseline = DeduplicationState::default();
    let events = evaluator.evaluate(&findings(&[BEFORE, NOON]), &mut baseline).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].observed_at, NOON);
    for order in [[OFFSET, BEFORE, NOON], [BEFORE, NOON, OFFSET], [NOON, OFFSET, BEFORE]] {
        let mut state = DeduplicationState::default();
        assert_eq!(evaluator.evaluate(&findings(&order), &mut state).unwrap(), events);
        assert_eq!(state, baseline);
    }
}

#[test]
fn regression_novelty_uses_the_first_observation_across_permutations_and_restart() {
    let evaluator = fixture_evaluator();
    let backfill = "2026-11-25T11:03:59Z";
    let recent = |stamp| {
        let mut row = sample_regression(stamp);
        row.regression_id = "recent".into();
        row
    };
    let mut same_instant = recent(NOON);
    same_instant.query_sql = None;
    let mut batch = AlertBatchInput {
        evaluated_at: LATER.into(),
        regressions: vec![
            sample_regression(LATER),
            recent(LATER),
            sample_regression(backfill),
            recent(OFFSET),
            same_instant,
        ],
        ..Default::default()
    };
    let mut state = DeduplicationState::default();
    let events = evaluator.evaluate(&batch, &mut state).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].observed_at, NOON);
    assert!(events[0].culprit_query.is_none());
    assert_eq!(state.regressions["res-1"][&batch.regressions[0].regression_id], backfill);
    assert_eq!(state.regressions["res-1"]["recent"], NOON);

    batch.regressions.reverse();
    let mut reversed = DeduplicationState::default();
    assert_eq!(evaluator.evaluate(&batch, &mut reversed).unwrap(), events);
    assert_eq!(reversed, state);

    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &evaluator).unwrap();
    store.save(&state).unwrap();
    let mut loaded = store.load().unwrap().state;
    batch.regressions = vec![sample_regression(LATER), recent(LATER)];
    assert!(evaluator.evaluate(&batch, &mut loaded).unwrap().is_empty());
    assert_eq!(loaded, state);
}

#[test]
fn complete_inactive_windows_break_a_streak_before_the_next_observation() {
    let evaluator = fixture_evaluator();
    let mut batch = findings(&[LATER, OFFSET, BEFORE]);
    batch.assessed_finding_resources.insert("res-1".into());
    batch.findings[1].inactive = true;
    let mut combined = DeduplicationState::default();
    assert!(evaluator.evaluate(&batch, &mut combined).unwrap().is_empty());
    assert_eq!(combined.findings["res-1"][&batch.findings[0].finding_id].consecutive_windows, 1);

    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &evaluator).unwrap();
    let mut separate = DeduplicationState::default();
    for index in [2, 1, 0] {
        let single = AlertBatchInput { findings: vec![batch.findings[index].clone()], ..batch.clone() };
        assert!(evaluator.evaluate(&single, &mut separate).unwrap().is_empty());
        store.save(&separate).unwrap();
        let loaded = store.load().unwrap();
        assert!(!loaded.requires_replacement);
        separate = loaded.state;
    }
    assert!(evaluator.evaluate(&batch, &mut separate).unwrap().is_empty());
    assert_eq!(combined, separate);
}

#[test]
fn partial_or_contradictory_evidence_cannot_clear_a_finding() {
    let evaluator = fixture_evaluator();
    for complete in [false, true] {
        let mut batch = findings(&[BEFORE, NOON, LATER]);
        batch.findings[1].inactive = true;
        if complete {
            batch.assessed_finding_resources.insert("res-1".into());
            batch.findings.push(sample_finding("slow", OFFSET));
        }
        let mut state = DeduplicationState::default();
        let events = evaluator.evaluate(&batch, &mut state).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].observed_at, if complete { NOON } else { LATER });
        batch.findings.reverse();
        let mut reversed = DeduplicationState::default();
        assert_eq!(evaluator.evaluate(&batch, &mut reversed).unwrap(), events);
        assert_eq!(reversed, state);
    }
}

#[test]
fn same_instant_copies_route_identically_regardless_of_input_order() {
    let evaluator = fixture_evaluator();
    let mut batch = findings(&[BEFORE, OFFSET, NOON]);
    batch.findings[1].title = "alternate title".into();
    batch.findings[1].environment = Some("alternate".into());
    batch.availability = vec![sample_availability(OFFSET), sample_availability(NOON)];
    batch.availability[1].connection_alias = "another".into();
    let mut state = DeduplicationState::default();
    let events = evaluator.evaluate(&batch, &mut state).unwrap();
    assert_eq!(events.len(), 2);
    batch.findings.reverse();
    batch.availability.reverse();
    let mut reversed = DeduplicationState::default();
    assert_eq!(evaluator.evaluate(&batch, &mut reversed).unwrap(), events);
    assert_eq!(reversed, state);
}

#[test]
fn finding_recovery_preserves_the_observation_that_opened_the_alert_across_restart() {
    let evaluator = fixture_evaluator();
    let mut windows = findings(&[BEFORE, NOON, LATER]);
    for index in [0, 2] {
        let other = &mut windows.findings[index];
        other.connection_alias = "orders-stage".into();
        other.environment = Some("staging".into());
        other.database_name = None;
        other.title = "preliminary".into();
    }

    let mut state = DeduplicationState::default();
    let opened = evaluator.evaluate(&windows, &mut state).unwrap();
    assert_eq!(opened.len(), 1);
    let opening = &opened[0];
    assert_eq!(opening.transition, AlertTransition::Triggered);
    assert_eq!(opening.observed_at, NOON);
    assert_eq!(opening.environment.as_deref(), Some("production"));
    assert!(opening.database_name.is_some());

    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &evaluator).unwrap();
    store.save(&state).unwrap();
    let mut restored = store.load().unwrap().state;
    let tracked = &restored.findings["res-1"][&windows.findings[1].finding_id];
    assert_eq!(tracked.last_window_until, LATER);
    assert_eq!(tracked.consecutive_windows, 3);
    assert_eq!(tracked.resource_alias, windows.findings[1].connection_alias);
    assert_eq!(tracked.headline, windows.findings[1].title);

    let cleared = AlertBatchInput {
        evaluated_at: "2026-11-25T12:05:00Z".into(),
        assessed_finding_resources: ["res-1".into()].into(),
        ..Default::default()
    };
    let limited = AlertEvaluator::new_in(Default::default(), super::postgres_only()).unwrap();
    let refused = limited.evaluate(&cleared, &mut restored).unwrap_err();
    assert_eq!(refused.code, culprit_model::ErrorCode::InvalidInput);
    assert_eq!(restored, state);
    let closed = evaluator.evaluate(&cleared, &mut restored).unwrap();
    assert_eq!(closed.len(), 1);
    let recovery = &closed[0];
    assert_eq!(recovery.transition, AlertTransition::Resolved);
    assert_eq!(recovery.observed_at, cleared.evaluated_at);
    assert_eq!(recovery.dedup_key, opening.dedup_key);
    assert_eq!(recovery.environment, opening.environment);
    assert_eq!(recovery.database_name, opening.database_name);
    assert_eq!(recovery.engine, opening.engine);
    assert!(recovery.culprit_query.is_none());
}

#[test]
fn an_unrelated_finding_cannot_make_an_old_inactive_observation_current() {
    let evaluator = fixture_evaluator();
    let mut state = DeduplicationState::default();
    evaluator.evaluate(&findings(&[BEFORE, NOON]), &mut state).unwrap();
    let mut batch = findings(&[BEFORE, LATER]);
    batch.assessed_finding_resources.insert("res-1".into());
    batch.findings[0].inactive = true;
    batch.findings[1].finding_id = "another".into();
    assert!(evaluator.evaluate(&batch, &mut state).unwrap().is_empty());
    assert!(state.findings["res-1"][&batch.findings[0].finding_id].alerted);
}

#[test]
fn replay_across_restart_cannot_page_or_recover_from_older_or_equivalent_observations() {
    let evaluator = fixture_evaluator();
    let dir = tempfile::tempdir().unwrap();
    let mut state = DeduplicationState::default();
    let mut batch = findings(&[OFFSET, NOON, "2026-11-25T12:00:00.000Z"]);
    batch.availability = vec![sample_availability(OFFSET)];
    assert_eq!(evaluator.evaluate(&batch, &mut state).unwrap().len(), 1);
    let tracked = state.findings.get_mut("res-1").unwrap().values_mut().next().unwrap();
    assert_eq!(tracked.last_window_until, NOON);
    assert_eq!(tracked.consecutive_windows, 1);
    assert_eq!(state.availability["res-2"].updated_at, NOON);

    // Replay compares instants even when a timestamp has a different offset.
    tracked.last_window_until = OFFSET.into();
    state.availability.get_mut("res-2").unwrap().updated_at = OFFSET.into();
    DurableFileDeduplicationStore::open(dir.path(), &evaluator).unwrap().save(&state).unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &evaluator).unwrap();
    let mut loaded = store.load().unwrap().state;
    for at in [NOON, BEFORE, OFFSET] {
        let mut replay = findings(&[at]);
        replay.availability = vec![healthy(at)];
        assert!(evaluator.evaluate(&replay, &mut loaded).unwrap().is_empty());
        assert_eq!(loaded, state);
    }

    let mut fresh = findings(&[LATER]);
    fresh.availability = vec![healthy(LATER)];
    let events = evaluator.evaluate(&fresh, &mut loaded).unwrap();
    let transitions: Vec<_> = events.iter().map(|event| event.transition).collect();
    assert_eq!(transitions, [AlertTransition::Triggered, AlertTransition::AvailabilityRecovered]);
    assert!(evaluator.evaluate(&fresh, &mut loaded).unwrap().is_empty());
    assert_eq!(loaded.availability["res-2"].updated_at, LATER);
    assert!(!loaded.availability["res-2"].degraded);
}

#[test]
fn a_complete_assessment_must_be_newer_to_resolve_and_prevents_reopening_on_replay() {
    let evaluator =
        AlertEvaluator::new(AlertEvaluationPolicy { min_consecutive_windows: 1, ..Default::default() }).unwrap();
    let mut state = DeduplicationState::default();
    let opening = findings(&[NOON]);
    assert_eq!(evaluator.evaluate(&opening, &mut state).unwrap().len(), 1);
    let mut assessment = AlertBatchInput { assessed_finding_resources: ["res-1".into()].into(), ..Default::default() };
    for at in [BEFORE, OFFSET] {
        assessment.evaluated_at = at.into();
        assert!(evaluator.evaluate(&assessment, &mut state).unwrap().is_empty());
        assert!(state.findings.contains_key("res-1"));
    }
    assessment.evaluated_at = LATER.into();
    let resolved = evaluator.evaluate(&assessment, &mut state).unwrap();
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].transition, AlertTransition::Resolved);
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &evaluator).unwrap();
    store.save(&state).unwrap();
    let path = dir.path().join("notify-dedup.json");
    let bytes = std::fs::read(&path).unwrap();
    let mut saved: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(saved["format"], "culprit.notify.v5");
    assert_eq!(saved["state"]["assessed_until"]["res-1"], LATER);
    let mut replayed = store.load().unwrap().state;
    saved["format"] = "culprit.notify.v4".into();
    std::fs::write(&path, serde_json::to_vec(&saved).unwrap()).unwrap();
    assert!(store.load().unwrap().requires_replacement);
    assert!(evaluator.evaluate(&opening, &mut replayed).unwrap().is_empty());
    assert_eq!(replayed, state);
    assert!(state.findings.is_empty());
}

#[test]
fn unknown_policy_values_cannot_count_as_absence_or_commit_a_partial_batch() {
    let evaluator = fixture_evaluator();
    let mut state = DeduplicationState::default();
    evaluator.evaluate(&findings(&[BEFORE, NOON]), &mut state).unwrap();
    let prior = state.clone();
    let mut invalid = findings(&[LATER]);
    invalid.incidents.push(sample_incident("1", "active", NOON, NOON));
    invalid.assessed_finding_resources.insert("res-1".into());
    invalid.findings[0].severity = "urgent".into();
    assert!(evaluator.evaluate(&invalid, &mut state).is_err());
    invalid.findings[0].severity = "high".into();
    invalid.findings[0].actionability = "unknown".into();
    assert!(evaluator.evaluate(&invalid, &mut state).is_err());
    assert_eq!(prior, state);
    assert!(
        AlertEvaluator::new(AlertEvaluationPolicy { novelty_horizon_seconds: u64::MAX, ..Default::default() }).is_err()
    );
}

#[test]
fn availability_is_ordered_and_degradation_wins_same_time_conflicts() {
    let evaluator = fixture_evaluator();
    let mut expected = DeduplicationState::default();
    let events = evaluator.evaluate(&availability(vec![sample_availability(NOON)]), &mut expected).unwrap();
    for rows in [
        vec![healthy(BEFORE), sample_availability(NOON)],
        vec![sample_availability(NOON), healthy(BEFORE)],
        vec![sample_availability(OFFSET), healthy(NOON)],
        vec![healthy(OFFSET), sample_availability(NOON)],
    ] {
        let mut state = DeduplicationState::default();
        assert_eq!(evaluator.evaluate(&availability(rows), &mut state).unwrap(), events);
        assert_eq!(state, expected);
    }
    let mut state = DeduplicationState::default();
    assert!(evaluator.evaluate(&availability(vec![healthy(NOON)]), &mut state).unwrap().is_empty());
    assert_eq!(evaluator.evaluate(&availability(vec![sample_availability(OFFSET)]), &mut state).unwrap(), events);
    assert!(evaluator.evaluate(&availability(vec![healthy(BEFORE)]), &mut state).unwrap().is_empty());
    assert_eq!(state, expected);
}

#[test]
fn malformed_source_clocks_refuse_the_whole_batch_without_advancing_history() {
    let evaluator = fixture_evaluator();
    let mut state = DeduplicationState::default();
    evaluator.evaluate(&availability(vec![sample_availability(BEFORE)]), &mut state).unwrap();
    let prior = state.clone();
    for invalid in ["", "yesterday", "bad\tstamp"] {
        for (until, observed) in [(invalid, NOON), (NOON, invalid)] {
            let mut batch = availability(vec![healthy(observed)]);
            batch.incidents.push(sample_incident("1", "active", BEFORE, until));
            let error = evaluator.evaluate(&batch, &mut state).unwrap_err();
            assert_eq!(error.message, culprit_model::t!("notify.config.invalid_timestamp"));
            assert_eq!(state, prior);
        }
    }
}

#[test]
fn an_older_incident_cannot_reopen_after_explicit_resolution() {
    let evaluator = fixture_evaluator();
    let mut state = DeduplicationState::default();
    let mut batch = AlertBatchInput {
        evaluated_at: LATER.into(),
        incidents: vec![
            sample_incident("2", "resolved", BEFORE, LATER),
            sample_incident("1", "active", BEFORE, OFFSET),
        ],
        ..Default::default()
    };
    let events = evaluator.evaluate(&batch, &mut state).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].observed_at, NOON);
    assert_eq!(events[1].transition, AlertTransition::Resolved);
    batch.incidents.remove(0);
    assert!(evaluator.evaluate(&batch, &mut state).unwrap().is_empty());
    assert_eq!(state.episodes.values().next().unwrap().updated_at, LATER);
}
