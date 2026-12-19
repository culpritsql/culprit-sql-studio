use super::{
    AlertBatchInput, AlertCategory, AlertEvaluationPolicy, AlertEvaluator, AlertTransition, DeduplicationState,
    DeduplicationStore, DurableFileDeduplicationStore, FindingAlertInput, RegressionAlertInput, SanitizedAlertEvent,
    deterministic_dedup_key, sample_finding, sample_incident, sample_regression, store,
};
use culprit_model::ErrorCode;

const STAMP: &str = "2026-11-25T12:00:00Z";
pub(super) const INVALID_PAIRS: [(&str, &str); 4] =
    [("", "slow"), ("org|shop", ""), ("org\nshop", "slow"), ("shop", "bad\tid")];

fn finding(resource: &str, id: &str) -> FindingAlertInput {
    FindingAlertInput { resource_id: resource.into(), finding_id: id.into(), ..sample_finding("Slow orders", STAMP) }
}

fn evaluate(state: &mut DeduplicationState, batch: AlertBatchInput) -> Vec<SanitizedAlertEvent> {
    let policy = AlertEvaluationPolicy { min_consecutive_windows: 1, ..Default::default() };
    let evaluated_at = if batch.findings.is_empty() { "2026-11-25T12:01:00Z" } else { STAMP };
    AlertEvaluator::new(policy)
        .unwrap()
        .evaluate(&AlertBatchInput { evaluated_at: evaluated_at.into(), ..batch }, state)
        .unwrap()
}

fn assert_resolves_only_assessed_resource(order: [&str; 2]) {
    let mut state = DeduplicationState::default();
    let triggered = evaluate(
        &mut state,
        AlertBatchInput {
            findings: vec![finding("org|shop", "slow"), finding("org", "slow")],
            assessed_finding_resources: ["org|shop".into(), "org".into()].into(),
            ..Default::default()
        },
    );
    assert_eq!(triggered.len(), 2);
    for resource in order {
        let batch = AlertBatchInput { assessed_finding_resources: [resource.into()].into(), ..Default::default() };
        let events = evaluate(&mut state, batch.clone());
        let resolutions: Vec<_> = events.iter().map(|event| (event.transition, event.dedup_key.clone())).collect();
        assert_eq!(
            resolutions,
            [(AlertTransition::Resolved, deterministic_dedup_key(AlertCategory::HighFinding, &[resource, "slow"]))]
        );
        assert!(evaluate(&mut state, batch).is_empty());
    }
}

#[test]
fn assessing_org_first_resolves_only_its_finding() {
    assert_resolves_only_assessed_resource(["org", "org|shop"]);
}

#[test]
fn assessing_org_shop_first_resolves_only_its_finding() {
    assert_resolves_only_assessed_resource(["org|shop", "org"]);
}

#[test]
fn a_damaged_finding_record_cannot_resolve_another_resources_alert() {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &super::fixture_evaluator()).unwrap();
    let mut state = DeduplicationState::default();
    let opened = evaluate(
        &mut state,
        AlertBatchInput { findings: vec![finding("org", "slow"), finding("org|shop", "slow")], ..Default::default() },
    );
    assert_eq!(opened.len(), 2);
    store.save(&state).unwrap();
    let clean = store.load().unwrap();
    assert!(!clean.requires_replacement);
    assert_eq!(clean.state, state);

    let path = dir.path().join("notify-dedup.json");
    let mut journal: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    journal["state"]["findings"]["org"]["slow"]["dedup_key"] = serde_json::json!(opened[1].dedup_key);
    std::fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
    let mut damaged = store.load().unwrap();
    let events = evaluate(
        &mut damaged.state,
        AlertBatchInput {
            findings: vec![finding("org|shop", "slow")],
            assessed_finding_resources: ["org".into(), "org|shop".into()].into(),
            ..Default::default()
        },
    );
    let resolutions: Vec<_> = events
        .iter()
        .filter(|event| event.transition == AlertTransition::Resolved)
        .map(|event| event.dedup_key.as_str())
        .collect();
    assert!(resolutions.is_empty(), "damaged history resolved {resolutions:?}");
    assert!(damaged.requires_replacement);
}

// Equal instants are emitted in identity order, independent of input order.
const PAIRS: [(&str, &str); 2] = [("a", "b|c"), ("a|b", "c")];

fn assert_independent_triggers(expected_keys: [&str; 2], batch: AlertBatchInput) -> DeduplicationState {
    let mut state = DeduplicationState::default();
    let events = evaluate(&mut state, batch.clone());
    let triggered: Vec<_> = events.iter().map(|event| (event.transition, event.dedup_key.as_str())).collect();
    assert_eq!(triggered, expected_keys.map(|key| (AlertTransition::Triggered, key)));

    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &super::fixture_evaluator()).unwrap();
    store.save(&state).unwrap();
    let loaded = store.load().unwrap();
    assert!(!loaded.requires_replacement);
    let mut replayed = loaded.state.clone();
    assert!(evaluate(&mut replayed, batch).is_empty());
    assert_eq!(replayed, loaded.state);
    loaded.state
}

#[test]
fn finding_pairs_with_the_same_joined_text_trigger_independently() {
    let expected_keys = [
        "culprit:high-finding:3eb6dcfe000320e9b46ea779273d5e12",
        "culprit:high-finding:26e03ed9be023298bc1125157d603237",
    ];
    let mut state = assert_independent_triggers(
        expected_keys,
        AlertBatchInput {
            findings: PAIRS.into_iter().rev().map(|(resource, id)| finding(resource, id)).collect(),
            ..Default::default()
        },
    );
    for ((resource, id), expected_key) in PAIRS.into_iter().zip(expected_keys) {
        assert!(state.findings[resource][id].alerted);
        let events = evaluate(
            &mut state,
            AlertBatchInput { assessed_finding_resources: [resource.into()].into(), ..Default::default() },
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].transition, AlertTransition::Resolved);
        assert_eq!(events[0].dedup_key, expected_key);
    }
}

#[test]
fn regression_pairs_with_the_same_joined_text_trigger_independently() {
    let state = assert_independent_triggers(
        ["culprit:regression:7649c3d946860835562165a4250ac5d8", "culprit:regression:08e92cd376b5c4f3755f092cce61762a"],
        AlertBatchInput {
            regressions: PAIRS
                .into_iter()
                .rev()
                .map(|(resource, id)| RegressionAlertInput {
                    resource_id: resource.into(),
                    regression_id: id.into(),
                    ..sample_regression(STAMP)
                })
                .collect(),
            ..Default::default()
        },
    );
    for (resource, id) in PAIRS {
        assert_eq!(state.regressions[resource][id], STAMP);
    }
}

#[test]
fn each_history_id_must_be_valid_before_evaluation() {
    let evaluator = AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap();
    for (resource, id) in INVALID_PAIRS {
        let regression =
            RegressionAlertInput { resource_id: resource.into(), regression_id: id.into(), ..sample_regression(STAMP) };
        for batch in [
            AlertBatchInput { findings: vec![finding(resource, id)], ..Default::default() },
            AlertBatchInput { regressions: vec![regression], ..Default::default() },
        ] {
            let batch = AlertBatchInput {
                evaluated_at: STAMP.into(),
                incidents: vec![sample_incident("1", "active", STAMP, STAMP)],
                ..batch
            };
            let mut state = DeduplicationState::default();
            assert_eq!(evaluator.evaluate(&batch, &mut state).unwrap_err().code, ErrorCode::InvalidInput);
            assert_eq!(state, DeduplicationState::default());
        }
    }
}

#[test]
fn eviction_counts_records_across_resources_and_removes_the_oldest() {
    let mut state = DeduplicationState::default();
    let recent = (0..store::MAX_TRACKED_KEYS).map(|i| (format!("q{i}"), STAMP.to_owned())).collect();
    state.regressions.insert("org".into(), recent);
    state.regressions.insert("org|shop".into(), [("q0".into(), STAMP.into())].into());
    state.regressions.insert("warehouse".into(), [("q1".into(), "2026-11-25T11:00:00Z".into())].into());
    state.enforce_bounds().unwrap();
    assert!(!state.regressions.contains_key("warehouse"));
    assert_eq!(state.regressions["org"].len(), store::MAX_TRACKED_KEYS - 1);
    assert!(!state.regressions["org"].contains_key("q0"));
    assert_eq!(state.regressions["org|shop"]["q0"], STAMP);
}
