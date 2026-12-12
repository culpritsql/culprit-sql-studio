use super::{
    AlertBatchInput, AlertEvaluationPolicy, AlertEvaluator, AlertTransition, DeduplicationState, DeduplicationStore,
    DurableFileDeduplicationStore, IncidentAlertInput, SanitizedAlertEvent, sample_incident,
};

const STAMP: &str = "2026-11-25T12:00:00Z";
const INCIDENTS: [(&str, &str, &str); 2] = [
    ("a|b", "c", "culprit:incident:7fe3cdafdb183f95320fedfdc68536ed"),
    ("a", "b|c", "culprit:incident:2d226b0c2c2d01203533e59efd4aa202"),
];

fn observe(state: &mut DeduplicationState, index: usize, lifecycle: &str) -> Vec<SanitizedAlertEvent> {
    let (target, scope, _) = INCIDENTS[index];
    let incident = IncidentAlertInput {
        target_id: target.into(),
        original_scope_id: scope.into(),
        ..sample_incident("1", lifecycle, STAMP, STAMP)
    };
    let batch = AlertBatchInput { evaluated_at: STAMP.into(), incidents: vec![incident], ..Default::default() };
    AlertEvaluator::new(AlertEvaluationPolicy::default()).unwrap().evaluate(&batch, state).unwrap()
}

#[test]
fn colliding_incidents_trigger_and_resolve_independently_across_reload() {
    let dir = tempfile::tempdir().unwrap();
    let store = DurableFileDeduplicationStore::open(dir.path(), &super::fixture_evaluator()).unwrap();
    let mut state = DeduplicationState::default();
    for (index, (_, _, key)) in INCIDENTS.iter().enumerate() {
        let opened = observe(&mut state, index, "active");
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].transition, AlertTransition::Triggered);
        assert_eq!(opened[0].dedup_key, *key);
    }
    store.save(&state).unwrap();
    let mut loaded = store.load().unwrap();
    assert!(!loaded.requires_replacement);
    assert_eq!(loaded.state, state);
    for (index, (_, _, key)) in INCIDENTS.iter().enumerate().rev() {
        assert!(observe(&mut loaded.state, index, "active").is_empty());
        let cleared = observe(&mut loaded.state, index, "resolved");
        assert_eq!(cleared.len(), 1);
        assert_eq!(cleared[0].transition, AlertTransition::Resolved);
        assert_eq!(cleared[0].dedup_key, *key);
        assert!(observe(&mut loaded.state, index, "resolved").is_empty());
    }
}

#[test]
fn clearing_an_untracked_incident_cannot_resolve_its_neighbour() {
    let mut state = DeduplicationState::default();
    assert_eq!(observe(&mut state, 0, "active").len(), 1);
    let cleared = observe(&mut state, 1, "resolved");
    assert!(cleared.is_empty(), "cleared {:?}", cleared[0].dedup_key);
    assert_eq!(observe(&mut state, 0, "resolved")[0].dedup_key, INCIDENTS[0].2);
}
