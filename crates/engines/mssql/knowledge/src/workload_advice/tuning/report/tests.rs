use super::*;
use culprit_model::{Counter, SourceId, time::ResetMarker};
use culprit_mssql_portable::reports::tuning::QueryStoreScope;

const SOURCE: &str = "forced plans";

fn forced(plan_scope: QueryStoreScope) -> NativeForcedPlan {
    NativeForcedPlan {
        plan_scope,
        query_id: "3".into(),
        plan_id: "9".into(),
        failures: Counter::new(9_007_199_254_740_993),
        last_failure_reason: Some("NO_PLAN".into()),
        last_execution_at: None,
        forcing: None,
        reset: ResetMarker::Unknown,
    }
}

fn explained(plans: &[&NativeForcedPlan], state: SourceState) -> Result<TuningReport> {
    let rows = plans.iter().map(|plan| Some((SOURCE, TuningEvidence::ForcedPlan(plan))));
    explain(rows, &[SourceOutcome { source: SourceId::parse(SOURCE).unwrap(), state, reason: None }])
}

#[test]
fn independent_native_scope_and_exact_counter_arguments_do_not_authorize_a_command_or_workload_join() {
    let (original, known) =
        (forced(QueryStoreScope::Unknown), forced(QueryStoreScope::ReplicaGroup { id: "7".into() }));
    let report = explained(&[&original, &known], SourceState::Partial).unwrap();
    assert_eq!(report.entries.len(), 2);
    assert!(report.entries.iter().any(|entry| entry.scope == Some(QueryStoreScope::Unknown)));
    let serialized = serde_json::to_string(&report).unwrap();
    assert!(serialized.contains("9007199254740993"));
    assert!(!serialized.contains("fix_sql") && !serialized.contains("EXEC "));
    let scope = message!("view.tuning.limit.scope");
    assert!(report.limitations.iter().any(|text| text.source() == Some(&scope)));
}

#[test]
fn empty_unavailable_and_partial_sources_keep_their_distinct_outcomes() {
    for state in [SourceState::Empty, SourceState::Unavailable, SourceState::Partial, SourceState::NotApplicable] {
        let report = explained(&[], state).unwrap();
        assert!(report.entries.is_empty());
        assert_eq!(report.sources[0].state, state);
    }
    assert!(explained(&[], SourceState::Collected).is_err());
}

#[test]
fn contradictory_source_states_and_duplicate_native_keys_are_rejected() {
    let row = forced(QueryStoreScope::Local);
    assert!(explained(&[&row], SourceState::Unavailable).is_err());
    assert!(explained(&[&row, &row], SourceState::Partial).is_err());
}
