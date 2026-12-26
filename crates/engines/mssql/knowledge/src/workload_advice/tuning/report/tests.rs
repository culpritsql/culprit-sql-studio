use super::*;
use crate::workload_advice::originals::TuningPlanStatistics;
use culprit_model::{Counter, SourceId, plan::DefinitionPayload, time::ResetMarker};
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

fn advice(name: &str, state: &str, score: Option<u8>) -> NativeTuningRecommendation {
    let nothing_counted =
        TuningPlanStatistics { plan_id: None, executions: None, aborted: None, avg_cpu_us: None, stdev_cpu_us: None };
    NativeTuningRecommendation {
        plan_scope: QueryStoreScope::Local,
        name: name.into(),
        kind: "FORCE_LAST_GOOD_PLAN".into(),
        reason: None,
        state: Some(state.into()),
        state_reason: None,
        score,
        query_id: Some("11".into()),
        regressed: nothing_counted.clone(),
        recommended: nothing_counted,
        script: DefinitionPayload::for_native_display("SELECT 1".into()),
        index: None,
        valid_since_without_offset: None,
        last_refresh_without_offset: None,
        applied_without_offset: None,
        valid_since_utc_estimate: None,
        applied_utc_estimate: None,
        last_execution_at: None,
        is_executable: Some(true),
        is_revertable: Some(true),
    }
}

/// A text shows the first entries only. The server gives each piece of advice a score from 0 to 100.
#[test]
fn the_best_advice_that_nobody_followed_comes_first_and_then_what_the_server_could_not_apply() {
    let plan = |plan_id: &str, failures| NativeForcedPlan {
        plan_id: plan_id.into(),
        failures: Counter::new(failures),
        ..forced(QueryStoreScope::Local)
    };
    let (works, fails, fails_often) = (plan("1", 0), plan("2", 3), plan("3", 40));
    let advised = [
        advice("a-old", "Expired", Some(99)),
        advice("b-unrated", "Active", None),
        advice("c-low", "Active", Some(12)),
        advice("d-high", "Active", Some(87)),
    ];
    let plans = [&works, &fails, &fails_often].map(|plan| Some((SOURCE, TuningEvidence::ForcedPlan(plan))));
    let rows = plans.into_iter().chain(advised.iter().map(|row| Some(("advice", TuningEvidence::Recommendation(row)))));
    let rows: Vec<_> = rows.collect();
    let sources = [SOURCE, "advice"].map(|source| SourceOutcome {
        source: SourceId::parse(source).unwrap(),
        state: SourceState::Collected,
        reason: None,
    });
    let report = explain(rows.into_iter(), &sources).unwrap();
    let order: Vec<_> = report.entries.iter().map(|entry| entry.observation_key.as_str()).collect();
    let expected = [&advised[3], &advised[2], &advised[1]].map(|row| TuningEvidence::Recommendation(row).key());
    let failed = [&fails_often, &fails].map(|row| TuningEvidence::ForcedPlan(row).key());
    let rest = [TuningEvidence::Recommendation(&advised[0]).key(), TuningEvidence::ForcedPlan(&works).key()];
    assert_eq!(order, [&expected[..], &failed, &rest].concat());
}
