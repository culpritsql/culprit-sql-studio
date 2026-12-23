//! When a plan replaced a faster one, and when the statement is as fast as before.
use super::{recovery_problem, replaced_plan};
use crate::tests::healthy;
use culprit_check_kit::test_support::ScanFixture;
use culprit_model::{
    SourceOutcome, SourceState, WorkloadKind,
    reports::digest::PlanBaseline,
    workload::{PlanVariant, QueryStat, Workload},
};

const BEFORE: (&str, &str) = ("2026-10-11T07:44:00Z", "2026-10-11T10:44:00Z");
const AFTER: (&str, &str) = ("2026-10-11T10:46:00Z", "2026-10-11T11:59:00Z");

fn plan(id: &str, executions: f64, mean_time_ms: f64, (first, last): (&str, &str)) -> PlanVariant {
    serde_json::from_value(serde_json::json!({
        "id": id, "executions": executions, "total_time_ms": executions * mean_time_ms,
        "mean_time_ms": mean_time_ms, "first_seen": first, "last_seen": last, "is_forced": false
    }))
    .unwrap()
}

/// Query 8 ran with plan 8, and then 6.7 times slower with plan 47.
fn replaced() -> QueryStat {
    let plans = vec![plan("8", 200.0, 9.0, BEFORE), plan("47", 100.0, 60.0, AFTER)];
    statement(plans).queries.remove(0)
}

fn statement(plans: Vec<PlanVariant>) -> Workload {
    let scan = healthy()
        .query("8", "SELECT total FROM app.orders WHERE customer_id = @p0", |query| query.plans = plans)
        .workload(|workload| workload.kind = Some(WorkloadKind::IntervalHistory))
        .admit();
    scan.base().fields().workload.clone().unwrap()
}

/// Whether the plan that ran last replaced the first one, after a change to either.
fn replaces(change: impl FnOnce(&mut PlanVariant, &mut PlanVariant)) -> bool {
    let mut query = replaced();
    let [before, after] = query.plans.as_mut_slice() else { unreachable!() };
    change(before, after);
    replaced_plan(query.workload_plans()).is_some()
}

#[test]
fn a_replacement_needs_distinct_plan_ids_and_chronological_intervals() {
    let query = replaced();
    assert!(replaced_plan(query.workload_plans()).is_some());
    let mut same = query.clone();
    same.plans[1].id = same.plans[0].id.clone();
    assert!(replaced_plan(same.workload_plans()).is_none());
    for index in 0..query.plans.len() {
        let mut changed = query.clone();
        let plan = &mut changed.plans[index];
        std::mem::swap(&mut plan.first_seen, &mut plan.last_seen);
        assert!(replaced_plan(changed.workload_plans()).is_none());
    }
}

#[test]
fn unforced_advice_requires_native_false_for_both_observed_plans() {
    let query = replaced();
    assert!(replaced_plan(query.workload_plans()).is_some());
    for index in 0..query.plans.len() {
        for unknown_or_forced in [None, Some(true)] {
            let mut changed = query.clone();
            changed.plans[index].is_forced = unknown_or_forced;
            assert!(replaced_plan(changed.workload_plans()).is_none());
        }
    }
}

#[test]
fn a_plan_is_slower_from_twice_the_time_and_five_milliseconds() {
    let slower =
        |before: f64, after: f64| replaces(|fast, slow| (fast.mean_time_ms, slow.mean_time_ms) = (before, after));
    assert!(slower(10.0, 20.0) && !slower(10.0, 19.9));
    assert!(slower(1.0, 6.0) && !slower(1.0, 5.9));
}

#[test]
fn a_few_runs_are_no_baseline() {
    assert!(replaces(|fast, _| fast.executions = 20.0) && !replaces(|fast, _| fast.executions = 19.0));
    assert!(replaces(|_, slow| slow.executions = 5.0) && !replaces(|_, slow| slow.executions = 4.0));
}

/// Without more work in a run, the statement only waited longer, and the old plan wouldn't help.
#[test]
fn a_slower_plan_does_more_work_where_the_work_was_counted() {
    let work = |fast: (Option<f64>, Option<f64>), slow: (Option<f64>, Option<f64>)| {
        replaces(|before, after| {
            let total = |plan: &PlanVariant, a_run: Option<f64>| a_run.map(|a_run| a_run * plan.executions);
            (before.cpu_time_ms, before.logical_reads) = (total(before, fast.0), total(before, fast.1));
            (after.cpu_time_ms, after.logical_reads) = (total(after, slow.0), total(after, slow.1));
        })
    };
    assert!(work((Some(10.0), None), (Some(15.0), None)) && !work((Some(10.0), None), (Some(14.0), None)));
    assert!(work((None, Some(100.0)), (None, Some(150.0))) && !work((None, Some(100.0)), (None, Some(140.0))));
    assert!(work((Some(10.0), Some(100.0)), (Some(10.0), Some(150.0))), "more reads for the same processor time");
    assert!(work((Some(10.0), None), (None, Some(100.0))), "nothing to compare");
    assert!(work((Some(0.0), None), (Some(1.0), None)));
}

/// Plans that take turns belong to different values of the parameters.
#[test]
fn plans_that_ran_side_by_side_replaced_nothing() {
    assert!(!replaces(|fast, slow| fast.last_seen = slow.first_seen.clone()));
    let with = |third: PlanVariant| {
        let mut query = replaced();
        query.plans.push(third);
        replaced_plan(query.workload_plans()).map(|(best, latest)| (best.id.clone(), latest.id.clone()))
    };
    let found = |best: &str| Some((best.to_owned(), "47".to_owned()));
    assert_eq!(with(plan("9", 50.0, 4.0, BEFORE)), found("9"), "the fastest one before");
    assert_eq!(with(plan("9", 50.0, 30.0, BEFORE)), found("8"));
    assert_eq!(with(plan("9", 50.0, 4.0, ("2026-10-11T11:00:00Z", "2026-10-11T11:10:00Z"))), None);
    assert_eq!(with(plan("9", 4.0, 4.0, AFTER)), found("8"), "too few runs to count");
}

fn baseline() -> PlanBaseline {
    PlanBaseline { query: "8".into(), mean_ms: 9.0, observed_until: BEFORE.1.into() }
}

fn read(state: SourceState) -> SourceOutcome {
    let source = culprit_model::SourceId::parse(crate::query_store::QUERY_STORE.name).unwrap();
    SourceOutcome { source, state, reason: None }
}

#[test]
fn missing_workload_leaves_plan_recovery_unverified_in_the_requested_language() {
    let none: Option<&Workload> = None;
    let reason = |language| {
        culprit_model::i18n::scope(language, || {
            recovery_problem(&baseline(), none, &[read(SourceState::Collected)]).unwrap()
        })
    };
    assert_eq!(
        reason("en"),
        "Fresh, sufficiently sampled plan runs have not established recovery against the earlier fast-plan baseline."
    );
    assert_ne!(reason("de"), reason("en"));
}

/// Whether the statement is as fast as its baseline again: enough runs after it, inside what was read.
#[test]
fn a_statement_recovers_when_its_new_runs_are_fast() {
    let recovered = |change: fn(&mut PlanBaseline, &mut Workload)| {
        let mut baseline = baseline();
        let mut workload = statement(vec![plan("47", 100.0, 9.0, AFTER)]);
        change(&mut baseline, &mut workload);
        recovery_problem(&baseline, Some(&workload), &[read(SourceState::Collected)]).is_none()
    };
    assert!(recovered(|_, _| {}));
    assert!(recovered(|_, workload| workload.queries[0].plans[0].mean_time_ms = 17.0));
    assert!(!recovered(|_, workload| workload.queries[0].plans[0].mean_time_ms = 18.0));
    assert!(!recovered(|_, workload| workload.queries[0].plans.push(plan("48", 100.0, 60.0, AFTER))), "one is slow");
    assert!(!recovered(|_, workload| workload.queries[0].plans[0].executions = 4.0));
    assert!(!recovered(|_, workload| workload.queries[0].plans.clear()));
    assert!(!recovered(|baseline, _| baseline.observed_until = AFTER.0.into()), "not after the baseline");
    assert!(!recovered(|baseline, _| baseline.observed_until.clear()));
    assert!(!recovered(|baseline, _| baseline.mean_ms = f64::NAN));
    assert!(!recovered(|baseline, _| baseline.mean_ms = -1.0));
    assert!(recovered(|_, workload| workload.window_end = Some(AFTER.1.into())));
    assert!(!recovered(|_, workload| workload.window_end = Some("2026-10-11T11:58:59Z".into())));
    assert!(recovered(|_, workload| workload.window_start = Some(AFTER.0.into())));
    assert!(!recovered(|_, workload| workload.window_start = Some("2026-10-11T10:46:01Z".into())));
    assert!(
        !recovered(|_, workload| workload.window_start = None) && !recovered(|_, workload| workload.window_end = None)
    );
    assert!(!recovered(|_, workload| workload.kind = Some(WorkloadKind::PlanCache)), "totals have no periods");
    assert!(!recovered(|baseline, _| baseline.query = "9".into()));
    assert!(!recovered(|_, workload| workload.queries.push(workload.queries[0].clone())), "which one is it?");
}

#[test]
fn only_a_whole_read_of_the_query_store_shows_a_recovery() {
    let workload = statement(vec![plan("47", 100.0, 9.0, AFTER)]);
    let recovered = |sources: &[SourceOutcome]| recovery_problem(&baseline(), Some(&workload), sources).is_none();
    let collected = read(SourceState::Collected);
    assert!(recovered(std::slice::from_ref(&collected)));
    assert!(!recovered(&[]) && !recovered(&[collected.clone(), collected]));
    for state in [SourceState::Partial, SourceState::Unavailable, SourceState::Empty, SourceState::NotApplicable] {
        assert!(!recovered(&[read(state)]), "{state:?}");
    }
    assert!(AFTER.1 < ScanFixture::TAKEN_AT, "the runs lie inside the window of the scan");
}
