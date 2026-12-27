//! Measured work remains in the denominator even when no statement can claim it.
use super::*;
use culprit_model::{derived_diagnosis::CollectedAnalysisLimit, workload::share::OmittedStatements};

fn project(
    origin: StatementOrigin,
    change: impl FnOnce(&mut StatementPopulation),
) -> (Population<f64>, Option<OmittedStatements>) {
    let until = at("11:00:00");
    let context = context(Tally::ENGINE, &until);
    let samples = [sample(0, &until, &work(4, 0))];
    let rows = rows(&samples);
    let mut all = population(at("10:00:00"), &until, 1);
    change(&mut all);
    let capture = StatementCapture { source: Tally::SOURCE, context: &context, rows: &rows, all: Some(&all) };
    let point = CounterPoint::<Attributed>::guarded(capture).unwrap();
    let sql = DefinitionPayload::from_redacted_text("SELECT * FROM orders".into());
    let mut definitions = Definitions::default();
    let nothing = BTreeMap::new();
    definitions
        .record(Definition { position: 0, identity: &samples[0].identity, origin, sql: &sql, context: &nothing })
        .unwrap();
    let omitted = RefCell::new(None);
    let rank = |interval: RecordedInterval<'_>| {
        omitted.replace(interval.unlisted);
        None
    };
    let scoped = |identity: &NativeQueryIdentity| Ok(identity.query_id.clone());
    let population = project_population(point, &definitions, &point.intervals(None), scoped, rank).unwrap();
    (population, omitted.into_inner())
}

#[test]
fn the_server_must_identify_the_application_before_its_work_can_be_reported() {
    let (known, omitted) = project(StatementOrigin::Application, |_| {});
    assert!(omitted.is_none());
    assert!(!known.partial && known.removed.is_none());
    assert_eq!(known.workload.unwrap().queries[0].executions, 4.0);
    assert_eq!(known.costs, [Some(400.0)]);
    let (unknown, _) = project(StatementOrigin::Unknown, |_| {});
    assert!(unknown.partial && unknown.workload.is_none());
    assert!(unknown.limitations.iter().any(|limit| limit.reason == CollectedAnalysisLimit::UnknownStatementOrigin));
}

fn add_unlisted(all: &mut StatementPopulation) {
    all.statements += 3;
    all.since.as_mut().unwrap().unlisted =
        UnlistedStatements { statements: 3, totals: work(9, 0), highest: work(4, 0), ..UnlistedStatements::none() };
}

#[test]
fn unlisted_statements_count_toward_population_totals_and_bound_the_ranking() {
    let (report, omitted) = project(StatementOrigin::Application, add_unlisted);
    let workload = report.workload.unwrap();
    assert_eq!(workload.queries.len(), 1);
    assert_eq!((workload.total_executions, workload.total_time_ms, workload.query_count), (13.0, 130.0, 4.0));
    let omitted = omitted.unwrap();
    assert_eq!((omitted.statements, omitted.work.calls, omitted.highest.calls), (3, 9.0, 4.0));
}

#[test]
fn an_unknown_denominator_hides_both_the_workload_and_its_costs() {
    let (report, _) = project(StatementOrigin::Application, |all| {
        add_unlisted(all);
        all.since.as_mut().unwrap().unlisted.totals.retain(|counter| counter.key != RuntimeMetricKey::Duration);
    });
    assert!(report.workload.is_none() && report.costs.is_empty());
    assert!(
        report.limitations.iter().any(|limit| limit.reason == CollectedAnalysisLimit::RuntimeDenominatorUnavailable)
    );
}

#[test]
fn missing_work_is_partial_but_only_observed_removals_explain_it() {
    let (removed, _) = project(StatementOrigin::Application, |all| all.removals = Some(Counter::new(1)));
    let (missing, _) = project(StatementOrigin::Application, |all| all.statements += 1);
    for report in [&removed, &missing] {
        assert!(report.partial);
        assert!(report.limitations.iter().any(|limit| limit.reason == CollectedAnalysisLimit::CountersLost));
    }
    assert!(removed.removed.is_some());
    assert!(missing.removed.is_none());
}
