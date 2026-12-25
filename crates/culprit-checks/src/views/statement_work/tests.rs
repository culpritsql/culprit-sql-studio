use std::borrow::Cow;

use super::*;
use culprit_check_kit::test_support::profile;
use culprit_model::{
    DatabaseIdentity, ErrorCode, MeasurementScope, ResetMarker, StateSourceCoverage, UtcInstant,
    identity::{NativeIdentity, NativeQueryIdentity, SharedResourceIdentity, SharedResourceKind},
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
};
use culprit_protocol::{
    CountedStatements, NativeReadContext, ObservedSample, ObservedSourceId, SourcePartition, StatementCounterSample,
    StatementPopulation,
};

const SOURCE: &str = "statements";
const FROM: &str = "2026-10-11T12:00:00Z";
const UNTIL: &str = "2026-10-11T12:00:01Z";

fn node() -> SharedResourceIdentity {
    let native = |id: &str| NativeIdentity { id: id.into(), qualifiers: Default::default() };
    SharedResourceIdentity {
        engine: profile::ID,
        kind: SharedResourceKind::Node,
        namespace: native("cluster"),
        native: native("node"),
    }
}

/// A statement that ran three times and counted these.
fn sample(id: &str, scope: MeasurementScope, counted: &[RuntimeMetricKey]) -> StatementCounterSample {
    let counter = |key: &RuntimeMetricKey| StatementCounter {
        key: key.clone(),
        unit: RuntimeMetricUnit::Count,
        total: MeasurementValue::count(3),
    };
    StatementCounterSample {
        member: (scope == MeasurementScope::Node).then(node),
        identity: NativeQueryIdentity { query_id: id.into(), qualifiers: Default::default() },
        scope,
        observed_at: UtcInstant::parse(FROM).unwrap(),
        reset: ResetMarker::Unknown,
        totals: [RuntimeMetricKey::Executions].iter().chain(counted).map(counter).collect(),
        distributions: Vec::new(),
    }
}

fn report(
    samples: &[StatementCounterSample],
    coverage: &StateSourceCoverage,
    qualified: bool,
    complete: bool,
    retries: Option<u32>,
) -> StatementWorkReport<u32> {
    report_of_some(samples, None, coverage, qualified, complete, retries)
}

/// The same for a read that lists only some of the server's statements.
fn report_of_some(
    samples: &[StatementCounterSample],
    all: Option<&StatementPopulation>,
    coverage: &StateSourceCoverage,
    qualified: bool,
    complete: bool,
    retries: Option<u32>,
) -> StatementWorkReport<u32> {
    let source = ObservedSourceId::new(SOURCE);
    let keys: Vec<_> = samples.iter().map(|sample| sample.key().unwrap()).collect();
    let points = samples
        .iter()
        .zip(&keys)
        .map(|(sample, key)| StatementPoint::bind(ObservedSample::plain(&source, key, sample.scope), sample))
        .map(|point| point.map(|point| CountedStatements::Listed(vec![point])))
        .chain(all.map(|all| Some(CountedStatements::All(all))))
        .collect::<Vec<_>>()
        .into_iter();
    let context = NativeReadContext {
        target: DatabaseIdentity::server(profile::ID, "orders", "db.invalid", 1000, None).into(),
        partition: SourcePartition::InstanceLocal { member: Some(node()), epoch: Some("1".into()) },
        observed_from: FROM.into(),
        observed_until: UNTIL.into(),
        database_writable: None,
    };
    let context = qualified.then_some(Cow::Owned(context));
    let read = StatementCounterRead::admit(SOURCE, context, coverage, points, complete).unwrap();
    explain(&read, |_| retries.map(|count| (count, Vec::new()))).unwrap()
}

fn limits(report: &StatementWorkReport<u32>, names: &[String]) -> Vec<bool> {
    names.iter().map(|name| report.limitations.contains(name)).collect()
}

/// What the counters can't show depends on what was counted.
#[test]
fn a_report_names_the_limits_of_what_was_counted() {
    let said = |scope, counted: &[RuntimeMetricKey], retries| {
        let samples = [
            sample("q1", MeasurementScope::Database, &[RuntimeMetricKey::TemporaryTables]),
            sample("q2", scope, counted),
        ];
        let report = report(&samples, &StateSourceCoverage::collected(SOURCE.into(), 2), true, true, retries);
        limits(
            &report,
            &[
                t!("view.statement_work.limit.node"),
                t!("view.statement_work.limit.unmeasured"),
                t!("view.statement_work.limit.outcomes"),
                t!("view.statement_work.limit.retries"),
            ],
        )
    };
    use RuntimeMetricKey::{Errors, TemporaryTables, Warnings};
    let database = MeasurementScope::Database;
    assert_eq!(said(database, &[TemporaryTables], None), [false, false, false, false]);
    assert_eq!(said(MeasurementScope::Node, &[TemporaryTables], None), [true, false, false, false]);
    assert_eq!(said(database, &[], None), [false, true, false, false]);
    assert_eq!(said(database, &[TemporaryTables, Errors], None), [false, false, true, false]);
    assert_eq!(said(database, &[TemporaryTables, Warnings], None), [false, false, true, false]);
    assert_eq!(said(database, &[TemporaryTables], Some(2)), [false, false, false, true]);
}

/// Some servers have more statements than one capture holds. Then the report says what the others took.
#[test]
fn a_report_says_how_many_statements_are_missing_and_what_part_of_the_time_they_took() {
    let time = |ms| StatementCounter {
        key: RuntimeMetricKey::Duration,
        unit: RuntimeMetricUnit::Milliseconds,
        total: MeasurementValue::Real(ms),
    };
    let listed = |ms: Option<f64>| {
        let mut one = sample("q1", MeasurementScope::Database, &[RuntimeMetricKey::TemporaryTables]);
        one.totals.extend(ms.map(time));
        one
    };
    let told = |statements, all_ms: Option<f64>, listed_ms: [Option<f64>; 2]| {
        let mut second = listed(listed_ms[1]);
        second.identity.query_id = "q2".into();
        let calls = listed(None).totals.remove(0);
        let all = StatementPopulation {
            scope: MeasurementScope::Database,
            observed_at: UtcInstant::parse(FROM).unwrap(),
            reset: ResetMarker::Unknown,
            removals: None,
            statements,
            totals: std::iter::once(calls).chain(all_ms.map(time)).collect(),
            since: None,
        };
        let coverage = StateSourceCoverage::collected(SOURCE.into(), 3);
        let report = report_of_some(&[listed(listed_ms[0]), second], Some(&all), &coverage, true, true, None);
        assert_eq!(report.entries.len(), 2, "the record of all statements is no statement");
        report.limitations.into_iter().find(|limit| limit.starts_with("Not listed here"))
    };
    let measured = [Some(60.0), Some(20.0)];
    let words = "Not listed here: 6998 of the 7000 statements that the server counted.";
    assert_eq!(
        told(7_000, Some(100.0), measured).unwrap(),
        format!("{words} Together they took 20% of the time of all statements.")
    );
    assert!(told(3, Some(79.0), measured).unwrap().ends_with("took 0% of the time of all statements."));
    assert_eq!(told(7_000, Some(100.0), [Some(60.0), None]).unwrap(), words, "one of them has no time");
    assert_eq!(told(7_000, Some(0.0), measured).unwrap(), words);
    assert_eq!(told(7_000, None, measured).unwrap(), words);
    assert_eq!(told(2, Some(100.0), measured), None);
}

/// A read that ended early is partial. One that never gave a row stays unavailable.
#[test]
fn an_early_end_makes_the_source_partial() {
    let told = |coverage: StateSourceCoverage, qualified, complete| {
        let report = report(&[], &coverage, qualified, complete, None);
        let names = [t!("view.statement_work.limit.read"), t!("view.statement_work.limit.source_unknown")];
        (report.source_state.unwrap(), limits(&report, &names))
    };
    let read = |records| StateSourceCoverage::collected(SOURCE.into(), records);
    let denied = || StateSourceCoverage::unavailable(SOURCE.into(), ErrorCode::PermissionDenied, None);
    assert_eq!(told(read(0), true, true), (SourceState::Empty, vec![false, false]));
    assert_eq!(told(read(0), true, false), (SourceState::Partial, vec![true, false]));
    assert_eq!(told(read(4), true, false), (SourceState::Partial, vec![true, false]));
    assert_eq!(told(denied(), true, false), (SourceState::Unavailable, vec![true, false]));
    assert_eq!(told(denied(), false, true), (SourceState::Unavailable, vec![false, true]), "nobody knows the server");
}
