use std::borrow::Cow;

use super::*;
use culprit_check_kit::test_support::profile;
use culprit_model::{
    DatabaseIdentity, ErrorCode, MeasurementScope, ResetMarker, StateSourceCoverage, UtcInstant,
    identity::{NativeIdentity, NativeQueryIdentity, SharedResourceIdentity, SharedResourceKind},
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
};
use culprit_protocol::{NativeReadContext, ObservedSample, ObservedSourceId, SourcePartition, StatementCounterSample};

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
    let source = ObservedSourceId::new(SOURCE);
    let keys: Vec<_> = samples.iter().map(|sample| sample.key().unwrap()).collect();
    let points = samples
        .iter()
        .zip(&keys)
        .map(|(sample, key)| StatementPoint::bind(ObservedSample::plain(&source, key, sample.scope), sample))
        .map(|point| point.map(|point| vec![point]));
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
