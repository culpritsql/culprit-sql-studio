use super::*;
use crate::{
    EarlierTotals, ObservedSourceId, SourcePartition, StatementCounter, StatementCounterBlock, StatementsSince,
    UnlistedStatements,
};
use culprit_model::{
    DatabaseIdentity, EngineId, MeasurementScope, NativeIdentity, NativeQueryIdentity, ResetMarker,
    SharedResourceIdentity, SharedResourceKind, UtcInstant,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
    workload::family::WorkExtent,
};

const BEFORE: &str = "2026-10-11T12:00:00Z";
const AT: &str = "2026-10-11T12:05:00Z";

fn calls(value: u64) -> Vec<StatementCounter> {
    let (key, unit) = (RuntimeMetricKey::Executions, RuntimeMetricUnit::Count);
    vec![StatementCounter { key, unit, total: MeasurementValue::count(value) }]
}

/// Whether a read with two of this many statements lists all. `compared` says whether the statements and the population
/// name an earlier read. None if the read is refused.
/// Whether a read of two statements lists all, and whether it accounts for the work of all.
fn covers(statements: u32, compared: [bool; 2]) -> Option<[bool; 2]> {
    let sample = |id: &str| StatementCounterSample {
        member: None,
        identity: NativeQueryIdentity { query_id: id.into(), qualifiers: Default::default() },
        scope: MeasurementScope::Database,
        observed_at: UtcInstant::parse(AT).unwrap(),
        reset: ResetMarker::Unknown,
        totals: calls(5),
        distributions: vec![],
    };
    let earlier = compared[0].then(|| vec![EarlierTotals::Absent, EarlierTotals::NotListed]);
    let block = StatementCounterBlock { samples: vec![sample("1"), sample("2")], earlier };
    let population = StatementPopulation {
        scope: MeasurementScope::Database,
        observed_at: UtcInstant::parse(AT).unwrap(),
        reset: ResetMarker::Unknown,
        removals: None,
        statements,
        totals: calls(10),
        since: compared[1].then(|| StatementsSince {
            observed_at: UtcInstant::parse(BEFORE).unwrap(),
            removals: None,
            totals: calls(8),
            unchanged: 0,
            nested: 0,
            unlisted: UnlistedStatements {
                statements: 0,
                without_earlier: 0,
                totals: vec![],
                extent: WorkExtent::Exact,
            },
        }),
    };
    let engine = EngineId::from_static("fixture-first");
    let member = SharedResourceIdentity {
        engine: engine.clone(),
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("installation"),
        native: NativeIdentity::new("primary"),
    };
    let context = NativeReadContext {
        target: DatabaseIdentity::server(engine, "orders", "db.example", 1000, None).into(),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("1".into()) },
        observed_from: AT.into(),
        observed_until: AT.into(),
        database_writable: Some(true),
    };
    let source = ObservedSourceId::new("statements");
    let key = block.key().unwrap();
    let points = block.points(ObservedSample::plain(&source, &key, MeasurementScope::Database)).unwrap();
    let coverage = StateSourceCoverage::collected("statements".into(), 2);
    let records = [Some(CountedStatements::Listed(points)), Some(CountedStatements::All(&population))];
    let context = Some(Cow::Borrowed(&context));
    let read = StatementCounterRead::admit("statements", context, &coverage, records.into_iter(), true).ok()?;
    let earlier: Vec<_> = read.points().iter().map(|point| point.earlier().cloned()).collect();
    assert_eq!(earlier, [EarlierTotals::Absent, EarlierTotals::NotListed].map(|one| compared[0].then_some(one)));
    Some([read.lists_all(), read.covers_all_work()])
}

#[test]
fn a_read_lists_all_statements_only_if_the_server_had_no_others() {
    for compared in [false, true] {
        assert_eq!(covers(2, [compared; 2]), Some([true, true]));
        assert_eq!(covers(3, [compared; 2]), Some([false, compared]), "only a compared read has the sum of the others");
    }
}

#[test]
fn a_read_compares_all_of_its_statements_with_the_same_earlier_one_or_none() {
    assert_eq!(covers(2, [true, false]), None);
    assert_eq!(covers(2, [false, true]), None);
}
