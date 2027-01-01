use super::{CounterPoint, NodeStatements};
use crate::{
    retries::StatementRetryCounts,
    statement_metrics::DocdbStatementMetrics,
    statements::{SOURCE, node_member},
};
use culprit_check_kit::statement_report::{CountedServer, Definition, Definitions, Population, project_population};
use culprit_model::{
    Counter, DatabaseIdentity, NativeQueryIdentity, ResetMarker, UtcInstant,
    derived_diagnosis::CollectedAnalysisLimit,
    plan::DefinitionPayload,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
    workload::{StatementOrigin, family::WorkExtent},
};
use culprit_protocol::{
    EarlierTotals, NativeReadContext, SourcePartition, StatementCapture, StatementCounterRow, StatementCounterSample,
    StatementPopulation, StatementsSince, UnlistedStatements,
};
use std::collections::BTreeMap;

const NODE: &str = "0123456789abcdef0123456789abcdef";
const OTHER: &str = "fedcba9876543210fedcba9876543210";

fn time(hour: u32, minute: u32) -> UtcInstant {
    UtcInstant::parse(&format!("2026-10-01T{hour:02}:{minute:02}:00Z")).unwrap()
}

fn context(from: u32, until: u32) -> NativeReadContext {
    NativeReadContext {
        target: DatabaseIdentity::server(crate::ID, "orders", "db.example", 5433, None).into(),
        partition: SourcePartition::InstanceLocal { member: node_member(NODE), epoch: Some("first".into()) },
        observed_from: time(from, 0).as_str().into(),
        observed_until: time(until, 0).as_str().into(),
        database_writable: None,
    }
}

fn totals(calls: u64) -> Vec<StatementCounter> {
    let counter = |key, unit, total| StatementCounter { key, unit, total };
    let native = |name: &str| RuntimeMetricKey::Native(format!("ysql.{name}"));
    let (count, ms) = (RuntimeMetricUnit::Count, RuntimeMetricUnit::Milliseconds);
    vec![
        counter(RuntimeMetricKey::Executions, count, MeasurementValue::count(calls)),
        counter(RuntimeMetricKey::Duration, ms, MeasurementValue::Real(calls as f64 * 10.0)),
        counter(native("docdb_rows_scanned"), count, MeasurementValue::count(calls * 100)),
        counter(native("docdb_wait_time"), ms, MeasurementValue::Real(calls as f64 * 4.0)),
        counter(native("conflict_retries"), count, MeasurementValue::count(calls * 2)),
    ]
}

fn sample(node: &str, id: &str, calls: u64, at: &UtcInstant) -> StatementCounterSample {
    let qualifiers = [("database_oid", "16384"), ("node", node), ("toplevel", "true"), ("userid", "10")];
    StatementCounterSample {
        member: node_member(node),
        scope: NodeStatements::SCOPE,
        identity: NativeQueryIdentity {
            query_id: id.into(),
            qualifiers: qualifiers.map(|(name, value)| (name.into(), value.into())).into(),
        },
        observed_at: at.clone(),
        reset: ResetMarker::Unknown,
        totals: totals(calls),
        distributions: vec![],
    }
}

fn population(from: UtcInstant, until: UtcInstant) -> StatementPopulation {
    StatementPopulation {
        scope: NodeStatements::SCOPE,
        observed_at: until,
        reset: ResetMarker::At(time(0, 0).as_str().into()),
        removals: Some(Counter::new(0)),
        statements: 2,
        totals: totals(40),
        since: Some(StatementsSince {
            observed_at: from,
            removals: Some(Counter::new(0)),
            totals: totals(20),
            unchanged: 0,
            unlisted: UnlistedStatements::none(),
            nested: UnlistedStatements::none(),
        }),
    }
}

fn known(calls: u64) -> EarlierTotals {
    EarlierTotals::Counted { reset: ResetMarker::Unknown, totals: totals(calls) }
}

fn row<'a>(position: usize, sample: &'a StatementCounterSample, earlier: &'a EarlierTotals) -> StatementCounterRow<'a> {
    StatementCounterRow { position, record_id: None, sample, earlier: Some(earlier) }
}

fn guarded<'a>(
    context: &'a NativeReadContext,
    rows: &'a [StatementCounterRow<'a>],
    all: &'a StatementPopulation,
) -> Option<CounterPoint<'a>> {
    CounterPoint::guarded(StatementCapture { source: SOURCE, context, rows, all: Some(all) })
}

#[test]
fn a_report_names_its_node_and_shows_what_its_statements_did_in_the_storage() {
    let (context, all) = (context(3, 4), population(time(1, 30), time(3, 30)));
    let listed =
        [(sample(NODE, "42", 25, &all.observed_at), known(10)), (sample(NODE, "43", 8, &all.observed_at), known(3))];
    let rows: Vec<_> = listed.iter().enumerate().map(|(at, (sample, before))| row(at, sample, before)).collect();
    let point = guarded(&context, &rows, &all).unwrap();
    let intervals = point.intervals(None);
    let extent =
        |all: &StatementPopulation| guarded(&context, &rows, all).unwrap().intervals(None).current.unwrap().extent;
    assert_eq!(
        extent(&all),
        WorkExtent::Exact,
        "the node removed nothing, although it doesn't say since when it counts"
    );
    let evicted = StatementPopulation { removals: Some(Counter::new(1)), ..all.clone() };
    assert_eq!(extent(&evicted), WorkExtent::AtLeast);

    let sql =
        DefinitionPayload::sql_with_grammar("SELECT * FROM invoices", culprit_yugabyte_portable::PROFILE.grammar());
    let none = BTreeMap::new();
    let mut definitions = Definitions::default();
    let identity = &listed[1].0.identity;
    let origin = StatementOrigin::Application;
    definitions.record(Definition { position: 0, identity, origin, sql: &sql, context: &none }).unwrap();
    let Population { workload, costs, limitations, partial, .. } =
        project_population(point, &definitions, &intervals, |identity| Ok(identity.query_id.clone()), |_| None)
            .unwrap();
    let workload = workload.unwrap();
    assert_eq!(workload.source_name(), format!("YSQL pg_stat_statements (node {NODE})"));
    assert_eq!((workload.source.as_str(), workload.total_time_ms), (SOURCE, 200.0));
    let [query] = &workload.queries[..] else { panic!("one statement has a text") };
    assert_eq!((query.executions, query.total_time_ms), (5.0, 50.0));
    assert_eq!((query.physical_reads, query.logical_reads), (None, None), "it doesn't count blocks");
    let work = DocdbStatementMetrics {
        rows_scanned: Some(500.0),
        wait_ms: Some(20.0),
        conflict_retries: Some(Counter::new(10)),
        ..Default::default()
    };
    assert_eq!(costs, [Some(work.clone())]);
    let retries = StatementRetryCounts { total: None, conflicts: Some(Counter::new(10)), read_restarts: None };
    assert_eq!(work.query_retries("43", identity), Some((node_member(NODE).unwrap(), retries)));
    assert!(!work.counts_retries("43", identity));
    let zero = DocdbStatementMetrics { retries: Some(Counter::new(0)), ..Default::default() };
    assert!(zero.counts_retries("43", identity));
    assert!(!zero.counts_retries("42", identity));
    assert!(partial);
    let gap = CollectedAnalysisLimit::MissingQueryDefinition;
    assert!(limitations.iter().any(|limit| limit.reason == gap), "42 has no text");
}

#[test]
fn a_read_has_the_counters_of_one_database_on_one_node() {
    let (context, all) = (context(3, 4), population(time(1, 30), time(3, 30)));
    let before = known(1);
    let first = sample(NODE, "42", 25, &all.observed_at);
    let admitted = |second: &StatementCounterSample| {
        guarded(&context, &[row(0, &first, &before), row(1, second, &before)], &all).is_some()
    };
    let second = sample(NODE, "43", 8, &all.observed_at);
    assert!(admitted(&second));
    assert!(!admitted(&sample(OTHER, "43", 8, &all.observed_at)));
    let mut database = second.clone();
    database.identity.qualifiers.insert("database_oid".into(), "16385".into());
    assert!(!admitted(&database));
    assert!(!admitted(&StatementCounterSample { member: node_member(OTHER), ..second.clone() }));
    assert!(!admitted(&StatementCounterSample {
        member: None,
        scope: culprit_model::MeasurementScope::Database,
        ..second
    }));
}

#[test]
fn intervals_that_meet_are_compared_though_a_node_has_no_role() {
    let (earlier, later) = (context(1, 2), context(3, 4));
    let populations = [population(time(1, 0), time(2, 0)), population(time(2, 0), time(3, 0))];
    let before = known(1);
    let samples = populations.each_ref().map(|all| sample(NODE, "42", 25, &all.observed_at));
    let [first, second] = samples.each_ref().map(|sample| [row(0, sample, &before)]);
    let compared = |earlier: &NativeReadContext| {
        let before = guarded(earlier, &first, &populations[0]);
        guarded(&later, &second, &populations[1]).unwrap().intervals(before).previous.is_some()
    };
    assert!(compared(&earlier));
    let partition = SourcePartition::InstanceLocal { member: node_member(NODE), epoch: Some("second".into()) };
    assert!(!compared(&NativeReadContext { partition, ..earlier.clone() }), "it started again in between");
    let role = NativeReadContext { database_writable: Some(true), ..earlier };
    assert!(guarded(&role, &first, &populations[0]).is_none(), "not a read of a node");
}
