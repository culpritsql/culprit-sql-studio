//! A made-up server that counts failed runs, CPU time, lock time and rows, and doesn't say who sent a statement.
use super::*;
use crate::statement_changes::{CountedStatements, ListLimits};
use culprit_model::{
    Counter, DatabaseIdentity, NativeIdentity, NativeQueryIdentity, NativeValue, ResetMarker, SharedResourceIdentity,
    SharedResourceKind, UtcInstant, WaitClass,
    plan::DefinitionPayload,
    runtime_measurement::RuntimeMetricUnit,
    workload::{
        QueryStat,
        family::{RecordedInterval, RecordedWork, WorkExtent},
    },
};
use culprit_protocol::{
    CollectionStop, EarlierTotals, SourcePartition, StatementCapture, StatementCounterRow, StatementPopulation,
    StatementsSince, UnlistedStatements,
};
use std::{cell::RefCell, collections::BTreeMap, convert::Infallible, time::Duration};

#[derive(Clone, Copy)]
pub(super) struct Tally;

impl CountedStatements for Tally {
    type Entry = u32;
    type Statement = u32;

    fn entry(identity: &NativeQueryIdentity) -> Result<u32> {
        identity.query_id.parse().map_err(|_| CollectionStop::InvalidPage.error())
    }

    fn statement(entry: u32) -> u32 {
        entry
    }

    fn is_nested(_: &NativeQueryIdentity) -> bool {
        false
    }

    fn work(&self, _: &[StatementCounter]) -> Vec<f64> {
        vec![]
    }

    fn limits(&self) -> ListLimits {
        ListLimits { places: &[], every_statement_after: Duration::ZERO, remembered_bytes: 0 }
    }
}

fn named(name: &str) -> RuntimeMetricKey {
    RuntimeMetricKey::Native(format!("tally.{name}"))
}

fn amount(totals: &[StatementCounter], name: &str) -> Option<f64> {
    totals.iter().find(|counter| counter.key == named(name))?.total.exact_real()
}

impl CountedServer for Tally {
    const ENGINE: EngineId = EngineId::from_static("test-owner");
    const SOURCE: &'static str = "tally_view";
    const SCOPE: MeasurementScope = MeasurementScope::Database;
    const HAS_ROLE: bool = false;
    const KEPT_PLANS: Option<KeptPlans> = None;
    type Statements = Self;
    type Owner<'a> = ();
    type Costs = Infallible;

    fn owner(_: &StatementCounterSample) -> Result<()> {
        Ok(())
    }

    fn wait(totals: &[StatementCounter]) -> Option<WaitStat> {
        let (category, wait_ms) = (Some(WaitClass::Lock), Some(amount(totals, "locked")?));
        Some(WaitStat { mechanism: None, category, wait_type: Some("tally".into()), wait_ms, tasks: None })
    }

    fn recorded_waits(totals: &[StatementCounter]) -> Option<RecordedWaits> {
        let known_ms = [(WaitClass::Lock, amount(totals, "locked")?)].into();
        Some(RecordedWaits { known_ms, unassigned_ms: 0.0 })
    }

    fn is_application(definition: &Definition<'_>) -> bool {
        definition.sql.shown_text().is_some_and(|text| !text.contains("tally_view"))
    }

    fn is_text_of_another_user(context: &BTreeMap<String, NativeValue>) -> bool {
        context.contains_key("text-of")
    }

    fn rows_examined(totals: &[StatementCounter]) -> Option<f64> {
        amount(totals, "examined")
    }

    fn rows_changed(totals: &[StatementCounter]) -> Option<f64> {
        amount(totals, "changed")
    }
}

/// The counters of a statement whose runs took ten milliseconds each. Three quarters of that were locks.
fn work(calls: u64, failed: u64) -> Vec<StatementCounter> {
    let counter = |key, unit, value| StatementCounter { key, unit, total: MeasurementValue::count(value) };
    let count = |key, value| counter(key, RuntimeMetricUnit::Count, value);
    vec![
        count(RuntimeMetricKey::Executions, calls),
        counter(RuntimeMetricKey::Duration, RuntimeMetricUnit::Milliseconds, 10 * calls),
        counter(RuntimeMetricKey::CpuTime, RuntimeMetricUnit::Microseconds, 2_000 * calls),
        count(RuntimeMetricKey::Errors, failed),
        count(named("locked"), 7 * calls),
        count(named("examined"), 100 * calls),
        count(named("changed"), 3 * calls),
    ]
}

fn at(time: &str) -> UtcInstant {
    UtcInstant::parse(&format!("2030-05-06T{time}Z")).unwrap()
}

mod admission;
mod totals;

/// A server that identifies each member, attributes statements to their origin and counts parallel workers.
#[derive(Clone, Copy)]
struct Attributed;

impl CountedServer for Attributed {
    const ENGINE: EngineId = Tally::ENGINE;
    const SOURCE: &'static str = Tally::SOURCE;
    const SCOPE: MeasurementScope = Tally::SCOPE;
    const HAS_ROLE: bool = false;
    const KEPT_PLANS: Option<KeptPlans> = None;
    type Statements = Tally;
    type Owner<'a> = Option<&'a SharedResourceIdentity>;
    type Costs = f64;

    fn owner(sample: &StatementCounterSample) -> Result<Self::Owner<'_>> {
        Ok(sample.member.as_ref())
    }

    fn costs(totals: &[StatementCounter]) -> Option<f64> {
        amount(totals, "examined")
    }

    fn parallel_workers(totals: &[StatementCounter]) -> Option<ParallelWorkerCounts> {
        let count = |name| totals.iter().find(|counter| counter.key == named(name))?.total.integer().map(Counter::new);
        Some(ParallelWorkerCounts { requested: count("requested")?, launched: count("launched")? })
    }
}

fn member(engine: EngineId) -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("instance"),
        native: NativeIdentity::new("one-server"),
    }
}

fn context(engine: EngineId, until: &UtcInstant) -> NativeReadContext {
    NativeReadContext {
        target: DatabaseIdentity::server(engine.clone(), "shop", "fixture.invalid", 5432, None).into(),
        partition: SourcePartition::InstanceLocal { member: Some(member(engine)), epoch: Some("first-start".into()) },
        observed_from: until.as_str().into(),
        observed_until: until.as_str().into(),
        database_writable: None,
    }
}

fn sample(id: usize, until: &UtcInstant, totals: &[StatementCounter]) -> StatementCounterSample {
    // Without a start, the server can have counted the statement anew in between.
    let started = UtcInstant::from_millis(until.millis() - 30 * 60 * 1000).unwrap();
    StatementCounterSample {
        member: None,
        scope: Tally::SCOPE,
        identity: NativeQueryIdentity { query_id: id.to_string(), qualifiers: BTreeMap::new() },
        observed_at: until.clone(),
        reset: ResetMarker::At(started.as_str().into()),
        totals: totals.to_vec(),
        distributions: vec![],
    }
}

fn rows(samples: &[StatementCounterSample]) -> Vec<StatementCounterRow<'_>> {
    samples
        .iter()
        .enumerate()
        .map(|(position, sample)| StatementCounterRow {
            position,
            record_id: None,
            sample,
            earlier: Some(&EarlierTotals::Absent),
        })
        .collect()
}

fn population(from: UtcInstant, until: &UtcInstant, statements: u32) -> StatementPopulation {
    StatementPopulation {
        scope: Tally::SCOPE,
        observed_at: until.clone(),
        reset: ResetMarker::Unknown,
        removals: Some(Counter::new(0)),
        statements,
        totals: vec![],
        since: Some(StatementsSince {
            observed_at: from,
            removals: Some(Counter::new(0)),
            totals: vec![],
            unchanged: 0,
            unlisted: UnlistedStatements::none(),
            nested: UnlistedStatements::none(),
        }),
    }
}

/// What the report and the ranking say about these statements of one hour. Each has its SQL, if the server gave it, and
/// its counters.
fn read(
    statements: &[(Option<&str>, Vec<StatementCounter>)],
) -> (Vec<QueryStat>, Vec<RecordedWork>, Vec<RecordedWork>) {
    let until = at("11:00:00");
    let context = context(Tally::ENGINE, &until);
    let samples: Vec<_> = statements.iter().enumerate().map(|(id, (_, totals))| sample(id, &until, totals)).collect();
    let rows = rows(&samples);
    let all = population(at("10:00:00"), &until, samples.len() as u32);
    let capture = StatementCapture { source: Tally::SOURCE, context: &context, rows: &rows, all: Some(&all) };
    let point = CounterPoint::<Tally>::guarded(capture).unwrap();
    let texts = statements.iter().map(|(sql, _)| sql.map(|sql| DefinitionPayload::from_redacted_text(sql.into())));
    let texts: Vec<_> = texts.collect();
    let (nothing, mut definitions) = (BTreeMap::new(), Definitions::default());
    for (position, (sample, sql)) in samples.iter().zip(&texts).enumerate() {
        let Some(sql) = sql else { continue };
        let origin = StatementOrigin::Unknown;
        definitions
            .record(Definition { position, identity: &sample.identity, origin, sql, context: &nothing })
            .unwrap();
    }
    let ranked = RefCell::new((vec![], vec![]));
    let rank = |hour: RecordedInterval<'_>| {
        assert!(hour.queries.iter().all(|query| query.work.is_valid() && query.work.extent == WorkExtent::Exact));
        let named = hour.undescribed.iter().all(|query| query.query.is_some() && !query.is_nested);
        assert!(named, "the page of the hour needs the ID");
        let undescribed = hour.undescribed.into_iter().map(|query| query.work).collect();
        ranked.replace((hour.queries.into_iter().map(|query| query.work).collect(), undescribed));
        None
    };
    let scoped = |identity: &NativeQueryIdentity| Ok(identity.query_id.clone());
    let report = project_population(point, &definitions, &point.intervals(None), scoped, rank).unwrap();
    let (named, undescribed) = ranked.into_inner();
    (report.workload.map(|workload| workload.queries).unwrap_or_default(), named, undescribed)
}

#[test]
fn a_server_can_say_how_long_a_statement_waited_and_which_rows_it_read() {
    let (report, ranked, undescribed) = read(&[(Some("UPDATE orders SET paid = ?"), work(4, 1))]);
    let ([query], [known], []) = (&report[..], &ranked[..], &undescribed[..]) else { panic!("one statement") };
    assert_eq!((query.logical_reads, query.rows_affected), (Some(400.0), Some(12.0)));
    assert_eq!(query.waits.iter().map(|wait| wait.wait_ms).collect::<Vec<_>>(), [Some(28.0)]);
    assert_eq!((known.elapsed_ms, known.cpu_ms, known.failed_calls), (Some(40.0), Some(8.0), Some(1.0)));
    assert_eq!(known.totals.waits.as_ref().unwrap().known_ms, [(WaitClass::Lock, 28.0)].into());
    assert_eq!(known.totals.logical_reads, None, "rows are no pages");
}

#[test]
fn only_a_text_that_the_engine_accepts_puts_a_name_on_the_work() {
    let (report, ranked, undescribed) = read(&[
        (Some("SELECT * FROM orders"), work(1, 0)),
        (Some("SELECT * FROM tally_view"), work(2, 0)),
        (None, work(3, 0)),
    ]);
    let calls = |all: &[RecordedWork]| all.iter().map(|one| one.calls).collect::<Vec<_>>();
    assert_eq!(report.iter().map(|query| query.executions).collect::<Vec<_>>(), [1.0]);
    assert_eq!((calls(&ranked), calls(&undescribed)), (vec![1.0], vec![2.0, 3.0]));
}

#[test]
fn a_run_that_only_the_counter_of_failures_has_seen_is_no_further_run() {
    let failed = |calls, failed| {
        let (_, ranked, _) = read(&[(Some("SELECT * FROM orders"), work(calls, failed))]);
        ranked[0].failed_calls
    };
    assert_eq!((failed(2, 1), failed(2, 2), failed(2, 3)), (Some(1.0), Some(2.0), Some(2.0)));
}

#[test]
fn the_longest_run_is_known_to_be_a_normal_one_only_if_the_server_counts_no_others() {
    let longest = |totals: &[StatementCounter]| {
        recorded::work::<Tally>(2.0, totals, Some(9.0), WorkExtent::Exact).longest_normal_ms
    };
    let with_failures = work(2, 0);
    let without: Vec<_> =
        with_failures.iter().filter(|counter| counter.key != RuntimeMetricKey::Errors).cloned().collect();
    assert_eq!((longest(&with_failures), longest(&without)), (None, Some(9.0)));
}
