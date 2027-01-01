use std::collections::BTreeMap;

use super::{CounterPoint, Statements};
use crate::paged_capture::STATEMENTS;
use crate::statements::guarded_sample_owner;
use culprit_check_kit::statement_report::{
    CountedServer, DataFileWork, Definition, Definitions, Intervals, exact_calls, project_population, recorded,
};
use culprit_model::{
    Counter, DatabaseIdentity, MeasurementScope, NativeIdentity, NativeQueryIdentity, NativeValue, ResetMarker, Result,
    SharedResourceIdentity, SharedResourceKind, UtcInstant, WaitClass,
    derived_diagnosis::{CollectedAnalysisLimit, LimitedPart},
    plan::DefinitionPayload,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
    time::canonical_time,
    workload::{
        StatementOrigin,
        family::{RecordedInterval, StatementId, WorkExtent},
        share::{RankedStatements, RecognizedStatements},
    },
};
use culprit_protocol::{
    EarlierTotals, NativeReadContext, SourcePartition, StatementCapture, StatementCounterRow, StatementCounterSample,
    StatementPopulation, StatementsSince, UnlistedStatements,
};

fn guarded<'a>(
    source: &'a str,
    context: &'a NativeReadContext,
    rows: &'a [StatementCounterRow<'a>],
    all: Option<&'a StatementPopulation>,
) -> Option<CounterPoint<'a>> {
    CounterPoint::guarded(StatementCapture { source, context, rows, all })
}

fn sample(calls: u64, observed_at: &str) -> StatementCounterSample {
    let mut qualifiers = BTreeMap::new();
    qualifiers.insert("stats_since".into(), "2026-10-01T00:00:00.000000000Z".into());
    qualifiers.insert("postmaster_started_at".into(), "2026-10-01T00:00:00.000000000Z".into());
    qualifiers.insert("dbid".into(), "16384".into());
    qualifiers.insert("userid".into(), "10".into());
    qualifiers.insert("toplevel".into(), "true".into());
    StatementCounterSample {
        member: None,
        scope: MeasurementScope::Database,
        identity: NativeQueryIdentity { query_id: "42".into(), qualifiers },
        observed_at: culprit_model::UtcInstant::parse(observed_at).unwrap(),
        reset: ResetMarker::At("2026-10-01T00:00:00.000000000Z".into()),
        totals: vec![
            StatementCounter {
                key: RuntimeMetricKey::Executions,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::count(calls),
            },
            StatementCounter {
                key: RuntimeMetricKey::Native("postgres.shared-block-hits".into()),
                unit: RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                total: MeasurementValue::count(70),
            },
            StatementCounter {
                key: RuntimeMetricKey::Native("postgres.shared-block-reads".into()),
                unit: RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
                total: MeasurementValue::count(30),
            },
            StatementCounter {
                key: RuntimeMetricKey::Native("postgres.shared-io-read-time".into()),
                unit: RuntimeMetricUnit::Milliseconds,
                total: MeasurementValue::Real(12.5),
            },
        ],
        distributions: vec![],
    }
}

#[test]
fn a_statement_gives_its_calls_blocks_and_waits_for_data_files() {
    let before = sample(10, "2026-10-01T01:00:00.000000000Z");
    assert!(guarded_sample_owner(&before).is_ok());
    assert_eq!(exact_calls(&before), Some(10));

    let expected = DataFileWork { physical_reads: Some(30.0), logical_reads: Some(100.0), wait_ms: Some(12.5) };
    assert_eq!(Statements::data_files(&before.totals), expected);
}

fn context(from: u32, until: u32) -> NativeReadContext {
    NativeReadContext {
        target: DatabaseIdentity::server(crate::ID, "orders", "db.example", 5432, None).into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: crate::ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("instance"),
                native: NativeIdentity::new("primary"),
            }),
            epoch: Some("first-generation".into()),
        },
        observed_from: format!("2026-10-01T{from:02}:00:00Z"),
        observed_until: format!("2026-10-01T{until:02}:00:00Z"),
        database_writable: Some(true),
    }
}

fn measured(id: &str, calls: u64, clock: &str) -> StatementCounterSample {
    let mut sample = sample(calls, clock);
    sample.identity.query_id = id.into();
    sample.totals.push(StatementCounter {
        key: RuntimeMetricKey::Duration,
        unit: RuntimeMetricUnit::Milliseconds,
        total: MeasurementValue::Real(calls as f64 * 10.0),
    });
    sample
}

#[test]
fn retained_counters_require_the_same_extrema_evidence_as_native_reads() {
    use crate::{
        fixtures::statement_rows::{metadata, row},
        statements::{counters, validate_guarded_sample},
    };
    let meta = metadata(180_006);
    let sample = counters(&row(), &meta).unwrap();
    validate_guarded_sample(&sample, &meta).unwrap();
    assert!(guarded_sample_owner(&sample).is_ok());
    for reset in [ResetMarker::Unknown, ResetMarker::At("2020-01-03T00:00:00Z".into())] {
        let mut edited = sample.clone();
        edited.distributions[0].extrema_reset = reset;
        assert!(edited.is_valid());
        assert!(validate_guarded_sample(&edited, &meta).is_err());
        assert!(guarded_sample_owner(&edited).is_err());
    }
}

#[test]
fn saved_counters_may_predate_startup_but_the_observation_cannot() {
    let point = context(3, 4);
    let mut entry = measured("42", 7, &point.observed_until);
    let started = "postmaster_started_at".to_owned();
    entry.identity.qualifiers.insert(started.clone(), "2026-10-01T04:00:00.000000000Z".into());
    assert!(guarded_sample_owner(&entry).is_ok());
    entry.identity.qualifiers.insert(started, "2026-10-01T04:00:00.000000001Z".into());
    assert!(guarded_sample_owner(&entry).is_err());
}

#[test]
fn a_statement_population_must_come_from_its_declared_view_even_without_rows() {
    let owner = context(3, 4);
    let sample = measured("42", 7, &owner.observed_until);
    let observed = [StatementCounterRow { position: 0, record_id: None, sample: &sample, earlier: None }];
    for rows in [observed.as_slice(), &[]] {
        assert!(guarded(STATEMENTS, &owner, rows, None).is_some());
        assert!(guarded("pg_stat_activity", &owner, rows, None).is_none());
    }
}

#[test]
fn a_statement_population_cannot_mix_databases_or_server_generations() {
    let owner = context(3, 4);
    let first = measured("42", 7, &owner.observed_until);
    let mut second = measured("43", 3, &owner.observed_until);
    second.identity.qualifiers.insert("userid".into(), "11".into());
    let admitted = |other: &StatementCounterSample| {
        let rows = [
            StatementCounterRow { position: 0, record_id: None, sample: &first, earlier: None },
            StatementCounterRow { position: 1, record_id: None, sample: other, earlier: None },
        ];
        guarded(STATEMENTS, &owner, &rows, None).is_some()
    };
    assert!(admitted(&second), "different users share the same database");
    for (field, value) in [("dbid", "16385"), ("postmaster_started_at", "2026-10-01T00:00:01.000000000Z")] {
        let mut foreign = second.clone();
        foreign.identity.qualifiers.insert(field.into(), value.into());
        assert!(guarded_sample_owner(&foreign).is_ok());
        assert!(!admitted(&foreign), "{field}");
    }
}

#[test]
fn unknown_work_stays_in_the_denominator_and_only_application_rows_get_evidence() {
    let context = context(1, 2);
    let app = measured("42", 10, &context.observed_until);
    let mut unknown = measured("42", 25, &context.observed_until);
    unknown.identity.qualifiers.insert("userid".into(), "22".into());
    let internal = measured("51", 50, &context.observed_until);
    let rows = [&app, &unknown, &internal]
        .into_iter()
        .zip(["0", "1", "2"])
        .enumerate()
        .map(|(position, (sample, id))| StatementCounterRow { position, record_id: Some(id), sample, earlier: None })
        .collect::<Vec<_>>();
    let point = guarded(STATEMENTS, &context, &rows, None).unwrap();
    let sql =
        DefinitionPayload::sql_with_grammar("SELECT * FROM invoices", culprit_postgres_portable::PROFILE.grammar());
    let mut definitions = Definitions::default();
    let application = defined(3, &app, StatementOrigin::Application, &sql);
    definitions.record(application).unwrap();
    assert!(definitions.record(application).is_err());
    definitions.record(defined(2, &internal, StatementOrigin::EngineInternal, &sql)).unwrap();
    let projection = project_population(point, &definitions, &Intervals::default(), scoped, |_| None).unwrap();
    assert!(projection.partial);
    assert!(projection.limitations.iter().any(|limit| limit.reason == CollectedAnalysisLimit::MissingQueryDefinition
        && limit.about == Some(LimitedPart::Row("1".into()))));
    let workload = projection.workload.unwrap();
    assert_eq!(workload.total_executions, 35.0);
    assert_eq!(workload.total_time_ms, 350.0);
    assert_eq!(workload.query_count, 2.0);
    assert_eq!(workload.queries.len(), 1);
    assert_eq!(workload.queries[0].waits[0].category, Some(WaitClass::Io));
    assert_eq!(projection.evidence.len(), 1);
    assert_eq!(projection.evidence[0].definition, 3);
    assert_eq!(projection.evidence[0].counter, 0);
}

static NO_CONTEXT: BTreeMap<String, NativeValue> = BTreeMap::new();

fn defined<'a>(
    position: usize,
    sample: &'a StatementCounterSample,
    origin: StatementOrigin,
    sql: &'a DefinitionPayload,
) -> Definition<'a> {
    Definition { position, identity: &sample.identity, origin, sql, context: &NO_CONTEXT }
}

fn scoped(identity: &NativeQueryIdentity) -> Result<String> {
    Ok(identity.query_id.clone())
}

const START: &str = "2026-10-01T00:00:00.000000000Z";

fn time(hour: u32, minute: u32) -> UtcInstant {
    UtcInstant::parse(&format!("2026-10-01T{hour:02}:{minute:02}:00Z")).unwrap()
}

fn work(calls: u64) -> Vec<StatementCounter> {
    measured("42", calls, START).totals
}

/// A read whose earlier one was at `from`: a server with ten statements, of which seven haven't run and one is a sum.
fn all(from: UtcInstant, until: UtcInstant) -> StatementPopulation {
    let unlisted = UnlistedStatements {
        statements: 1,
        without_earlier: 0,
        totals: work(5),
        highest: work(5),
        extent: WorkExtent::Exact,
    };
    StatementPopulation {
        scope: MeasurementScope::Database,
        observed_at: until,
        reset: ResetMarker::At(START.into()),
        removals: Some(Counter::new(4)),
        statements: 10,
        totals: work(900),
        since: Some(StatementsSince {
            observed_at: from,
            removals: Some(Counter::new(4)),
            totals: work(800),
            unchanged: 6,
            unlisted,
            nested: UnlistedStatements {
                statements: 1,
                totals: work(7),
                highest: work(7),
                ..UnlistedStatements::none()
            },
        }),
    }
}

/// The statements 42, which had ten calls before, and 43, which is new.
fn listed(until: &UtcInstant) -> [(StatementCounterSample, EarlierTotals); 2] {
    let known = measured("42", 25, until.as_str());
    let before = EarlierTotals::Counted { reset: known.reset.clone(), totals: work(10) };
    [(known, before), (measured("43", 3, until.as_str()), EarlierTotals::Absent)]
}

fn rows(listed: &[(StatementCounterSample, EarlierTotals)]) -> Vec<StatementCounterRow<'_>> {
    let numbered = listed.iter().enumerate();
    numbered
        .map(|(position, (sample, earlier))| StatementCounterRow {
            position,
            record_id: None,
            sample,
            earlier: Some(earlier),
        })
        .collect()
}

#[test]
fn one_read_answers_for_the_time_since_the_one_before_and_counts_the_others_too() {
    let (context, population) = (context(3, 4), all(time(1, 30), time(3, 30)));
    let listed = listed(&population.observed_at);
    let rows = rows(&listed);
    let point = guarded(STATEMENTS, &context, &rows, Some(&population)).unwrap();
    let intervals = point.intervals(None);
    let interval = intervals.current.as_ref().unwrap();
    assert_eq!((interval.hours, interval.extent), (2.0, WorkExtent::Exact));
    let calls: Vec<_> = interval.statements.values().map(|work| exact_calls(&work.sample).unwrap()).collect();
    assert_eq!(calls, [15, 3]);

    let sql =
        DefinitionPayload::sql_with_grammar("SELECT * FROM invoices", culprit_postgres_portable::PROFILE.grammar());
    let mut definitions = Definitions::default();
    for (position, (sample, _)) in listed.iter().enumerate() {
        definitions.record(defined(position, sample, StatementOrigin::Application, &sql)).unwrap();
    }
    let read = project_population(point, &definitions, &intervals, scoped, |_| None).unwrap();
    assert!(!read.partial && read.limitations.is_empty());
    let workload = read.workload.unwrap();
    assert!(workload.windowed);
    assert_eq!(workload.window_start.as_deref(), Some(canonical_time("2026-10-01T01:30:00Z").unwrap().as_str()));
    assert_eq!((workload.total_executions, workload.total_time_ms, workload.query_count), (23.0, 230.0, 3.0));
    assert_eq!(workload.queries.iter().map(|query| query.executions).collect::<Vec<_>>(), [15.0, 3.0]);
}

#[test]
fn all_work_of_an_interval_is_ranked_and_a_nested_statement_is_no_part_of_the_whole() {
    let (context, population) = (context(3, 4), all(time(1, 30), time(3, 30)));
    let mut listed = Vec::from(listed(&population.observed_at));
    for (id, calls) in [("44", 5), ("45", 100)] {
        listed.push((measured(id, calls, population.observed_at.as_str()), EarlierTotals::Absent));
    }
    listed[2].0.identity.qualifiers.insert("toplevel".into(), "false".into());
    let rows = rows(&listed);
    let point = guarded(STATEMENTS, &context, &rows, Some(&population)).unwrap();
    let sql =
        DefinitionPayload::sql_with_grammar("SELECT * FROM invoices", culprit_postgres_portable::PROFILE.grammar());
    let mut definitions = Definitions::default();
    // Nobody knows the text of 43, and 45 is a read of the collector.
    for (at, origin) in
        [(0, StatementOrigin::Application), (2, StatementOrigin::Application), (3, StatementOrigin::Culprit)]
    {
        definitions.record(defined(at, &listed[at].0, origin, &sql)).unwrap();
    }
    let id = |hash: &str| StatementId::HashOnly { hash: hash.into(), schema: None };
    let rank = |recorded: RecordedInterval<'_>| {
        let whole = &recorded.whole.work;
        assert_eq!((whole.calls, whole.elapsed_ms, whole.extent), (23.0, Some(230.0), WorkExtent::Exact));
        assert_eq!((whole.totals.logical_reads, whole.totals.physical_reads), (Some(200.0), Some(60.0)));
        assert_eq!((whole.totals.io_ms, whole.totals.log_bytes), (Some(25.0), None));
        let ran: Vec<_> =
            recorded.queries.iter().map(|query| (query.query.query_id.as_str(), query.work.calls)).collect();
        assert_eq!(ran, [("42", 15.0), ("44", 5.0)]);
        assert!(recorded.queries.iter().all(|query| query.text == Some("SELECT * FROM invoices")));
        let [nameless] = &recorded.undescribed[..] else { panic!("{:?}", recorded.undescribed) };
        assert_eq!((nameless.query.unwrap().query_id.as_str(), nameless.work.calls), ("43", 3.0));
        let rest = recorded.unlisted.unwrap();
        assert_eq!((rest.statements, rest.work.calls, rest.unidentified.calls), (2, 5.0, 5.0));
        assert_eq!((rest.nested.calls, rest.unidentified_nested.calls), (7.0, 7.0));
        let ranked = RankedStatements {
            whole: vec![recorded.whole],
            statements: vec![],
            omitted: None,
            compared: vec![],
            call_patterns: vec![],
            followed: vec![],
            contended: None,
            growing: None,
        };
        Some(RecognizedStatements { ranked, ids: vec![Some(id("first")), Some(id("second"))], without_text: None })
    };
    let workload = project_population(point, &definitions, &point.intervals(None), scoped, rank).unwrap().workload;
    let workload = workload.unwrap();
    let [query] = &workload.queries[..] else { panic!("one statement of the application") };
    assert_eq!(query.statement, Some(id("first")));
    assert_eq!(workload.recorded_totals.unwrap().physical_reads, Some(60.0));
    assert!(workload.contributors.unwrap().is_valid());
}

/// The server keeps the longest run since it began to count a statement. If that was before the interval, one long run
/// would come back in every later hour.
#[test]
fn the_longest_run_of_an_interval_is_known_only_for_a_statement_that_is_new_in_it() {
    use crate::{
        fixtures::statement_rows::{metadata, row},
        statements::counters,
    };
    let (context, population) = (context(3, 4), all(time(1, 30), time(3, 30)));
    let mut listed = listed(&population.observed_at);
    for (sample, _) in &mut listed {
        sample.distributions = counters(&row(), &metadata(180_006)).unwrap().distributions;
        for distribution in &mut sample.distributions {
            (distribution.reset, distribution.extrema_reset) = (sample.reset.clone(), sample.reset.clone());
        }
    }
    let rows = rows(&listed);
    let point = guarded(STATEMENTS, &context, &rows, Some(&population)).unwrap();
    let intervals = point.intervals(None);
    let sql = DefinitionPayload::sql_with_grammar("SELECT 1", culprit_postgres_portable::PROFILE.grammar());
    let mut definitions = Definitions::default();
    for (position, (sample, _)) in listed.iter().enumerate() {
        definitions.record(defined(position, sample, StatementOrigin::Application, &sql)).unwrap();
    }
    let recorded = recorded::<Statements>(intervals.current.as_ref().unwrap(), &definitions).unwrap().unwrap();
    let longest = recorded.queries.iter().map(|query| (query.work.longest_ms, query.work.longest_normal_ms));
    assert_eq!(longest.collect::<Vec<_>>(), [(None, None), (Some(9.0), Some(9.0))]);
}

/// Only such an interval proves that an incident is over.
#[test]
fn an_interval_is_ranked_also_when_nothing_ran_or_no_text_is_known() {
    let context = context(3, 4);
    let ranked = |population: &StatementPopulation, listed: &[(StatementCounterSample, EarlierTotals)]| {
        let rows = rows(listed);
        let point = guarded(STATEMENTS, &context, &rows, Some(population)).unwrap();
        let rank = |recorded: RecordedInterval<'_>| {
            assert!(recorded.queries.is_empty());
            let mut ranked = RankedStatements::without_work(recorded.whole.interval.clone());
            ranked.whole = vec![recorded.whole];
            Some(RecognizedStatements { ranked, ids: vec![], without_text: None })
        };
        let read = project_population(point, &Definitions::default(), &point.intervals(None), scoped, rank).unwrap();
        assert!(read.workload.is_none());
        let [period] = <[_; 1]>::try_from(read.ranked.unwrap().whole).unwrap();
        (period.work.calls, period.work.elapsed_ms)
    };
    let mut quiet = all(time(1, 30), time(3, 30));
    let since = quiet.since.as_mut().unwrap();
    (since.unchanged, since.unlisted, since.nested) = (10, UnlistedStatements::none(), UnlistedStatements::none());
    assert_eq!(ranked(&quiet, &[]), (0.0, Some(0.0)));

    let busy = all(time(1, 30), time(3, 30));
    assert_eq!(ranked(&busy, &listed(&busy.observed_at)), (23.0, Some(230.0)));
}

#[test]
fn a_nested_statement_without_a_text_is_left_out_and_not_forgotten() {
    let (context, population) = (context(3, 4), all(time(1, 30), time(3, 30)));
    let mut listed = listed(&population.observed_at);
    listed[1].0.identity.qualifiers.insert("toplevel".into(), "false".into());
    let rows = rows(&listed);
    let point = guarded(STATEMENTS, &context, &rows, Some(&population)).unwrap();
    let intervals = point.intervals(None);
    let recorded =
        recorded::<Statements>(intervals.current.as_ref().unwrap(), &Definitions::default()).unwrap().unwrap();
    let rest = recorded.unlisted.unwrap();
    assert_eq!((rest.statements, rest.work.calls, rest.nested.calls), (2, 5.0, 7.0));
    assert_eq!(rest.unidentified_nested, rest.nested);
    let without_text: Vec<_> = recorded.undescribed.iter().map(|query| (query.work.calls, query.is_nested)).collect();
    assert_eq!(without_text, [(15.0, false), (3.0, true)]);
    assert_eq!(recorded.whole.work.calls, 20.0, "its callers have its work");
}

#[test]
fn an_unlisted_statement_did_no_more_than_the_largest_of_them() {
    let (context, mut population) = (context(3, 4), all(time(1, 30), time(3, 30)));
    let since = population.since.as_mut().unwrap();
    since.unlisted =
        UnlistedStatements { statements: 20, totals: work(60), highest: work(9), ..since.unlisted.clone() };
    since.nested = UnlistedStatements { statements: 4, totals: work(30), highest: work(20), ..since.nested.clone() };
    let listed = listed(&population.observed_at);
    let rows = rows(&listed);
    let point = guarded(STATEMENTS, &context, &rows, Some(&population)).unwrap();
    let intervals = point.intervals(None);
    let recorded =
        recorded::<Statements>(intervals.current.as_ref().unwrap(), &Definitions::default()).unwrap().unwrap();
    let rest = recorded.unlisted.unwrap();
    assert_eq!((rest.statements, rest.work.calls, rest.nested.calls), (24, 60.0, 30.0));
    let parts = [&rest.unidentified, &rest.unidentified_nested];
    assert_eq!(parts.map(|part| (part.calls, part.elapsed_ms)), [(9.0, Some(90.0)), (20.0, Some(200.0))]);
    assert_eq!((rest.highest.calls, rest.highest.elapsed_ms), (29.0, Some(290.0)), "one of them can have done both");
    assert_eq!(recorded.whole.work.calls, 78.0, "the whole still has the work of all");
}

#[test]
fn the_work_of_statements_that_nobody_can_compare_is_never_nothing() {
    let (context, mut population) = (context(3, 4), all(time(1, 30), time(3, 30)));
    let unlisted = &mut population.since.as_mut().unwrap().unlisted;
    (unlisted.totals, unlisted.highest) = (vec![], vec![]);
    (unlisted.without_earlier, unlisted.extent) = (1, WorkExtent::AtLeast);
    let listed = listed(&population.observed_at);
    let rows = rows(&listed);
    let point = guarded(STATEMENTS, &context, &rows, Some(&population)).unwrap();
    let intervals = point.intervals(None);
    let recorded =
        recorded::<Statements>(intervals.current.as_ref().unwrap(), &Definitions::default()).unwrap().unwrap();
    let rest = recorded.unlisted.unwrap();
    assert_eq!((rest.statements, rest.work.extent, rest.nested.extent), (2, WorkExtent::AtLeast, WorkExtent::Exact));
    assert_eq!((recorded.whole.work.extent, recorded.whole.work.calls), (WorkExtent::AtLeast, 18.0));
}

#[test]
fn a_read_that_is_compared_with_none_has_no_interval() {
    let (context, mut population) = (context(3, 4), all(time(1, 30), time(3, 30)));
    population.since = None;
    let point = |all| guarded(STATEMENTS, &context, &[], all);
    assert!(point(Some(&population)).unwrap().intervals(None).current.is_none());
    assert!(point(None).unwrap().intervals(None).current.is_none());
    let later = StatementPopulation { observed_at: time(4, 1), ..population.clone() };
    assert!(point(Some(&later)).is_none(), "outside of the read");
    let node = StatementPopulation { scope: MeasurementScope::Node, ..population.clone() };
    assert!(point(Some(&node)).is_none());
    let unknown = NativeReadContext { database_writable: None, ..context.clone() };
    assert!(guarded(STATEMENTS, &unknown, &[], Some(&population)).is_none(), "it may be a standby");
}

#[test]
fn work_that_the_server_may_have_lost_is_at_least_that_much() {
    type Edit = fn(&mut [(StatementCounterSample, EarlierTotals); 2], &mut StatementPopulation);
    let extent = |edit: Edit| {
        let (context, mut population) = (context(3, 4), all(time(1, 30), time(3, 30)));
        let mut listed = listed(&population.observed_at);
        edit(&mut listed, &mut population);
        let rows = rows(&listed);
        let point = guarded(STATEMENTS, &context, &rows, Some(&population)).unwrap();
        let intervals = point.intervals(None);
        let read = project_population(point, &Definitions::default(), &intervals, scoped, |_| None).unwrap();
        let lost = read.limitations.iter().any(|limit| limit.reason == CollectedAnalysisLimit::CountersLost);
        let interval = intervals.current.unwrap();
        assert_eq!(lost, interval.extent == WorkExtent::AtLeast);
        let said = read.removed.map(|text| text.to_string());
        let removed = population.removals == Some(Counter::new(5));
        assert_eq!(said, removed.then(|| culprit_model::t!("evidence.statements_removed", n = 1, count = "1")));
        (interval.extent, interval.statements.len())
    };
    assert_eq!(extent(|_, _| ()), (WorkExtent::Exact, 2));
    assert_eq!(extent(|_, all| all.removals = Some(Counter::new(5))), (WorkExtent::AtLeast, 2));
    assert_eq!(extent(|_, all| all.statements = 11), (WorkExtent::AtLeast, 2), "one that the read never saw");
    assert_eq!(
        extent(|_, all| all.since.as_mut().unwrap().unlisted.extent = WorkExtent::AtLeast),
        (WorkExtent::AtLeast, 2)
    );
    assert_eq!(extent(|listed, _| listed[1].1 = EarlierTotals::NotListed), (WorkExtent::AtLeast, 1));
    let restarted: Edit = |listed, _| {
        let since = "2026-10-01T02:30:00.000000000Z";
        listed[0].0.identity.qualifiers.insert("stats_since".into(), since.into());
        listed[0].0.reset = ResetMarker::At(since.into());
    };
    assert_eq!(extent(restarted), (WorkExtent::AtLeast, 2));
    // Before version 1.11 of the extension, only the number of evictions says whether a statement has counted on.
    fn silent(listed: &mut [(StatementCounterSample, EarlierTotals); 2]) {
        for (sample, earlier) in listed {
            sample.identity.qualifiers.remove("stats_since");
            sample.reset = ResetMarker::Unknown;
            if let EarlierTotals::Counted { reset, .. } = earlier {
                *reset = ResetMarker::Unknown;
            }
        }
    }
    assert_eq!(extent(|listed, _| silent(listed)), (WorkExtent::Exact, 2));
    let evicted: Edit = |listed, all| {
        silent(listed);
        all.removals = Some(Counter::new(5));
    };
    assert_eq!(extent(evicted), (WorkExtent::AtLeast, 2));
    let untold: Edit = |listed, all| {
        silent(listed);
        all.removals = None;
    };
    assert_eq!(extent(untold), (WorkExtent::AtLeast, 2), "a login that may not see the number");
    let one_was_reset: Edit = |listed, all| {
        silent(listed);
        all.totals = work(799);
    };
    assert_eq!(extent(one_was_reset), (WorkExtent::AtLeast, 2), "a sum over all statements can't fall by itself");
}

#[test]
fn only_two_short_intervals_that_meet_are_compared() {
    let compared = |[from, middle, end]: [UtcInstant; 3], met: UtcInstant| {
        let (earlier, later) = (context(1, 2), context(3, 4));
        let populations = [all(from, met), all(middle, end)];
        let listed = populations.each_ref().map(|all| listed(&all.observed_at));
        let [before, now] = listed.each_ref().map(|listed| rows(listed));
        let before = guarded(STATEMENTS, &earlier, &before, Some(&populations[0])).unwrap();
        let now = guarded(STATEMENTS, &later, &now, Some(&populations[1])).unwrap();
        let intervals = now.intervals(Some(before));
        assert!(intervals.current.is_some());
        intervals.previous.is_some()
    };
    assert!(compared([time(1, 0), time(2, 0), time(3, 0)], time(2, 0)));
    assert!(!compared([time(1, 0), time(2, 0), time(3, 1)], time(2, 0)), "over an hour");
    assert!(!compared([time(0, 59), time(2, 0), time(3, 0)], time(2, 0)), "over an hour before");
    assert!(!compared([time(1, 0), time(2, 0), time(3, 0)], time(1, 59)), "a capture is missing in between");
}
