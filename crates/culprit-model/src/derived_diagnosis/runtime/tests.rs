use super::{
    CapturedTotals, CollectedAnalysisLimit, CollectedRuntimeTimeTotal, CountedWaits, LimitedPart, MAX_EXACT_COUNT,
    MeasurementRules, MeasurementValue, RecordedWork, RuntimeMeasurement, RuntimeMetric, RuntimeMetricKey,
    RuntimeMetricUnit, RuntimeSummary, StatementOrigin, StatementReferences, TelemetryInterval, UnreadWork,
    WorkMeasure,
};
use crate::{
    NativeIdentity, WaitClass,
    runtime_measurement::{NativeDefinitionReference, NativeMeasurementKey},
    statement_metrics::RunEnd,
    workload::{RecordedTotals, RecordedWaits, family::WorkExtent},
};
use std::convert::Infallible;

/// The fragments of this source say how their runs ended.
const RULES: MeasurementRules = MeasurementRules {
    page_bytes: Some(8192),
    run_end: Some(|name, value| match (name, value) {
        ("ended", "normal") => Some(RunEnd::Normal),
        ("ended", "failed") => Some(RunEnd::Failed),
        _ => None,
    }),
};

fn interval() -> TelemetryInterval {
    TelemetryInterval {
        native_id: "sample".into(),
        from: "2026-01-01T00:00:00Z".into(),
        until: "2026-01-01T01:00:00Z".into(),
    }
}

fn fragment(native: &str, executions: u64, mean_ms: f64) -> RuntimeMeasurement<Infallible> {
    let mut duration = RuntimeMetric::average(RuntimeMetricKey::Duration, RuntimeMetricUnit::Milliseconds, mean_ms);
    duration.maximum = Some(MeasurementValue::Real(mean_ms + 2.0));
    let row = RuntimeMeasurement {
        key: NativeMeasurementKey {
            native: NativeIdentity::new(native).qualified("ended", native.split(' ').next().unwrap()),
            references: StatementReferences {
                query: Some(NativeDefinitionReference {
                    native: NativeIdentity::new("query"),
                    definition_id: Some("a".repeat(64)),
                }),
                plan: None,
            },
            cohort: None,
        },
        executions: crate::Counter::new(executions),
        metrics: vec![duration],
        page_server_reads: None,
        is_forced: None,
        first_execution_at: None,
        last_execution_at: None,
    };
    assert!(row.is_valid());
    row
}

#[test]
fn weight_only_measured_fragments_and_preserve_unprojected_spread() {
    let mut first = fragment("first", 2, 10.0);
    let mut second = fragment("second", 3, 20.0);
    first.metrics[0].minimum = Some(MeasurementValue::Real(9.0));
    first.metrics[0].standard_deviation = Some(1.0);
    first.first_execution_at = Some("2026-01-01T00:00:00.000000002Z".into());
    second.first_execution_at = Some("2026-01-01T00:00:00.000000001Z".into());
    second.last_execution_at = Some("2026-01-01T00:00:00.000000003Z".into());
    let mut limits = Vec::new();
    let rows = [(Some("a"), &first), (Some("b"), &second)];
    let aggregate =
        RuntimeSummary::aggregate(&interval(), "group", rows.into_iter(), RULES, &mut limits).unwrap().unwrap();
    assert_eq!(aggregate.stats.known_runtime(), Some((5.0, 80.0, 16.0)));
    assert_eq!(aggregate.stats.min_ms, None);
    assert_eq!(aggregate.stats.max_ms, Some(22.0));
    assert_eq!(aggregate.first, second.first_execution_at);
    assert_eq!(aggregate.last, None);
    assert_eq!(aggregate.stddev, None);
    assert_eq!(limits.len(), 1);
    assert_eq!(limits[0].reason, CollectedAnalysisLimit::MetricNotProjected);
    assert_eq!(limits[0].about, Some(LimitedPart::Query("group".into())));
}

#[test]
fn a_precise_wire_count_outlives_the_workload_denominator() {
    let row = fragment("large", MAX_EXACT_COUNT + 1, 2.0);
    let totals = CapturedTotals::from_measurements(&interval(), [&row], RULES, |_| Ok(None)).unwrap().unwrap();
    let report = totals.report();
    assert_eq!(report.executions, "9007199254740993");
    assert!(matches!(report.duration, CollectedRuntimeTimeTotal::Incomplete));
    assert!(totals.denominator().is_none());
    let parts = [(MAX_EXACT_COUNT as f64, 10.0, None, None), (1.0, 1.0, None, None)];
    assert!(RuntimeSummary::combine(parts).is_none());
    assert_eq!(RuntimeMetricUnit::Picoseconds.milliseconds(f64::from_bits(1)), None);
    assert_eq!(RuntimeMetricUnit::Picoseconds.milliseconds(0.0), Some(0.0));
}

/// The work of three rows, in milliseconds. `None` is a row whose number can't be right.
fn work_of(means: [Option<f64>; 3]) -> RecordedWork {
    let rows = means.map(|mean| {
        let mut row = fragment("normal run", 2, 1.0);
        row.metrics[0].average = mean;
        row.metrics.push(RuntimeMetric::average(RuntimeMetricKey::CpuTime, RuntimeMetricUnit::Milliseconds, 3.0));
        row
    });
    let totals = CapturedTotals::from_measurements(&interval(), &rows, RULES, |_| Ok(None)).unwrap().unwrap();
    let work = totals.work().unwrap();
    let known = work.at_least(WorkMeasure::Elapsed).map(|elapsed| elapsed.known);
    assert_eq!(totals.denominator().map(|whole| whole.time_ms), known);
    let is_complete = matches!(totals.report().duration, CollectedRuntimeTimeTotal::Complete { .. });
    assert_eq!(is_complete, work.elapsed_ms.is_some());
    assert_eq!((work.calls, work.cpu_ms), (6.0, Some(18.0)), "the other numbers stay");
    assert!(work.is_valid());
    work
}

#[test]
fn a_row_without_a_number_leaves_what_the_others_add_up_to() {
    let elapsed = |work: &RecordedWork| (work.elapsed_ms, work.at_least(WorkMeasure::Elapsed));
    let known = |rows, known| Some(UnreadWork { measure: WorkMeasure::Elapsed, rows, known });
    let whole = work_of([Some(10.0), Some(20.0), Some(5.0)]);
    assert_eq!(elapsed(&whole), (Some(70.0), known(0, 70.0)));
    for means in [[None, Some(20.0), Some(5.0)], [Some(20.0), None, Some(5.0)], [Some(20.0), Some(5.0), None]] {
        assert_eq!(elapsed(&work_of(means)), (None, known(1, 50.0)), "{means:?}");
    }
    assert_eq!(elapsed(&work_of([None, Some(5.0), None])), (None, known(2, 10.0)));
    assert_eq!(elapsed(&work_of([None; 3])), (None, None), "the source has no such number at all");
}

#[test]
fn a_measure_that_a_row_does_not_have_is_not_a_missing_number() {
    let mut without = fragment("normal 1", 1, 1.0);
    without.metrics.clear();
    let mut unread = fragment("normal 2", 1, 1.0);
    unread.metrics[0].average = None;
    let known = fragment("normal 3", 1, 1.0);
    for rows in [[&without, &unread, &known], [&known, &unread, &without]] {
        let totals = CapturedTotals::from_measurements(&interval(), rows, RULES, |_| Ok(None)).unwrap().unwrap();
        assert_eq!(totals.work().unwrap().at_least(WorkMeasure::Elapsed), None);
    }
}

#[test]
fn a_kind_of_wait_without_all_its_numbers_withholds_the_waits_of_a_report_but_not_the_other_kinds() {
    let lock = WorkMeasure::Wait { class: WaitClass::Lock };
    let waits = |unread: &[UnreadWork]| CountedWaits {
        recorded: RecordedWaits { known_ms: [(WaitClass::Lock, 7.0), (WaitClass::Io, 5.0)].into(), unassigned_ms: 0.0 },
        unread: unread.to_vec(),
    };
    let missing = UnreadWork { measure: lock, rows: 1, known: 7.0 };
    let one_missing = [missing];
    let totals = |unread: &[UnreadWork]| {
        let row = fragment("normal 1", 1, 1.0);
        let totals = CapturedTotals::from_measurements(&interval(), [&row], RULES, |_| Ok(None)).unwrap().unwrap();
        totals.with_waits(Some(waits(unread)))
    };
    let work = totals(&one_missing).work().unwrap();
    assert_eq!((work.amount(lock), work.at_least(lock)), (None, Some(missing)));
    assert_eq!(work.amount(WorkMeasure::Wait { class: WaitClass::Io }), Some(5.0));
    let of_report = |totals: &CapturedTotals| totals.denominator().unwrap().recorded.waits;
    assert_eq!(of_report(&totals(&[])), Some(waits(&[]).recorded));
    assert_eq!(of_report(&totals(&one_missing)), None);
    for (mut one, other) in [(totals(&one_missing), totals(&[])), (totals(&[]), totals(&one_missing))] {
        one.merge_disjoint(other).unwrap();
        assert_eq!(of_report(&one), None);
        assert_eq!(one.work().unwrap().at_least(lock), Some(UnreadWork { known: 14.0, ..missing }));
    }
}

#[test]
fn missing_bodies_keep_cost_but_unresolved_references_withhold_the_denominator() {
    let row = fragment("sample", 2, 10.0);
    for origin in [None, Some(StatementOrigin::Unknown), Some(StatementOrigin::Application)] {
        let totals = CapturedTotals::from_measurements(&interval(), [&row], RULES, |_| Ok(origin)).unwrap().unwrap();
        assert_eq!(totals.denominator().unwrap().time_ms, 20.0);
    }
    for origin in [StatementOrigin::EngineInternal, StatementOrigin::Culprit, StatementOrigin::CulpritMonitoring] {
        let totals =
            CapturedTotals::from_measurements(&interval(), [&row], RULES, |_| Ok(Some(origin))).unwrap().unwrap();
        assert!(totals.is_empty());
    }
    let mut unresolved = fragment("unresolved", 0, 10.0);
    unresolved.key.references.query = None;
    assert!(
        CapturedTotals::from_measurements(&interval(), [&row, &unresolved], RULES, |_| Ok(None)).unwrap().is_none()
    );
}

#[test]
fn a_fragment_outside_its_native_window_never_becomes_a_workload() {
    let mut row = fragment("outside", 1, 5.0);
    row.last_execution_at = Some("2026-01-01T01:00:00.000000001Z".into());
    assert!(CapturedTotals::from_measurements(&interval(), [&row], RULES, |_| Ok(None)).unwrap().is_none());
    let mut limits = Vec::new();
    let rows = [(Some("fragment"), &row)];
    assert!(RuntimeSummary::aggregate(&interval(), "group", rows.into_iter(), RULES, &mut limits).unwrap().is_none());
    assert_eq!(limits.len(), 1);
    assert_eq!(limits[0].about, Some(LimitedPart::Row("fragment".into())));
    assert_eq!(limits[0].reason, CollectedAnalysisLimit::RuntimeBounds);
}

#[test]
fn read_counts_weight_each_population_once_and_retain_a_measured_zero() {
    for unit in [RuntimeMetricUnit::Count, RuntimeMetricUnit::Pages { bytes_per_page: 8192 }] {
        let mut first = fragment("first", 2, 10.0);
        let mut second = fragment("second", 3, 5.0);
        for (row, average) in [(&mut first, 3.5), (&mut second, 2.0)] {
            row.metrics.push(RuntimeMetric::average(RuntimeMetricKey::LogicalReads, unit, average));
            row.metrics.push(RuntimeMetric::average(RuntimeMetricKey::PhysicalReads, unit, 0.0));
            assert!(row.is_valid());
        }
        let rows = [(Some("a"), &first), (Some("b"), &second)];
        let mut limits = Vec::new();
        let total =
            RuntimeSummary::aggregate(&interval(), "group", rows.into_iter(), RULES, &mut limits).unwrap().unwrap();
        assert_eq!((total.logical_reads, total.physical_reads), (Some(13.0), Some(0.0)));
        assert!(limits.is_empty());
    }
}

#[test]
fn incompatible_or_absent_reads_do_not_create_partial_totals_or_hide_runtime() {
    let mut first = fragment("first", 2, 10.0);
    first.metrics.push(RuntimeMetric::average(RuntimeMetricKey::LogicalReads, RuntimeMetricUnit::Count, 5.0));
    for unit in [None, Some(RuntimeMetricUnit::Bytes), Some(RuntimeMetricUnit::Pages { bytes_per_page: 4096 })] {
        let mut second = fragment("second", 3, 5.0);
        if let Some(unit) = unit {
            second.metrics.push(RuntimeMetric::average(RuntimeMetricKey::LogicalReads, unit, 7.0));
        }
        assert!(second.is_valid());
        let rows = [(Some("a"), &first), (Some("b"), &second)];
        let mut limits = Vec::new();
        let total =
            RuntimeSummary::aggregate(&interval(), "group", rows.into_iter(), RULES, &mut limits).unwrap().unwrap();
        assert_eq!(total.stats.known_runtime(), Some((5.0, 35.0, 7.0)));
        assert_eq!((total.logical_reads, total.physical_reads), (None, None));
        if unit.is_some() {
            assert_eq!(limits[0].reason, CollectedAnalysisLimit::MetricNotProjected);
            assert_eq!(limits[0].about, Some(LimitedPart::Row("b".into())));
        }
    }
}

#[test]
fn the_time_of_all_executions_is_known_only_with_a_duration_and_an_exact_count() {
    let row = fragment("one", 3, 20.0);
    assert_eq!(row.total_time_ms(), Some(60.0));
    let exact = RuntimeMeasurement { executions: crate::Counter::new(MAX_EXACT_COUNT), ..row.clone() };
    assert_eq!(exact.total_time_ms(), Some(MAX_EXACT_COUNT as f64 * 20.0));
    let above = RuntimeMeasurement { executions: crate::Counter::new(MAX_EXACT_COUNT + 1), ..row.clone() };
    assert_eq!(above.total_time_ms(), None);
    assert_eq!(RuntimeMeasurement { metrics: vec![], ..row }.total_time_ms(), None);
}

fn measured(
    native: &str,
    executions: u64,
    metrics: &[(RuntimeMetricKey, RuntimeMetricUnit, f64)],
) -> RuntimeMeasurement<Infallible> {
    let mut row = fragment(native, executions, 1.0);
    row.metrics.extend(metrics.iter().map(|(key, unit, mean)| RuntimeMetric::average(key.clone(), *unit, *mean)));
    row
}

fn recorded(rows: &[RuntimeMeasurement<Infallible>]) -> RecordedTotals {
    let totals = CapturedTotals::from_measurements(&interval(), rows, RULES, |_| Ok(None)).unwrap().unwrap();
    totals.denominator().unwrap().recorded
}

#[test]
fn a_period_adds_up_the_rows_and_reads_of_every_statement() {
    use RuntimeMetricKey::{LogBytes, LogicalReads, PhysicalReads, Rows, TemporaryBlocksWritten};
    use RuntimeMetricUnit::{Bytes, Count};
    let pages = RuntimeMetricUnit::Pages { bytes_per_page: 8192 };
    let first = measured("first", 2, &[(Rows, Count, 3.0), (LogicalReads, pages, 10.0), (PhysicalReads, pages, 1.0)]);
    let second = measured("second", 5, &[(Rows, Count, 1.0), (LogicalReads, pages, 4.0), (PhysicalReads, pages, 0.0)]);
    let known = RecordedTotals {
        rows: Some(11.0),
        logical_reads: Some(40.0),
        physical_reads: Some(2.0),
        log_bytes: None,
        temporary_bytes: None,
        planning_ms: None,
        io_ms: None,
        waits: None,
    };
    assert_eq!(recorded(&[first.clone(), second.clone()]), known);

    // A statement that ran but has no such measure makes only that sum unknown.
    let no_reads = measured("third", 1, &[(Rows, Count, 1.0), (PhysicalReads, pages, 0.0)]);
    let partial = RecordedTotals { rows: Some(12.0), logical_reads: None, ..known.clone() };
    assert_eq!(recorded(&[first.clone(), second.clone(), no_reads]), partial);
    let never_ran = measured("fourth", 0, &[]);
    assert_eq!(recorded(&[first, second, never_ran]), known);
    let other_unit = measured("fifth", 1, &[(Rows, pages, 1.0), (LogBytes, Count, 1.0)]);
    let recorded_in_others = recorded(&[other_unit]);
    assert_eq!((recorded_in_others.rows, recorded_in_others.log_bytes), (None, None));

    let writes = |name, runs, log, pages_written| {
        measured(name, runs, &[(LogBytes, Bytes, log), (TemporaryBlocksWritten, pages, pages_written)])
    };
    let written = recorded(&[writes("sixth", 2, 100.0, 3.0), writes("seventh", 1, 5.0, 0.0)]);
    assert_eq!((written.log_bytes, written.temporary_bytes), (Some(205.0), Some(49_152.0)));
    assert_eq!((written.planning_ms, written.io_ms), (None, None), "nobody measured these");
}

/// The hours of one statement that waits for locks: its own lock waits and those of all statements.
const LOCK_WAITS_MS: [(f64, f64); 7] = [
    (4849.0, 4955.0),
    (6693.0, 6823.0),
    (3230.0, 3400.0),
    (3605.0, 3621.0),
    (7958.0, 8588.0),
    (5865.0, 5896.0),
    (6318.0, 6367.0),
];

fn waits<const N: usize>(known_ms: [(WaitClass, f64); N]) -> RecordedWaits {
    RecordedWaits { known_ms: known_ms.into(), unassigned_ms: 0.0 }
}

fn locks(ms: f64) -> RecordedTotals {
    RecordedTotals { waits: Some(waits([(WaitClass::Lock, ms)])), ..RecordedTotals::nothing() }
}

#[test]
fn a_share_of_several_hours_comes_from_their_sums() {
    let (mut own, mut all) = (RecordedTotals::nothing(), RecordedTotals::nothing());
    for (statement, every) in LOCK_WAITS_MS {
        own.add(&locks(statement));
        all.add(&locks(every));
    }
    let lock = |totals: &RecordedTotals| totals.waits.as_ref().unwrap().known_ms[&WaitClass::Lock];
    assert_eq!((lock(&own), lock(&all)), (38_518.0, 39_650.0));
    assert_eq!((lock(&own) / lock(&all) * 1000.0).round(), 971.0);
}

#[test]
fn one_hour_with_unknown_waits_makes_only_the_waits_unknown() {
    let hour = |recorded: Option<RecordedWaits>| {
        CapturedTotals::from_measurements(&interval(), [&fragment("hour", 1, 10.0)], RULES, |_| Ok(None))
            .unwrap()
            .unwrap()
            .with_waits(recorded.map(|recorded| CountedWaits { recorded, unread: Vec::new() }))
    };
    let known = Some(RecordedWaits { unassigned_ms: 3.0, ..waits([(WaitClass::Lock, 5.0), (WaitClass::Io, 1.0)]) });
    let mut totals = hour(known.clone());
    totals.merge_disjoint(hour(Some(RecordedWaits { unassigned_ms: 0.5, ..waits([(WaitClass::Lock, 2.0)]) }))).unwrap();
    let both = totals.denominator().unwrap().recorded.waits;
    let sums = waits([(WaitClass::Lock, 7.0), (WaitClass::Io, 1.0)]);
    assert_eq!(both, Some(RecordedWaits { unassigned_ms: 3.5, ..sums }));
    totals.merge_disjoint(hour(None)).unwrap();
    assert_eq!(totals.denominator().unwrap().recorded.waits, None);
    // A later complete hour can't bring them back.
    totals.merge_disjoint(hour(known)).unwrap();
    let denominator = totals.denominator().unwrap();
    assert_eq!(denominator.recorded.waits, None);
    assert_eq!((denominator.executions, denominator.time_ms), (4.0, 40.0));
}

#[test]
fn a_sum_that_loses_a_part_is_unknown() {
    let mut totals = RecordedTotals { rows: Some(1e16), ..locks(1e16) };
    totals.add(&RecordedTotals { rows: Some(1.0), ..locks(1.0) });
    assert_eq!((totals.rows, totals.waits, totals.logical_reads), (None, None, Some(0.0)));
    let unassigned = |ms| RecordedTotals {
        waits: Some(RecordedWaits { unassigned_ms: ms, ..Default::default() }),
        ..RecordedTotals::nothing()
    };
    let mut totals = unassigned(1e16);
    totals.add(&unassigned(1.0));
    assert_eq!(totals.waits, None);
}

#[test]
fn the_work_of_a_period_has_its_longest_run_only_when_every_part_measured_it() {
    let work = |rows: &[RuntimeMeasurement<Infallible>]| {
        CapturedTotals::from_measurements(&interval(), rows, RULES, |_| Ok(None)).unwrap().unwrap().work()
    };
    let rows = [fragment("slow", 2, 30.0), fragment("fast", 3, 10.0), fragment("idle", 0, 90.0)];
    let both = work(&rows).unwrap();
    assert_eq!((both.calls, both.elapsed_ms, both.longest_ms), (5.0, Some(90.0), Some(32.0)));
    assert_eq!((both.extent, both.cpu_ms), (WorkExtent::Exact, None));

    let mut unmeasured = rows.clone();
    unmeasured[1].metrics[0].maximum = None;
    let one_unknown = work(&unmeasured).unwrap();
    assert_eq!((one_unknown.elapsed_ms, one_unknown.longest_ms), (Some(90.0), None));

    let largest = fragment("most that can be counted", MAX_EXACT_COUNT, 1.0);
    assert_eq!(work(std::slice::from_ref(&largest)).unwrap().calls, MAX_EXACT_COUNT as f64);
    assert_eq!(work(&[largest, fragment("one more", 1, 1.0)]), None);
}

#[test]
fn the_longest_run_of_two_periods_is_the_longer_one() {
    let period = |mean_ms| {
        CapturedTotals::from_measurements(&interval(), [&fragment("one", 1, mean_ms)], RULES, |_| Ok(None))
            .unwrap()
            .unwrap()
    };
    for (first, second) in [(5.0, 9.0), (9.0, 5.0)] {
        let mut both = period(first);
        both.merge_disjoint(period(second)).unwrap();
        assert_eq!(both.work().unwrap().longest_ms, Some(11.0));
    }
    let mut unknown = fragment("one", 1, 5.0);
    unknown.metrics[0].maximum = None;
    let mut both = period(5.0);
    let unmeasured = CapturedTotals::from_measurements(&interval(), [&unknown], RULES, |_| Ok(None));
    both.merge_disjoint(unmeasured.unwrap().unwrap()).unwrap();
    assert_eq!(both.work().unwrap().longest_ms, None);
}

#[test]
fn a_run_that_was_cancelled_isnt_how_long_the_statement_needs() {
    let work = |rows: &[RuntimeMeasurement<Infallible>]| {
        CapturedTotals::from_measurements(&interval(), rows, RULES, |_| Ok(None)).unwrap().unwrap().work().unwrap()
    };
    let ends = |rows: &[_]| {
        let work = work(rows);
        assert!(work.is_valid());
        (work.longest_ms, work.longest_normal_ms, work.failed_calls)
    };
    let normal = fragment("normal", 90, 40.0);
    let (cancelled, broken) = (fragment("failed at the time limit", 3, 30_000.0), fragment("failed", 2, 5.0));
    let all = [normal.clone(), cancelled.clone(), broken];
    assert_eq!(ends(&all), (Some(30_002.0), Some(42.0), Some(5.0)));
    assert_eq!(ends(std::slice::from_ref(&normal)), (Some(42.0), Some(42.0), Some(0.0)));
    assert_eq!(ends(&[cancelled]), (Some(30_002.0), Some(0.0), Some(3.0)), "no run ended normally");
    let unknown = [normal, fragment("somehow", 1, 7.0)];
    assert_eq!(ends(&unknown), (Some(42.0), None, None), "nobody knows how one of them ended");
    let idle = [all[0].clone(), fragment("somehow", 0, 7.0)];
    assert_eq!(ends(&idle), (Some(42.0), Some(42.0), Some(0.0)), "nothing ran in that one");
}

#[test]
fn two_periods_know_how_their_runs_ended_only_if_each_of_them_does() {
    let period = |native: &str, runs, mean_ms| {
        let rows = [fragment(native, runs, mean_ms)];
        CapturedTotals::from_measurements(&interval(), &rows, RULES, |_| Ok(None)).unwrap().unwrap()
    };
    let mut both = period("normal", 9, 4.0);
    both.merge_disjoint(period("normal", 9, 8.0)).unwrap();
    both.merge_disjoint(period("failed", 2, 90.0)).unwrap();
    let work = both.work().unwrap();
    assert_eq!((work.longest_normal_ms, work.failed_calls), (Some(10.0), Some(2.0)));
    both.merge_disjoint(period("somehow", 1, 1.0)).unwrap();
    let work = both.work().unwrap();
    assert_eq!((work.calls, work.longest_normal_ms, work.failed_calls), (21.0, None, None));
}
