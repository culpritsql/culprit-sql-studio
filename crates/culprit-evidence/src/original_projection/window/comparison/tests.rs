use super::{
    CapturedTotals, CollectedComparisonGap as Gap, CollectedQueryPopulation as Population, CollectedWindowInput,
    MAX_EXACT_COUNT, PeriodSelection, PreparedPopulation, PublishedResourceWindow, stats,
};
use crate::original_projection::tests::receipt;
use culprit_model::{TelemetryInterval, error_detail::DeliveryProblem, workload::Workload};

const START: &str = "2020-01-01T06:00:00Z";
const END: &str = "2020-01-01T12:00:00Z";

fn input(id: &str, from: &str, until: &str) -> CollectedWindowInput {
    CollectedWindowInput {
        original: receipt(id, "native", "1", id),
        interval: TelemetryInterval { native_id: id.into(), from: from.into(), until: until.into() },
        read_complete: true,
        runtime_rows: Some(0),
        wait_rows: Some(0),
        queries: vec![],
    }
}

fn periods(edges: &[&str], gaps: &mut Vec<Gap>) -> culprit_model::Result<Option<PeriodSelection>> {
    let inputs =
        edges.windows(2).enumerate().map(|(i, edge)| input(&(i + 1).to_string(), edge[0], edge[1])).collect::<Vec<_>>();
    let observed = PublishedResourceWindow { from: edges[0].into(), until: edges.last().unwrap().to_string() };
    PeriodSelection::select(inputs.iter(), &observed, true, &Population::Unpartitioned, gaps)
}

#[test]
fn native_period_selection_prefers_a_closer_boundary_even_one_nanosecond_apart() {
    let mut gaps = vec![];
    let chosen =
        periods(&[START, "2020-01-01T07:59:59.999999999Z", "2020-01-01T10:00:00Z", END], &mut gaps).unwrap().unwrap();
    assert_eq!((chosen.baseline, chosen.recent), (0, 2));
    assert_eq!(chosen.before.until, "2020-01-01T10:00:00.000000000Z");
    assert_eq!(chosen.after.from, chosen.before.until);
    let [Gap::NativeBoundarySelected { selected: earlier, .. }, Gap::NativeBoundarySelected { selected: later, .. }] =
        gaps.as_slice()
    else {
        panic!("both changed period boundaries must be reported")
    };
    assert_eq!(earlier.end, chosen.before.until);
    assert_eq!(later.start, chosen.after.from);
}

#[test]
fn a_native_midpoint_keeps_both_endpoints_until_the_requested_second_is_known() {
    let mut gaps = vec![];
    let chosen = periods(
        &[
            "2020-01-01T06:00:00.000000001Z",
            "2020-01-01T08:59:59Z",
            "2020-01-01T09:00:00Z",
            "2020-01-01T11:59:59.999999999Z",
        ],
        &mut gaps,
    )
    .unwrap()
    .unwrap();
    assert_eq!((chosen.baseline, chosen.recent), (0, 2));
    assert_eq!(chosen.before.until, "2020-01-01T09:00:00.000000000Z");
    assert_eq!(chosen.after.from, chosen.before.until);
    assert_eq!(chosen.after.until, "2020-01-01T11:59:59.999999999Z");
    assert!(gaps.iter().any(|gap| matches!(
        gap,
        Gap::NativeBoundarySelected { requested, selected }
        if requested.start == "2020-01-01T09:00:00Z" && selected.start == chosen.after.from
    )));
}

#[test]
fn exact_native_ties_choose_the_earlier_instant_and_keep_its_full_precision() {
    let chosen =
        periods(&[START, "2020-01-01T09:00:00.000000001+01:00", "2020-01-01T09:59:59.999999999Z", END], &mut vec![])
            .unwrap()
            .unwrap();
    assert_eq!((chosen.baseline, chosen.recent), (0, 1));
    assert_eq!(chosen.before.until, "2020-01-01T08:00:00.000000001Z");
    assert_eq!(chosen.after.from, chosen.before.until);
}

#[test]
fn native_period_selection_keeps_prior_inputs_outside_the_two_day_comparison() {
    let mut gaps = vec![];
    let chosen = periods(&[START, "2020-01-02T06:00:00Z", "2020-01-03T06:00:00Z", "2020-01-04T06:00:00Z"], &mut gaps)
        .unwrap()
        .unwrap();
    assert_eq!((chosen.baseline, chosen.recent), (1, 2));
    assert_eq!(chosen.before.from, "2020-01-02T06:00:00.000000000Z");
    assert_eq!(chosen.after.from, "2020-01-03T06:00:00.000000000Z");
    assert!(gaps.is_empty());
}

#[test]
fn admission_reports_all_inapplicable_reasons_without_comparing_partial_originals() {
    let mut incomplete = input("1", START, END);
    incomplete.read_complete = false;
    let observed = PublishedResourceWindow { from: START.into(), until: END.into() };
    let mut gaps = vec![];
    assert!(
        PeriodSelection::select([&incomplete].into_iter(), &observed, false, &Population::Unknown, &mut gaps)
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        gaps.as_slice(),
        [Gap::UnqualifiedScope, Gap::UnknownPopulation, Gap::IncompleteOriginal, Gap::TooFewIntervals]
    ));
}

#[test]
fn missing_overlapping_and_invalid_intervals_do_not_acquire_a_complete_denominator() {
    let observed = PublishedResourceWindow { from: START.into(), until: END.into() };
    let first = input("1", START, "2020-01-01T09:00:00Z");
    for start in ["2020-01-01T09:00:00.000000001Z", "2020-01-01T08:59:59.999999999Z", "invalid"] {
        let last = input("2", start, END);
        let result = PeriodSelection::select(
            [&first, &last].into_iter(),
            &observed,
            true,
            &Population::Unpartitioned,
            &mut vec![],
        );
        assert_eq!(result.err().unwrap().detail, DeliveryProblem::Integrity.error().detail);
    }
    assert!(
        PeriodSelection::select(std::iter::empty(), &observed, true, &Population::Unpartitioned, &mut vec![]).is_err()
    );
}

/// All its measurements were read, and there are none.
fn empty(interval: TelemetryInterval) -> PreparedPopulation<Workload> {
    let none = std::iter::empty();
    PreparedPopulation {
        population: Population::Unpartitioned,
        totals: CapturedTotals::from_measurements::<()>(&interval, none, Default::default(), |_| unreachable!())
            .unwrap(),
        query_inputs: vec![],
        workload: None,
        ranked: None,
        without_text: None,
        partial: false,
        limitations: vec![],
    }
}

#[test]
fn only_a_source_that_recorded_all_the_time_and_was_read_proves_that_nothing_ran() {
    use culprit_model::derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation};
    use culprit_protocol::{IntervalRecording, PartlyRecorded};
    let mut hour = empty(input("1", START, END).interval);
    assert!(hour.nothing_ran(IntervalRecording::Throughout));
    for because in [PartlyRecorded::NothingOlder, PartlyRecorded::Stopped] {
        assert!(!hour.nothing_ran(IntervalRecording::MaybePartly { because }), "{because:?}");
    }
    hour.limitations = vec![CollectedAnalysisLimitation::new(None, CollectedAnalysisLimit::WaitWithoutRuntime)];
    assert!(!hour.nothing_ran(IntervalRecording::Throughout), "something waited");
    hour.limitations = vec![CollectedAnalysisLimitation::new(None, CollectedAnalysisLimit::WaitCaptureDisabled)];
    assert!(hour.nothing_ran(IntervalRecording::Throughout), "the waits were never needed");
    hour.totals = None;
    assert!(!hour.nothing_ran(IntervalRecording::Throughout), "its measurements weren't all read");
}

#[test]
fn an_empty_measured_population_and_an_unavailable_period_are_distinct() {
    let mut gaps = vec![];
    let middle = "2020-01-01T09:00:00Z";
    let chosen = periods(&[START, middle, END], &mut gaps).unwrap().unwrap();
    let before = empty(input("1", START, middle).interval);
    let mut after = empty(input("2", middle, END).interval);
    let data = chosen.measurements(&before, &after, &mut gaps).unwrap().unwrap();
    assert_eq!(data.baseline_total.executions, Some(0.0));
    assert_eq!(data.recent_total.executions, Some(0.0));
    assert!(gaps.is_empty());
    after.partial = true;
    assert!(chosen.measurements(&before, &after, &mut gaps).unwrap().is_some());
    assert!(matches!(gaps.as_slice(), [Gap::IncompleteQueryProjection]));
    gaps.clear();
    after.totals = None;
    assert!(chosen.measurements(&before, &after, &mut gaps).unwrap().is_none());
    assert!(matches!(gaps.as_slice(), [Gap::MissingRuntimeDenominator]));
    after.population = Population::Unknown;
    assert!(chosen.measurements(&before, &after, &mut gaps).is_err());
}

#[test]
fn interval_statistics_refuse_unrepresentable_counts_and_impossible_times() {
    let max = MAX_EXACT_COUNT as f64;
    assert_eq!(stats(max, 1.0, None, None).unwrap().executions, Some(max));
    for (count, time) in [(0.5, 1.0), (-1.0, 1.0), (max + 2.0, 1.0), (1.0, -1.0), (1.0, f64::INFINITY)] {
        assert_eq!(stats(count, time, None, None).unwrap_err().detail, DeliveryProblem::Integrity.error().detail);
    }
}
