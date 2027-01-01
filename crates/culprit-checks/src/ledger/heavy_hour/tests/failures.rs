//! The runs of a statement that failed, as a part of its own runs.
use super::*;
use crate::ledger::HoursBefore;
use culprit_check_kit::incident_limit::FailureLimit;

const FAILED: HeavyMeasure = HeavyMeasure::FailedRuns;

fn limit() -> HeavyHour {
    HourIncident::that_looks_at(FAILED).limit
}

fn id() -> StatementId {
    with_text("INSERT INTO visits")
}

fn failed(hour: i64, failures: f64, all: f64) -> HourPage {
    let (failed, runs) = (own_key(&id(), FAILED), whole_key(&id(), FAILED));
    let measured = [failed.measure, runs.measure].into();
    HourPage { measured, ..at(hour, page(1, Covered::whole(), &[(failed, sum(failures)), (runs, sum(all))])) }
}

fn ledger(pages: Vec<HourPage>, last: i64) -> Ledger {
    open(pages, limit().window(UtcHour(last)))
}

fn judged(ledger: &Ledger) -> HeavyHourState {
    limit().judge(ledger, &id(), FAILED)
}

/// After three hours in which `before` of 1,000 runs failed.
fn judge(before: f64, last: HourPage) -> HeavyHourState {
    let pages = (96..99).map(|hour| failed(hour, before, 1_000.0)).chain([last]).collect();
    judged(&ledger(pages, 99))
}

#[test]
fn a_statement_that_fails_far_more_often_than_before_is_an_incident() {
    let state = judge(20.0, failed(99, 40.0, 1_000.0));
    let expected = HourOfWork { own: 40.0, whole: 1_000.0, extent: WorkExtent::Exact };
    let HeavyHourState::Heavy { work, earlier } = &state else { panic!("{state:?}") };
    assert_eq!((*work, earlier.compared, earlier.highest), (expected, HourCompared::Unusual, 20.0));
    assert!(state.is_incident());
    // Not twice as many as before, and as many as always.
    assert!(!judge(20.0, failed(99, 39.0, 1_000.0)).is_incident());
    assert!(!judge(20.0, failed(99, 20.0, 1_000.0)).is_incident());
}

/// A deployment can break a statement on the day on which the collector was installed, or after an hour that it lost.
#[test]
fn a_statement_that_never_failed_needs_only_three_hours_before_it() {
    let after = |hours: Vec<i64>| {
        let quiet = hours.into_iter().map(|hour| failed(hour, 0.0, 1_000.0));
        judged(&ledger(quiet.chain([failed(99, 40.0, 1_000.0)]).collect(), 99))
    };
    assert!(after(vec![96, 97, 98]).is_incident() && !after(vec![97, 98]).is_incident());
    for lost in [75, 90] {
        assert!(after((75..99).filter(|hour| *hour != lost).collect()).is_incident(), "{lost}");
    }
}

/// The limit of one hour is the one that each read of the history had.
#[test]
fn both_the_number_and_the_part_of_the_runs_count() {
    for (failures, runs, is_enough) in [(5.0, 500.0, true), (5.0, 501.0, false), (4.0, 4.0, false), (5.0, 5.0, true)] {
        assert_eq!(judge(1.0, failed(99, failures, runs)).is_incident(), is_enough, "{failures} of {runs}");
        assert_eq!(FailureLimit::STATEMENT.is_reached_by(failures, runs), is_enough, "{failures} of {runs}");
    }
}

#[test]
fn without_three_earlier_hours_nobody_knows_whether_it_always_fails() {
    let last = || failed(99, 40.0, 1_000.0);
    let compared = |pages| match judged(&ledger(pages, 99)) {
        HeavyHourState::Heavy { earlier, .. } => earlier.compared,
        state => panic!("{state:?}"),
    };
    let fails = |hour| failed(hour, 1.0, 1_000.0);
    assert_eq!(compared(vec![fails(97), fails(98), last()]), HourCompared::TooFewHours);
    assert_eq!(compared(vec![fails(96), fails(97), fails(98), last()]), HourCompared::Unusual);
    // An hour in which nobody counted the failures says nothing about them.
    let mut uncounted = failed(98, 0.0, 1_000.0);
    uncounted.measured.remove(&LedgerMeasure::Failures);
    assert_eq!(compared(vec![fails(96), fails(97), uncounted.clone(), last()]), HourCompared::TooFewHours);
    assert_eq!(judged(&ledger(vec![uncounted], 98)), HeavyHourState::Unknown);
}

/// A few failures are a large part of the first runs of a busy hour, but not of the hour.
#[test]
fn a_running_hour_is_measured_by_how_often_the_statement_usually_runs() {
    let running = |usual, failures| {
        let last = HourPage { covered: part(0, 300), ..failed(99, failures, 50.0) };
        let before = (96..99).map(|hour| failed(hour, 1.0, usual));
        judged(&ledger(before.chain([last]).collect(), 99))
    };
    assert!(running(1_000.0, 10.0).is_incident() && running(1_000.0, 50.0).is_incident());
    assert_eq!(running(1_001.0, 10.0), HeavyHourState::Unknown);
    assert_eq!(running(50.0, 4.0), HeavyHourState::Unknown, "more can come");
}

#[test]
fn failures_are_over_after_three_quiet_hours() {
    let hours = |quiet: &[i64], last: i64| {
        let pages = (100..=last).filter(|hour| *hour != 102).map(|hour| {
            let failures = if quiet.contains(&hour) { 1.0 } else { 40.0 };
            failed(hour, failures, 1_000.0)
        });
        let window = HoursBefore { before: UtcHour(last + 1), hours: 24 };
        quiet_after(&open(pages.collect(), window), &incident(id(), &[FAILED]), UtcHour(100)..UtcHour(last + 1))
            .map(|quiet| quiet.start)
    };
    assert_eq!(hours(&[100, 101, 103], 103), Some(UtcHour(100)), "nobody read the hour in between");
    assert_eq!(hours(&[100, 101], 103), None);
    assert_eq!(hours(&[100, 103, 104, 105], 105), Some(UtcHour(103)));
}

/// A small statement can fall below the ranking cutoff once it stops failing. The hour still
/// accounts for all failures, including those outside the ranking.
fn below_cutoff(hour: i64, unassigned_failures: f64) -> HourPage {
    let mut page = failed(hour, 0.0, 0.0);
    page.entries.clear();
    left_out(&mut page, whole_key(&id(), FAILED).measure, sum(83.0));
    if unassigned_failures > 0.0 {
        left_out(&mut page, LedgerMeasure::Failures, sum(unassigned_failures));
    }
    page
}

#[test]
fn an_uncertain_run_count_cannot_hide_a_proven_quiet_hour() {
    let last = below_cutoff(103, 0.0);
    let hours = |last| ledger(vec![failed(100, 24.0, 61.0), failed(101, 0.0, 4.0), failed(102, 0.0, 5.0), last], 103);
    let quiet = |last| quiet_after(&hours(last), &incident(id(), &[FAILED]), UtcHour(101)..UtcHour(104));
    assert_eq!(quiet(last.clone()), Some(UtcHour(101)..UtcHour(104)));
    assert!(quiet(below_cutoff(103, 4.0)).is_some());
    assert_eq!(quiet(below_cutoff(103, 5.0)), None);
    assert_eq!(quiet(HourPage { skipped: true, ..last.clone() }), None);
    assert_eq!(quiet(HourPage { covered: part(0, 300), ..last.clone() }), None);
    let mut unmeasured = last;
    unmeasured.measured.remove(&LedgerMeasure::Failures);
    assert_eq!(quiet(unmeasured), None);
}

#[test]
fn a_large_failure_count_with_an_uncertain_share_is_inconclusive() {
    assert_eq!(judge(0.0, below_cutoff(99, 5.0)), HeavyHourState::Unknown);
}
