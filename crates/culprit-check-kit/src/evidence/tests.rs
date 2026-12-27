use culprit_model::{
    Severity::{High, Low, Medium},
    format::{epoch_seconds, iso_from_epoch},
    workload::Workload,
};
use serde_json::json;

use super::*;
use crate::{
    counter_period::CounterPeriod,
    settings::counter_rate_per_day,
    test_support::{FixtureScan, ScanFixture},
    workload_finding::{at_least_per_day, runs_phrase, workload_at_least},
};

/// One statement that ran `runs` times, counted over `hours`.
fn counted_over(hours: Option<f64>, runs: f64) -> FixtureScan {
    ScanFixture::healthy()
        .query("orders", "SELECT total FROM app.orders WHERE id = 7", |query| query.executions = runs)
        .workload(|workload| workload.window_hours = hours)
        .admit()
}

#[test]
fn a_limit_is_tight_from_eighty_percent_and_reached_from_ninety_five() {
    assert_eq!([79.0, 80.0].map(limit_is_tight), [false, true]);
    assert_eq!([94.0, 95.0].map(limit_is_reached), [false, true]);
}

/// A finding needs both a large share and a large amount: the smaller of the two decides.
#[test]
fn severity_needs_a_share_and_an_amount() {
    for (share, expected) in [(0.0, Low), (0.029, Low), (0.03, Medium), (0.149, Medium), (0.15, High), (1.0, High)] {
        assert_eq!(severity_for_share(share), expected, "{share}");
    }
    for (a_day, expected) in [(0.0, Low), (59_999.0, Low), (60_000.0, Medium), (599_999.0, Medium), (600_000.0, High)] {
        assert_eq!(severity_for_amount(a_day), expected, "{a_day} ms a day");
    }
    // Hours of the window, the time in them, and the share.
    for (hours, time_ms, share, expected) in [
        (24.0, 600_000.0, 1.0, High),
        (24.0, 600_000.0, 0.03, Medium),
        (24.0, 60_000.0, 1.0, Medium),
        (48.0, 60_000.0, 1.0, Low),
        (1.0, 2_500.0, 1.0, Medium),
        // Under an hour the time stands for itself.
        (0.9, 2_500.0, 1.0, Low),
        (0.9, 60_000.0, 1.0, Medium),
    ] {
        assert_eq!(severity_for_recent_time(hours, time_ms, share), expected, "{time_ms} ms in {hours} h, {share}");
    }
}

#[test]
fn an_unknown_period_never_grades_an_amount_above_low() {
    const AN_HOUR_MS: f64 = 3_600_000.0;
    let graded = |window_hours: Option<f64>| {
        let workload: Workload = serde_json::from_value(json!({
            "source": "fixture", "kind": "query-store", "windowed": true, "window_hours": window_hours,
            "query_count": 1.0, "total_time_ms": AN_HOUR_MS, "total_executions": 1.0, "queries": [],
        }))
        .unwrap();
        severity_for_workload_time(Some(&workload), workload.rate_per_day(AN_HOUR_MS), AN_HOUR_MS, 1.0)
    };
    assert_eq!(graded(Some(24.0)), High);
    assert_eq!(graded(Some(24.0 * 30.0)), Medium);
    assert_eq!(graded(Some(0.5)), High, "under an hour, the time counts as it came");
    assert_eq!(graded(None), Low);
}

/// A day is said after 20 hours, a rate is compared after one, and silence means something after a week.
#[test]
fn a_short_window_supports_less() {
    for (hours, measured) in [(19.9, false), (20.0, true), (f64::NAN, false), (f64::INFINITY, false)] {
        for basis in [RateBasis::WindowHours, RateBasis::CounterHours, RateBasis::ScanHours] {
            assert_eq!(basis(hours).per_day_is_measured(), measured, "{hours} h");
        }
        assert_eq!(silent_long_enough(hours * 3_600.0), measured, "{hours} h");
    }
    assert!(!RateBasis::Unknown.per_day_is_measured() && !RateBasis::ObservedTotal.per_day_is_measured());

    for (hours, rate) in [(None, None), (Some(0.9), None), (Some(1.0), Some(240.0)), (Some(24.0), Some(10.0))] {
        assert_eq!(counter_rate_per_day(hours, 10.0), rate, "counted for {hours:?} h");
        let scan = counted_over(hours, 10.0);
        assert_eq!(rate_per_day(&scan.scan(), Some(10.0)), rate, "a window of {hours:?} h");
    }
    for total in [-1.0, f64::NAN, f64::INFINITY] {
        assert_eq!(counter_rate_per_day(Some(24.0), total), None, "{total} is no count");
    }

    for (days, supported) in [(None, false), (Some(6.9), false), (Some(7.0), true), (Some(f64::INFINITY), false)] {
        assert_eq!(absence_is_supported(days), supported, "counted for {days:?} days");
    }
}

/// Up to a day, the runs themselves have to reach a daily threshold or the pace has to.
#[test]
fn a_daily_threshold_needs_a_window_somebody_can_date() {
    for (hours, runs, reached) in [
        (Some(240.0), 1_000.0, true),
        (Some(240.0), 999.0, false),
        (Some(12.0), 50.0, true),
        (Some(12.0), 49.0, false),
        (Some(0.5), 100.0, true),
        (Some(0.5), 99.0, false),
        (None, 1_000_000.0, false),
    ] {
        let fixture = counted_over(hours, runs);
        let workload = fixture.base().fields().workload.as_ref().unwrap();
        let query = &workload.queries[0];
        assert_eq!(at_least_per_day(workload, query, runs, 100.0), reached, "{runs} runs in {hours:?} h");
        let server = &fixture.base().fields().server;
        let by_server = workload_at_least(workload, server, fixture.engine().spec(), query, runs, 100.0);
        assert_eq!(by_server, reached, "{runs} runs in {hours:?} h");
    }
}

#[test]
fn runs_are_said_per_day_only_after_most_of_one() {
    let said = |hours, runs| {
        let fixture = counted_over(Some(hours), runs);
        runs_phrase(fixture.base().fields().workload.as_ref(), runs)
    };
    assert_eq!(said(20.0, 1_000.0), "about 1.2K times a day");
    assert_eq!(said(19.0, 1_000.0), "1.0K times in 19 hours");
    assert_eq!(said(240.0, 5.0), "5 times in the last 10 days");
}

/// A nightly job is quiet all day. Only work that was seen for most of the window has stopped after one day.
#[test]
fn a_statement_has_stopped_once_a_nightly_run_is_overdue() {
    let taken_at = epoch_seconds(ScanFixture::TAKEN_AT).unwrap();
    // It first ran so many hours before its last run, or before anybody counted, and has been silent for so many.
    let stopped = |ran_for: Option<f64>, silent: f64| {
        let last = taken_at - silent * SECONDS_PER_HOUR;
        let scan = ScanFixture::healthy()
            .query("orders", "SELECT total FROM app.orders WHERE id = 7", |query| {
                query.first_seen = ran_for.map(|hours| iso_from_epoch(last - hours * SECONDS_PER_HOUR));
                query.last_seen = Some(iso_from_epoch(last));
            })
            .admit();
        let workload = scan.base().fields().workload.as_ref().unwrap();
        query_stopped(workload, &workload.queries[0], true).is_some()
    };
    assert!(!stopped(Some(1.0), 25.9));
    assert!(stopped(Some(1.0), 26.0));
    // Half of the ten days it was watched.
    assert!(!stopped(Some(119.0), 21.0));
    assert!(stopped(Some(120.0), 21.0));
    assert!(stopped(None, 20.0));
    assert!(!stopped(None, 19.9));
}

#[test]
fn a_counted_period_is_said_in_the_unit_that_fits() {
    let said = |hours: f64| {
        CounterPeriod { start: culprit_model::key!("support.since.restart"), days: Some(hours / HOURS_PER_DAY) }.say()
    };
    assert_eq!(said(0.99), "in the 59 minutes since the server last restarted");
    assert_eq!(said(1.0), "in the hour since the server last restarted");
    assert_eq!(said(47.0), "in the 47 hours since the server last restarted");
    assert_eq!(said(48.0), "in the 2 days since the server last restarted");
}

#[test]
fn the_per_execution_spill_threshold_is_sixty_four_mebibytes() {
    assert_eq!(super::SPILL_MATTERS_BYTES, 67_108_864);
}
