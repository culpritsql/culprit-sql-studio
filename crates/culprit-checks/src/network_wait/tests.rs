//! Recorded network waits: what their total proves, and what it doesn't.
use super::NetworkWaitDiagnosis;
use culprit_check_kit::test_support::{ScanFixture, findings};
use culprit_model::{
    Severity, Unit,
    finding::Finding,
    format,
    waits::{QueryWaitCoverage, WaitClass, WaitStat},
    workload::{QueryStat, Workload},
};

/// One statement's day: 2 runs over 10 s, with this much recorded network wait.
fn capture(recorded_ms: f64) -> (Workload, QueryStat) {
    let scan = ScanFixture::healthy()
        .query("42", "SELECT id, payload FROM application_events WHERE id > @id", |query| {
            query.executions = 2.0;
            query.total_time_ms = 10_000.0;
            query.mean_time_ms = 5_000.0;
            query.rows = Some(4_000.0);
            query.waits = vec![WaitStat {
                mechanism: None,
                category: Some(WaitClass::Network),
                wait_type: Some("Native.TransportWait".into()),
                wait_ms: Some(recorded_ms),
                tasks: None,
            }];
        })
        .workload(|workload| {
            workload.window_hours = Some(24.0);
            workload.window_start = Some("2026-10-10T12:00:00Z".into());
        })
        .admit();
    let mut workload = scan.base().fields().workload.clone().unwrap();
    let query = workload.queries.remove(0);
    (workload, query)
}

fn network_wait((workload, query): (Workload, QueryStat)) -> Vec<Finding> {
    let scan = ScanFixture::healthy().workload(|current| *current = Workload { queries: vec![query], ..workload });
    findings(&scan.admit(), &NetworkWaitDiagnosis)
}

#[test]
fn parallel_network_totals_are_not_elapsed_shares_or_proof_of_a_slow_client() {
    let findings = network_wait(capture(40_000.0));
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    let recorded = finding.metrics.iter().find(|metric| metric.is("check.network_wait.metric.recorded")).unwrap();
    assert_eq!(recorded.value, 40_000.0);
    assert_eq!(finding.impact.db_time_share, None);
    assert_eq!(finding.impact.time_ms_per_day, None);
    assert!(finding.metrics.iter().all(|metric| !matches!(metric.unit, Unit::Ratio)));
    assert!(finding.title.contains(&format::duration(40_000.0)) && !finding.title.contains('%'));
    assert!(finding.title.contains("2.0K counted rows per execution"), "{}", finding.title);
    assert!(finding.summary.contains("does not by itself identify a slow client"), "{}", finding.summary);
    assert!(!finding.summary.contains("had its results ready"), "{}", finding.summary);
    let fix = &finding.fix.as_ref().unwrap().summary;
    assert!(fix.contains("Inspect the native wait"), "{fix}");
    assert!(fix.contains("only when that evidence identifies the bottleneck"), "{fix}");
    assert!(finding.verify[0].contains("equivalent useful work, parameters and load"));
}

#[test]
fn positive_network_classes_do_not_need_a_full_capture() {
    for complete in [false, true] {
        let mut captured = capture(40_000.0);
        captured.1.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Network], complete });
        let findings = network_wait(captured);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].metrics[0].value, 40_000.0);
        assert_eq!(findings[0].caveats.is_empty(), complete);
    }
    let mut captured = capture(40_000.0);
    captured.1.waits.clear();
    captured.1.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Network], complete: false });
    assert!(network_wait(captured).is_empty(), "an unobserved class does not become a measured zero");
}

#[test]
fn invalid_rows_or_execution_counts_do_not_invent_result_size_context() {
    for invalid in [f64::NAN, f64::INFINITY, -1.0] {
        let mut captured = capture(40_000.0);
        captured.1.rows = Some(invalid);
        assert!(network_wait(captured)[0].metrics.iter().all(|metric| !metric.is("check.network_wait.metric.rows")));
    }
    for invalid in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        let mut captured = capture(40_000.0);
        captured.1.executions = invalid;
        assert!(network_wait(captured)[0].metrics.iter().all(|metric| !metric.is("check.network_wait.metric.rows")));
    }
}

#[test]
fn invalid_and_overflowing_network_totals_are_unknown() {
    for invalid in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, 0.0] {
        assert!(network_wait(capture(invalid)).is_empty(), "{invalid}");
    }
    let mut captured = capture(f64::MAX);
    captured.1.waits.push(captured.1.waits[0].clone());
    assert!(network_wait(captured).is_empty());
}

#[test]
fn unknown_or_short_native_period_does_not_turn_a_large_network_total_into_a_high_rate() {
    for hours in [None, Some(0.0), Some(0.5)] {
        let mut captured = capture(3_600_000.0);
        captured.0.window_start = None;
        captured.0.window_end = None;
        captured.0.window_hours = hours;
        assert_eq!(network_wait(captured)[0].severity, Severity::Low);
    }
}

#[test]
fn counted_rows_do_not_establish_that_a_write_sent_a_large_result() {
    let mut captured = capture(40_000.0);
    captured.1.text = "UPDATE application_events SET archived = 1 WHERE created_at < @cutoff".into();
    let findings = network_wait(captured);
    assert_eq!(findings.len(), 1);
    assert!(findings[0].title.contains("counted rows"));
    assert!(!findings[0].title.contains("sending") && !findings[0].title.contains("returning"));
}

#[test]
fn a_statement_that_stopped_is_told_in_the_past() {
    let title = |last_seen: &str| {
        let mut captured = capture(40_000.0);
        captured.1.first_seen = captured.0.window_start.clone();
        captured.1.last_seen = Some(last_seen.into());
        captured.1.executions = 2_000.0;
        network_wait(captured).remove(0).title
    };
    assert!(title(ScanFixture::TAKEN_AT).contains(" has at least "));
    assert!(title("2026-10-10T14:00:00Z").contains(" had at least "));
}

/// A statement must be a hundredth of the work, and the recorded wait a quarter of its run time.
#[test]
fn a_small_statement_or_a_small_wait_is_not_reported() {
    let told = |recorded_ms, all_time_ms| {
        let mut captured = capture(recorded_ms);
        captured.0.total_time_ms = all_time_ms;
        !network_wait(captured).is_empty()
    };
    assert!(told(2_500.0, 10_000.0));
    assert!(!told(2_499.0, 10_000.0));
    assert!(told(2_500.0, 1_000_000.0));
    assert!(!told(2_500.0, 1_000_100.0));
}
