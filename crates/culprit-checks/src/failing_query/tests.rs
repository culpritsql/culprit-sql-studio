use culprit_check_kit::{
    Check,
    engine_policy::EngineAnalysisPolicy,
    query_health::StatementPolicy,
    test_support::{FixtureScan, ScanFixture},
};
use culprit_model::{finding::Finding, workload::Workload};

use super::*;

/// Failed and cancelled runs, counted in the scan's own window.
static WINDOWED: StatementPolicy = StatementPolicy {
    failures: Some(FailureSource::WindowedAborts {
        capture: |_| Fix { summary: "Capture the errors.".into(), sql: None, cost: None },
    }),
    ..StatementPolicy::EMPTY
};

/// Failed runs with the code of a recent one, counted since the statement was first seen.
pub(crate) static CODED: StatementPolicy = StatementPolicy {
    failures: Some(FailureSource::NativeCodes {
        classify: |_, code| match code {
            Some("expected") => NativeFailure::Expected,
            Some("lock") => NativeFailure::Error(StatementError::LockWaitTimeout),
            _ => NativeFailure::Error(StatementError::Other),
        },
        advise: |_, error, holder| Fix {
            summary: format!(
                "{} {}",
                if error == StatementError::LockWaitTimeout { "Lock timeout:" } else { "Another error:" },
                holder.map_or("no holder".into(), |holder| holder.lead)
            ),
            sql: None,
            cost: None,
        },
    }),
    ..StatementPolicy::EMPTY
};

fn costs(aborted: Option<f64>, failed: Option<f64>, aborted_mean_ms: Option<f64>) -> QueryCosts {
    QueryCosts { aborted, failed, aborted_mean_ms, ..Default::default() }
}

fn coded(failed: f64, code: Option<&str>) -> QueryCosts {
    QueryCosts { top_error: code.map(Into::into), ..costs(None, Some(failed), None) }
}

/// A statement that ran `runs` times in the ten days of the window.
fn ran(scan: ScanFixture, id: &str, runs: f64, costs: QueryCosts) -> ScanFixture {
    scan.query(id, "UPDATE app.orders SET total = 1 WHERE id = 7", |query| {
        query.executions = runs;
        query.costs = Some(costs);
    })
}

pub(crate) fn admitted(scan: ScanFixture, statements: &StatementPolicy) -> FixtureScan {
    let scan = scan.admit();
    let owner = EngineAnalysisPolicy::default_for(scan.engine().spec().id);
    // Policies last as long as the program, so a test leaks its few bytes.
    let owner = Box::leak(Box::new(EngineAnalysisPolicy { statements: *statements, ..owner }));
    scan.with_policies(AnalysisPolicies::new([&*owner]).unwrap())
}

/// Once, with everything the fixture read: without the cancelled runs, a source that doesn't say it counts them has only
/// errors, and the finding says so.
fn reported(scan: ScanFixture, statements: &StatementPolicy) -> Vec<Finding> {
    let scan = admitted(scan, statements);
    let holder: CaptureWords =
        |_, _, _, _| culprit_check_kit::lock_advice::LockHolder { lead: "log".into(), sql: None };
    FailureDiagnosis::bind(scan.policies(), holder).run(&scan.scan()).unwrap().listed
}

fn only(scan: ScanFixture, statements: &StatementPolicy) -> Finding {
    let Ok([finding]) = <[_; 1]>::try_from(reported(scan, statements)) else { panic!("one statement fails") };
    finding
}

/// A hundred runs of one statement.
fn hundred(costs: QueryCosts, statements: &StatementPolicy) -> Finding {
    only(ran(ScanFixture::healthy(), "import", 100.0, costs), statements)
}

fn fix(finding: &Finding) -> &str {
    &finding.fix.as_ref().unwrap().summary
}

fn has(finding: &Finding, metric: &str) -> bool {
    finding.metrics.iter().any(|reading| reading.is(metric))
}

/// Fifteen, thirty, sixty and a hundred and twenty seconds are what drivers set.
#[test]
fn a_client_timeout_is_within_a_tenth_of_a_common_limit() {
    let limit = |seconds: f64| client_timeout(5.0, 0.0, Some(seconds * 1_000.0));
    assert_eq!((limit(13.4), limit(13.5), limit(16.5), limit(16.6)), (None, Some(15.0), Some(15.0), None));
    assert_eq!((limit(27.0), limit(33.0), limit(33.1)), (Some(30.0), Some(30.0), None));
    assert_eq!((limit(60.0), limit(120.0), limit(133.0)), (Some(60.0), Some(120.0), None));
    // The errors outnumber the cancelled runs, or nobody measured how long those took.
    assert_eq!(client_timeout(5.0, 5.0, Some(30_000.0)), Some(30.0));
    assert_eq!(client_timeout(5.0, 6.0, Some(30_000.0)), None);
    assert_eq!(client_timeout(0.0, 0.0, Some(30_000.0)), None);
    assert_eq!(client_timeout(5.0, 0.0, None), None);
}

#[test]
fn cancelled_runs_get_the_timeout_advice_and_errors_get_captured() {
    let advice = |aborted: f64, failed: f64, seconds: Option<f64>| {
        let costs = costs(Some(aborted), Some(failed), seconds.map(|seconds| seconds * 1_000.0));
        let finding = hundred(costs, &WINDOWED);
        (fix(&finding).to_owned(), finding.facts.advice.diagnostic_cleanup)
    };
    let (seen, cleanup) = advice(6.0, 6.0, Some(30.0));
    assert!(seen.contains("here about 30 s") && !cleanup, "{seen}");
    let (more, cleanup) = advice(7.0, 6.0, None);
    assert!(more.contains("the application's command timeout (30 s is the default") && !cleanup, "{more}");
    assert_eq!(advice(6.0, 6.0, None), ("Capture the errors.".into(), true));
    assert_eq!(advice(5.0, 6.0, Some(30.0)), ("Capture the errors.".into(), true));
}

#[test]
fn the_title_says_which_way_its_runs_ended() {
    let title = |aborted: Option<f64>, failed: Option<f64>, ms: Option<f64>| {
        hundred(costs(aborted, failed, ms), &WINDOWED).title
    };
    let expect = |title: String, words: &str| assert!(title.contains(words), "{title}");
    expect(title(Some(10.0), Some(10.0), None), " fails or times out 20% of the time");
    expect(title(Some(10.0), None, Some(30_000.0)), " times out 10% of the time, at about 30 s");
    expect(title(Some(10.0), Some(0.0), Some(5_000.0)), " is cancelled 10% of the time");
    expect(title(Some(0.0), Some(10.0), None), " fails 10% of the time");
    let part = hundred(costs(Some(0.0), Some(10.0), None), &WINDOWED).facts.query_part;
    assert_eq!(part, Some(culprit_model::finding::QueryPart::HadTheTrouble), "not its cause");
    expect(title(None, Some(100.0), None), " fails on every run");
    expect(hundred(coded(10.0, Some("1205")), &CODED).title, " fails 10% of the time (1205)");
}

#[test]
fn every_run_means_all_but_one_in_a_thousand() {
    assert!(every_run(1.0) && every_run(0.999));
    assert!(!every_run(0.998));
}

#[test]
fn the_summary_tells_cancelled_runs_from_errors() {
    let summary = |costs: QueryCosts| hundred(costs, &WINDOWED).summary;
    let both = summary(costs(Some(10.0), Some(20.0), Some(5_000.0)));
    assert!(both.contains("30 of its 100 runs") && both.contains("cancelled by the client after 5"), "{both}");
    assert!(both.contains("20 ended in an error."), "{both}");
    let timeout = summary(costs(Some(10.0), None, Some(30_000.0)));
    assert!(timeout.contains("what a command timeout looks like") && !timeout.contains("ended in"), "{timeout}");
    let unmeasured = summary(costs(Some(10.0), None, None));
    assert!(unmeasured.contains("10 were cancelled by the client."), "{unmeasured}");
    let errors = summary(costs(Some(0.0), Some(99.0), None));
    assert!(errors.contains("99 of its 100 runs") && !errors.contains("cancelled"), "{errors}");
    let none = summary(costs(None, Some(100.0), None));
    assert!(none.contains("None of its 100 runs"), "{none}");
}

#[test]
fn only_the_measured_ways_to_fail_are_listed() {
    let metrics = |costs: QueryCosts| {
        let finding = hundred(costs, &WINDOWED);
        ["cancelled", "errors", "cancelled_after", "recent_error"]
            .map(|metric| has(&finding, &format!("check.failing_query.metric.{metric}")))
    };
    assert_eq!(metrics(costs(Some(10.0), Some(0.0), Some(9.0))), [true, false, true, false]);
    assert_eq!(metrics(costs(Some(0.0), Some(10.0), None)), [false, true, false, false]);
    assert_eq!(metrics(coded(10.0, Some("1205"))), [false, true, false, true]);
}

/// Without a recent error, a counter that never says when may count failures of last year.
#[test]
fn running_totals_without_a_recent_error_may_be_old() {
    let old = hundred(coded(100.0, None), &CODED);
    assert_eq!(old.severity, Severity::Low);
    assert!(old.caveats.iter().any(|caveat| caveat.contains("may be old")), "{:?}", old.caveats);
    let recent = hundred(coded(100.0, Some("1205")), &CODED);
    assert_eq!(recent.severity, Severity::High);
    assert!(recent.caveats.iter().any(|caveat| caveat.contains("since") || caveat.contains("began counting")));
    assert!(!recent.caveats.iter().any(|caveat| caveat.contains("may be old")));
    // The window dates the failures itself.
    let windowed = hundred(costs(None, Some(100.0), None), &WINDOWED);
    assert_eq!(windowed.severity, Severity::High);
    assert!(windowed.caveats.is_empty(), "{:?}", windowed.caveats);
}

#[test]
fn a_native_code_chooses_the_advice() {
    let advice = |code: &str| fix(&hundred(coded(50.0, Some(code)), &CODED)).to_owned();
    assert_eq!(advice("1205"), "Another error: no holder");
    assert!(advice("lock").starts_with("Lock timeout: ") && !advice("lock").ends_with("no holder"));
    let expected = ran(ScanFixture::healthy(), "import", 100.0, coded(50.0, Some("expected")));
    assert!(reported(expected, &CODED).is_empty());
    let undeclared = ran(ScanFixture::healthy(), "import", 100.0, coded(100.0, Some("1205")));
    assert!(reported(undeclared, &StatementPolicy::EMPTY).is_empty());
}

#[test]
fn only_a_material_lock_timeout_replaces_the_lock_wait_finding() {
    let replaces = |costs: QueryCosts, statements: &StatementPolicy| {
        let scan = admitted(ran(ScanFixture::healthy(), "import", 100.0, costs), statements);
        let query = &scan.base().fields().workload.as_ref().unwrap().queries[0];
        diagnoses_lock_timeout(statements.failures, scan.engine().spec(), query)
    };
    assert!(replaces(coded(5.0, Some("lock")), &CODED));
    assert!(!replaces(coded(4.0, Some("lock")), &CODED));
    assert!(!replaces(coded(5.0, Some("1205")), &CODED));
    assert!(!replaces(coded(5.0, Some("lock")), &WINDOWED));
    assert!(!replaces(coded(5.0, Some("lock")), &StatementPolicy::EMPTY));
}

#[test]
fn a_statement_that_stopped_running_is_told_in_the_past() {
    let last = |last_seen: &str| {
        let scan = ran(ScanFixture::healthy(), "import", 1_000.0, costs(None, Some(500.0), None))
            .workload(|workload: &mut Workload| workload.queries[0].last_seen = Some(last_seen.into()));
        only(scan, &WINDOWED)
    };
    let running = last(ScanFixture::TAKEN_AT);
    assert!(running.title.contains(" fails "), "{}", running.title);
    let stopped = last("2026-10-08T12:00:00Z");
    assert!(stopped.title.contains(" failed "), "{}", stopped.title);
}

#[test]
fn the_five_statements_that_took_the_most_time_are_reported() {
    let scan = (1..=6).fold(ScanFixture::healthy(), |scan, n| {
        ran(scan, &format!("q{n}"), 100.0, costs(None, Some(100.0), None)).workload(|workload| {
            let query = workload.queries.last_mut().unwrap();
            query.total_time_ms = 1_000.0 * f64::from(n);
            query.mean_time_ms = query.total_time_ms / query.executions;
        })
    });
    let found: Vec<_> = reported(scan, &WINDOWED).into_iter().map(|finding| finding.queries[0].id.clone()).collect();
    assert_eq!(found, ["q6", "q5", "q4", "q3", "q2"]);
}

#[test]
fn running_totals_are_checked_between_two_scans() {
    let check = |windowed: bool| {
        let scan = ran(ScanFixture::healthy(), "import", 100.0, costs(None, Some(100.0), None))
            .workload(|workload| workload.windowed = windowed);
        let finding = only(scan, &WINDOWED);
        (finding.verify[0].clone(), finding.facts.advice.running_totals_explained)
    };
    let (window, explained) = check(true);
    assert!(window.starts_with("Re-scan after the change") && !explained, "{window}");
    let (totals, explained) = check(false);
    assert!(totals.contains("100 of 100 runs in this scan") && explained, "{totals}");
}
