use culprit_check_kit::{
    engine_policy::EngineAnalysisPolicy,
    lock_advice::LockHolder,
    query_health::StatementPolicy,
    test_support::{FixtureScan, ScanFixture, profile::PROFILE},
};
use culprit_model::{
    Severity,
    finding::Finding,
    waits::{QueryWaitCoverage, WaitStat},
    workload::{QueryCosts, Spread, Timeline, TimelineSource, family::RecordedWork},
};

use super::*;
use culprit_check_kit::test_support::{assert_reports, findings, severity};

const MINUTE: f64 = 60_000.0;

/// One statement that ran for `total_ms` in ten days and recorded `lock_ms` of lock waits.
fn lock_time(total_ms: f64, lock_ms: f64) -> Vec<Finding> {
    let fixture = ScanFixture::healthy()
        .query("orders", "UPDATE app.orders SET state = 1 WHERE id = 7", |query| {
            query.total_time_ms = total_ms;
            query.waits = vec![WaitStat {
                mechanism: None,
                category: Some(WaitClass::Lock),
                wait_type: None,
                wait_ms: Some(lock_ms),
                tasks: None,
            }];
        })
        .admit();
    lock_waits_in(&fixture)
}

#[test]
fn a_lock_wait_must_be_a_real_share_of_the_run_time() {
    assert_eq!(severity(lock_time(1_000.0 * MINUTE, 249.0 * MINUTE)), None);
    assert_reports("lock-time:orders", Severity::Medium, lock_time(1_000.0 * MINUTE, 250.0 * MINUTE));
}

#[test]
fn severity_follows_the_minutes_lost_a_day() {
    for (lock_ms, expected) in [
        (9_999.0, None),
        (10_000.0, Some(Severity::Low)),
        (10.0 * 4.9 * MINUTE, Some(Severity::Low)),
        (10.0 * 5.0 * MINUTE, Some(Severity::Medium)),
        (10.0 * 29.9 * MINUTE, Some(Severity::Medium)),
        (10.0 * 30.0 * MINUTE, Some(Severity::High)),
    ] {
        assert_eq!(severity(lock_time(lock_ms, lock_ms)), expected, "{lock_ms} ms in ten days");
    }
}

/// Two runs of one statement in a day, with `recorded_ms` of lock waits between them.
fn capture(recorded_ms: f64) -> ScanFixture {
    ScanFixture::healthy()
        .query("1", "UPDATE inventory SET quantity = quantity - 1 WHERE id = @id", |query| {
            query.executions = 2.0;
            query.total_time_ms = 10_000.0;
            query.mean_time_ms = 5_000.0;
            query.max_time_ms = Some(9_000.0);
            query.waits = vec![WaitStat {
                mechanism: None,
                category: Some(WaitClass::Lock),
                wait_type: Some("Native.SchemaLock".into()),
                wait_ms: Some(recorded_ms),
                tasks: None,
            }];
        })
        .workload(|workload| {
            workload.window_start = Some("2026-10-10T12:00:00Z".into());
            workload.window_hours = Some(24.0);
        })
}

fn lock_waits(scan: &ScanFixture) -> Vec<Finding> {
    lock_waits_in(&scan.clone().admit())
}

fn lock_waits_in(fixture: &FixtureScan) -> Vec<Finding> {
    let check = LockTimeDiagnosis::bind(fixture.policies(), fixture.origin(), |_, _, _, _| LockHolder {
        lead: String::new(),
        sql: None,
    });
    findings(fixture, &check)
}

#[test]
fn parallel_lock_totals_do_not_establish_elapsed_shares_or_a_longest_run() {
    let findings = lock_waits(&capture(40_000.0));
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding.facts.lock_wait.as_ref().unwrap().ms, 40_000.0);
    assert_eq!(finding.impact.db_time_share, None);
    assert_eq!(finding.impact.time_ms_per_day, None);
    assert!(finding.metrics.iter().all(|metric| !matches!(metric.unit, Unit::Ratio)));
    let mean = finding.metrics.iter().find(|metric| metric.is("check.lock_time.metric.per_run")).unwrap();
    assert_eq!(mean.value, 20_000.0, "a mean of accumulated waits is not clamped to run duration");
    assert!(!finding.title.contains('%') && !finding.title.contains("one run waited"), "{}", finding.title);
    assert!(finding.title.contains(&format::duration(40_000.0)), "{}", finding.title);
    assert!(finding.summary.contains("do not identify the lock resource or blocker"), "{}", finding.summary);
    let fix = &finding.fix.as_ref().unwrap().summary;
    assert!(fix.contains("Identify the lock resource, mode and blocking request"), "{fix}");
    assert!(!fix.contains("won't help") && !fix.contains("holding the rows will"), "{fix}");
}

#[test]
fn partial_positive_lock_evidence_never_becomes_a_measured_absence() {
    for complete in [false, true] {
        let cases = lock_waits(&capture(40_000.0).workload(|workload| {
            workload.queries[0].waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete });
        }));
        assert_eq!(cases.len(), 1);
        assert_eq!(cases[0].facts.lock_wait.as_ref().unwrap().ms, 40_000.0);
        assert_eq!(cases[0].caveats.is_empty(), complete);
    }
    let none = |complete| {
        capture(40_000.0).workload(|workload| {
            workload.queries[0].waits.clear();
            workload.queries[0].waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete });
        })
    };
    assert!(lock_waits(&none(false)).is_empty());
    assert!(lock_waits(&none(true)).is_empty(), "qualified zero is not a positive lock-wait finding");
}

#[test]
fn invalid_and_overflowing_lock_totals_are_not_reported() {
    for invalid in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, 0.0] {
        assert!(lock_waits(&capture(invalid)).is_empty(), "{invalid}");
    }
    let twice = capture(f64::MAX).workload(|workload| {
        let wait = workload.queries[0].waits[0].clone();
        workload.queries[0].waits.push(wait);
    });
    assert!(lock_waits(&twice).is_empty(), "sum overflow is unknown, not a maximum-sized finding");
}

#[test]
fn a_lock_timer_beside_a_lock_class_is_not_counted_twice() {
    let timed = capture(40_000.0).workload(|workload| {
        workload.queries[0].spread = Some(Spread { lock_ms: Some(80_000.0), ..Default::default() });
    });
    assert_eq!(
        lock_waits(&timed)[0].facts.lock_wait.as_ref().unwrap().ms,
        40_000.0,
        "native class and scalar are not added"
    );
    assert_eq!(
        lock_waits(&timed.workload(|workload| workload.queries[0].waits.clear()))[0]
            .facts
            .lock_wait
            .as_ref()
            .unwrap()
            .ms,
        80_000.0,
        "explicit timer remains native positive evidence"
    );
}

#[test]
fn invalid_execution_counts_do_not_invent_a_mean_or_erase_the_recorded_total() {
    for executions in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        let cases = lock_waits(&capture(40_000.0).workload(|workload| workload.queries[0].executions = executions));
        assert_eq!(cases.len(), 1);
        assert_eq!(cases[0].facts.lock_wait.as_ref().unwrap().ms, 40_000.0);
        assert!(cases[0].metrics.iter().all(|metric| !metric.is("check.lock_time.metric.per_run")));
    }
}

#[test]
fn unknown_or_short_native_period_cannot_promote_a_large_wait_total() {
    for hours in [None, Some(0.0), Some(0.5)] {
        let short = capture(3_600_000.0).workload(|workload| {
            workload.window_start = None;
            workload.window_end = None;
            workload.window_hours = hours;
        });
        assert_eq!(lock_waits(&short)[0].severity, Severity::Low);
        assert!(lock_waits(&short)[0].caveats.contains(&t!("check.lock_time.caveat.no_rate")));
    }
}

#[test]
fn recent_execution_cadence_cannot_turn_lifetime_lock_totals_into_current_wait_rates() {
    let lifetime = capture(600_000.0)
        .workload(|workload| {
            workload.kind = Some(culprit_model::WorkloadKind::PerformanceSchema);
            workload.windowed = false;
            workload.window_start = Some("2026-10-01T12:00:00Z".into());
            workload.window_hours = Some(240.0);
            let query = &mut workload.queries[0];
            query.executions = 2_000.0;
            query.trend = Some(culprit_model::workload::QueryTrend {
                time_ms: vec![Some(1000.0), Some(1000.0)],
                executions: vec![Some(500.0), Some(500.0)],
                ..Default::default()
            });
            workload.timeline = Some(Timeline {
                source: TimelineSource::Scans,
                starts: vec!["2026-10-10T12:00:00Z".into(), "2026-10-11T00:00:00Z".into()],
                end: "2026-10-11T12:00:00Z".into(),
                time_ms: vec![Some(1000.0), Some(1000.0)],
                executions: vec![Some(500.0), Some(500.0)],
                unknown: None,
            });
        })
        .admit();
    let workload = lifetime.base().fields().workload.as_ref().unwrap();
    let query = &workload.queries[0];
    assert_eq!(workload.rate_per_day(600_000.0), Some(60_000.0));
    assert!(
        workload.rate_per_day_of(query, 600_000.0).unwrap() >= 300_000.0,
        "rescaling historical waits by recent calls would cross the promotion threshold"
    );
    let cases = lock_waits_in(&lifetime);
    assert_eq!(cases[0].severity, Severity::Low, "ten native minutes over ten days are one minute a day");
    let finding = &cases[0];
    assert!(finding.summary.contains("10 days"), "{}", finding.summary);
    assert_eq!(
        finding.metrics.iter().find(|metric| metric.is("check.lock_time.metric.lock_wait")).unwrap().value,
        600_000.0
    );
}

#[test]
fn a_statement_that_stopped_is_told_in_the_past() {
    let title = |last_seen: &str| {
        let scan = ScanFixture::healthy().query("orders", "UPDATE app.orders SET state = 1 WHERE id = 7", |query| {
            query.spread = Some(Spread { lock_ms: Some(MINUTE), ..Default::default() });
            query.first_seen = Some(ScanFixture::WINDOW_START.into());
            query.last_seen = Some(last_seen.into());
        });
        lock_waits(&scan).remove(0).title
    };
    assert!(title(ScanFixture::TAKEN_AT).contains(" has at least "));
    assert!(title("2026-10-08T12:00:00Z").contains(" had at least "));
}

/// The finding about its failures already says that it ends at its lock timeout, and what to do about it.
#[test]
fn a_statement_that_ends_at_its_lock_timeout_is_told_only_once() {
    use crate::failing_query::tests::{CODED, admitted};
    let told = |error: &str| {
        let scan = capture(40_000.0).workload(|workload| {
            let query = &mut workload.queries[0];
            (query.executions, query.mean_time_ms) = (100.0, 100.0);
            query.costs = Some(QueryCosts { failed: Some(5.0), top_error: Some(error.into()), ..Default::default() });
        });
        lock_waits_in(&admitted(scan, &CODED)).len()
    };
    assert_eq!((told("lock"), told("another")), (0, 1));
}

/// Row versions let a read pass a write. They change nothing for a statement that writes.
#[test]
fn row_versioning_is_suggested_only_for_a_read() {
    static OWNER: EngineAnalysisPolicy = EngineAnalysisPolicy {
        statements: StatementPolicy { read_versioning_disabled: |_| true, ..StatementPolicy::EMPTY },
        ..EngineAnalysisPolicy::default_for(PROFILE.id)
    };
    let candidate_of = |text: &str, text_is_cut: bool, policies: Option<AnalysisPolicies>| {
        let mut scan = ScanFixture::healthy()
            .query("orders", text, |query| {
                query.spread = Some(Spread { lock_ms: Some(MINUTE), ..Default::default() });
                query.text_is_cut = text_is_cut;
            })
            .admit();
        if let Some(policies) = policies {
            scan = scan.with_policies(policies);
        }
        let finding = lock_waits_in(&scan).remove(0);
        let advised = finding.fix.unwrap().summary.contains("Row versioning");
        assert_eq!(finding.facts.lock_wait.unwrap().versioning_candidate, advised);
        advised
    };
    let candidate = |text, policies| candidate_of(text, false, policies);
    let owner = || Some(AnalysisPolicies::new([&OWNER]).unwrap());
    let (read, write) = ("SELECT id FROM app.orders", "UPDATE app.orders SET state = 1 WHERE id = 7");
    assert!(candidate(read, owner()));
    assert!(!candidate(write, owner()));
    assert!(!candidate(read, None), "the engine already keeps row versions");
    assert!(!candidate_of(read, true, owner()), "FOR UPDATE can be behind the cut");
}

/// Each ID waited less than a finding needs. One of them has no proof of its own.
#[test]
fn the_lock_waits_of_all_ids_of_one_statement_are_judged_together() {
    let waited = |ms: f64| {
        move |query: &mut culprit_model::workload::QueryStat| {
            query.total_time_ms = 10_000.0;
            query.waits = vec![WaitStat {
                mechanism: None,
                category: Some(WaitClass::Lock),
                wait_type: None,
                wait_ms: Some(ms),
                tasks: None,
            }];
        }
    };
    let work = RecordedWork { calls: 1_000.0, elapsed_ms: Some(10_000.0), ..RecordedWork::nothing() };
    let apart = |second: f64| {
        ScanFixture::healthy().query("one", "UPDATE app.orders SET state = 1", waited(6_000.0)).query(
            "two",
            "UPDATE app.orders SET state = 1",
            waited(second),
        )
    };
    let together =
        |second: f64| apart(second).recorded_statement("0A", &[("one", work.clone()), ("two", work.clone())]);
    assert!(lock_waits(&apart(4_000.0)).is_empty());
    assert!(lock_waits(&together(3_999.0)).is_empty(), "the limit stays at 10 seconds");
    let findings = lock_waits(&together(4_000.0));
    let [finding] = findings.as_slice() else { panic!("{findings:#?}") };
    assert_eq!(finding.facts.lock_wait.as_ref().unwrap().ms, 10_000.0);
    assert_eq!(finding.queries.len(), 2);
    assert!(finding.facts.recorded_statement.is_some() && finding.summary.contains("2 IDs"), "{}", finding.summary);
}
