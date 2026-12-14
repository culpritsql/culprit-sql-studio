use super::{Finding, LockTimeCheck, QueryStat, t};
use crate::SnapshotDraft as Snapshot;
use crate::WaitStat;
use culprit_model::format;
use culprit_model::plan_leaves::{Severity, Unit};
use culprit_model::waits::WaitClass;
use culprit_model::{
    waits::QueryWaitCoverage,
    workload::{Spread, Timeline, TimelineSource},
};

fn capture(recorded_ms: f64) -> Snapshot {
    capture_for(culprit_portable_roster::engine_ids::MSSQL, recorded_ms)
}

fn lock_waits(snapshot: &Snapshot) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&LockTimeCheck, snapshot)
}

fn capture_for(engine: culprit_model::EngineId, recorded_ms: f64) -> Snapshot {
    let mut snapshot: Snapshot = if engine == culprit_portable_roster::engine_ids::CLICKHOUSE {
        serde_json::from_str(include_str!("../../../../../../../fixtures/clickhouse-demo.json")).unwrap()
    } else if engine == culprit_portable_roster::engine_ids::SQLITE {
        serde_json::from_str(include_str!("../../../../../../../fixtures/sqlite-demo.json")).unwrap()
    } else {
        crate::analysis::waits::snapshot_with(engine)
    };
    let mut query = crate::analysis::support::tests::sample();
    query.text = "UPDATE inventory SET quantity = quantity - 1 WHERE id = @id".into();
    query.executions = 2.0;
    query.total_time_ms = 10_000.0;
    query.mean_time_ms = 5_000.0;
    query.max_time_ms = Some(9_000.0);
    query.waits = vec![WaitStat {
        mechanism: None,
        category: culprit_model::waits::WaitClass::Lock.category().into(),
        wait_type: Some("Native.SchemaLock".into()),
        wait_ms: Some(recorded_ms),
        tasks: None,
    }];
    snapshot.taken_at = "2026-11-13T00:00:00Z".into();
    let workload = snapshot.workload.as_mut().unwrap();
    workload.queries = vec![query];
    workload.total_time_ms = 10_000.0;
    workload.total_executions = 2.0;
    workload.window_hours = Some(24.0);
    workload.window_start = Some("2026-11-12T00:00:00Z".into());
    workload.window_end = Some(snapshot.taken_at.clone());
    workload.timeline = None;
    snapshot
}

#[test]
fn parallel_lock_totals_do_not_establish_elapsed_shares_or_a_longest_run() {
    let snapshot = capture(40_000.0);
    let findings = crate::analysis::checks::test_kit_run(&LockTimeCheck, &snapshot);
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
        let mut snapshot = capture(40_000.0);
        snapshot.workload.as_mut().unwrap().queries[0].waits_coverage =
            Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete });
        let cases = lock_waits(&snapshot);
        assert_eq!(cases.len(), 1);
        assert_eq!(cases[0].facts.lock_wait.as_ref().unwrap().ms, 40_000.0);
        assert_eq!(cases[0].caveats.is_empty(), complete);
    }
    let mut snapshot = capture(40_000.0);
    let query = &mut snapshot.workload.as_mut().unwrap().queries[0];
    query.waits.clear();
    query.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete: false });
    assert!(lock_waits(&snapshot).is_empty());
    query_mut(&mut snapshot).waits_coverage.as_mut().unwrap().complete = true;
    assert!(lock_waits(&snapshot).is_empty(), "qualified zero is not a positive lock-wait finding");
}

fn query_mut(snapshot: &mut Snapshot) -> &mut QueryStat {
    &mut snapshot.workload.as_mut().unwrap().queries[0]
}

fn timeout_capture(failed: f64, executions: f64) -> Snapshot {
    let mut snapshot = capture_for(culprit_portable_roster::engine_ids::MYSQL, 40_000.0);
    snapshot.workload.as_mut().unwrap().total_executions = executions;
    let query = query_mut(&mut snapshot);
    query.executions = executions;
    query.mean_time_ms = query.total_time_ms / executions;
    query.costs = Some(crate::QueryCosts {
        base: culprit_model::workload::QueryCosts {
            failed: Some(failed),
            top_error: Some("1205 timeout".into()),
            ..Default::default()
        },
        ..Default::default()
    });
    snapshot
}

#[test]
fn the_pipeline_uses_one_policy_registry_for_failures_and_lock_exclusions() {
    use crate::analysis::Pipeline;
    use std::sync::Arc;
    let snapshot = timeout_capture(5.0, 500.0);
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let analyze = |pipeline: Pipeline| pipeline.run_admitted(snapshot.clone(), &roster, owner).unwrap();
    let native = analyze(Pipeline::builtin());
    let custom = analyze(Pipeline::builtin().with_policies(Arc::default()));
    assert!(native.findings.iter().any(|finding| finding.check == "failing-query"));
    assert!(native.findings.iter().all(|finding| finding.check != "lock-time"));
    assert!(custom.findings.iter().all(|finding| finding.check != "failing-query"));
    assert!(custom.findings.iter().any(|finding| finding.check == "lock-time"));
}

#[test]
fn the_timeout_diagnosis_and_lock_wait_exclusion_share_a_materiality_boundary() {
    use crate::analysis::checks::{signals::FailingQueryCheck, test_kit_run};
    for (failed, executions, diagnosis) in [(4.0, 100.0, false), (5.0, 501.0, false), (5.0, 500.0, true)] {
        let snapshot = timeout_capture(failed, executions);
        assert_eq!(test_kit_run(&FailingQueryCheck, &snapshot).len(), usize::from(diagnosis));
        assert_eq!(lock_waits(&snapshot).len(), usize::from(!diagnosis));
    }
}

#[test]
fn shared_digest_errors_keep_one_timeout_diagnosis_and_do_not_turn_nowait_into_a_failure() {
    use crate::analysis::checks::{signals::FailingQueryCheck, test_kit_run};
    use culprit_portable_roster::engine_ids::{MSSQL, MYSQL};

    let roster = culprit_portable_roster::builtin_roster();
    for (engine, error, expected, failures, locks) in [
        (MYSQL, "1205 private-canary", "1205 lock wait timeout", 1, 0),
        (MYSQL, "3572 private-canary", "3572 lock not available (NOWAIT)", 0, 1),
        (MYSQL, "12050 private-canary", culprit_model::REDACTED_PLACEHOLDER, 1, 1),
        (MSSQL, "1205 private-canary", culprit_model::REDACTED_PLACEHOLDER, 1, 1),
        (MSSQL, "3572 private-canary", culprit_model::REDACTED_PLACEHOLDER, 1, 1),
    ] {
        let mut snapshot = capture_for(engine, 40_000.0);
        snapshot.workload.as_mut().unwrap().total_executions = 100.0;
        let query = query_mut(&mut snapshot);
        query.executions = 100.0;
        query.mean_time_ms = query.total_time_ms / query.executions;
        query.costs = Some(crate::QueryCosts {
            base: culprit_model::workload::QueryCosts {
                failed: Some(30.0),
                top_error: Some(error.into()),
                ..Default::default()
            },
            ..Default::default()
        });

        let share =
            |source| crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, source)).unwrap();
        let shared = share(&snapshot);
        let again = share(&shared);
        for source in [&snapshot, &shared, &again] {
            assert_eq!(test_kit_run(&FailingQueryCheck, source).len(), failures, "{error}");
            assert_eq!(lock_waits(source).len(), locks, "{error}");
        }
        for source in [&shared, &again] {
            let costs = source.queries()[0].costs.as_ref().unwrap();
            assert_eq!(costs.top_error.as_deref(), Some(expected));
            assert!(!serde_json::to_string(source).unwrap().contains("private-canary"));
        }
    }
}

#[test]
fn invalid_and_overflowing_lock_totals_are_not_reported() {
    for invalid in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, 0.0] {
        let snapshot = capture(invalid);
        assert!(lock_waits(&snapshot).is_empty(), "{invalid}");
    }
    let mut snapshot = capture(f64::MAX);
    let query = query_mut(&mut snapshot);
    query.waits.push(query.waits[0].clone());
    assert!(lock_waits(&snapshot).is_empty(), "sum overflow is unknown, not a maximum-sized finding");
}

#[test]
fn native_scalar_lock_evidence_is_not_selected_by_engine_identity_or_counted_twice() {
    let builtins = culprit_portable_roster::builtin_roster();
    for owner in builtins.engines() {
        let engine = owner.id();
        let mut snapshot = capture_for(engine, 40_000.0);
        query_mut(&mut snapshot).spread = Some(Spread { lock_ms: Some(80_000.0), ..Default::default() });
        assert_eq!(
            lock_waits(&snapshot)[0].facts.lock_wait.as_ref().unwrap().ms,
            40_000.0,
            "native class and scalar are not added"
        );
        query_mut(&mut snapshot).waits.clear();
        assert_eq!(
            lock_waits(&snapshot)[0].facts.lock_wait.as_ref().unwrap().ms,
            80_000.0,
            "explicit timer remains native positive evidence"
        );
    }
}

#[test]
fn invalid_execution_counts_do_not_invent_a_mean_or_erase_the_recorded_total() {
    for executions in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        let mut snapshot = capture(40_000.0);
        query_mut(&mut snapshot).executions = executions;
        let cases = lock_waits(&snapshot);
        assert_eq!(cases.len(), 1);
        assert_eq!(cases[0].facts.lock_wait.as_ref().unwrap().ms, 40_000.0);
        assert!(cases[0].metrics.iter().all(|metric| !metric.is("check.lock_time.metric.per_run")));
    }
}

#[test]
fn unknown_or_short_native_period_cannot_promote_a_large_wait_total() {
    for hours in [None, Some(0.0), Some(0.5)] {
        let mut snapshot = capture(3_600_000.0);
        let workload = snapshot.workload.as_mut().unwrap();
        workload.window_start = None;
        workload.window_end = None;
        workload.window_hours = hours;
        assert_eq!(lock_waits(&snapshot)[0].severity, Severity::Low);
        assert!(lock_waits(&snapshot)[0].caveats.contains(&t!("check.lock_time.caveat.no_rate")));
    }
}

#[test]
fn recent_execution_cadence_cannot_turn_lifetime_lock_totals_into_current_wait_rates() {
    let mut snapshot = capture(600_000.0);
    let workload = snapshot.workload.as_mut().unwrap();
    workload.kind = Some(culprit_model::WorkloadKind::PerformanceSchema);
    workload.windowed = false;
    workload.window_start = Some("2026-11-03T00:00:00Z".into());
    workload.window_hours = Some(240.0);
    let query = &mut workload.queries[0];
    query.executions = 2_000.0;
    query.trend = Some(culprit_model::workload::QueryTrend {
        time_ms: vec![Some(1000.0), Some(1000.0)],
        executions: vec![Some(500.0), Some(500.0)],
    });
    workload.timeline = Some(Timeline {
        source: TimelineSource::Scans,
        starts: vec!["2026-11-12T00:00:00Z".into(), "2026-11-12T12:00:00Z".into()],
        end: "2026-11-13T00:00:00Z".into(),
        time_ms: vec![Some(1000.0), Some(1000.0)],
        executions: vec![Some(500.0), Some(500.0)],
        unknown: None,
    });
    let query = &workload.queries[0];
    assert_eq!(workload.rate_per_day(600_000.0), Some(60_000.0));
    assert!(
        workload.rate_per_day_of(query, 600_000.0).unwrap() >= 300_000.0,
        "rescaling historical waits by recent calls would cross the promotion threshold"
    );
    let cases = lock_waits(&snapshot);
    assert_eq!(cases[0].severity, Severity::Low, "ten native minutes over ten days are one minute a day");
    let finding = crate::analysis::checks::test_kit_run(&LockTimeCheck, &snapshot).pop().unwrap();
    assert!(finding.summary.contains("10 days"), "{}", finding.summary);
    assert_eq!(
        finding.metrics.iter().find(|metric| metric.is("check.lock_time.metric.lock_wait")).unwrap().value,
        600_000.0
    );
}

#[test]
fn registered_lock_and_failure_checks_replay_measured_evidence_without_inventing_failures() {
    use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
    use crate::synthesis_report::RetainedReportParts;
    use culprit_model::finding::DashboardSignalSlot;

    let mut snapshot = capture(40_000.0);
    let query = query_mut(&mut snapshot);
    query.executions = 100.0;
    query.costs.get_or_insert_default().failed = Some(6.0);
    query.waits_coverage = Some(QueryWaitCoverage { classes: vec![WaitClass::Lock], complete: false });
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let contributions = culprit_check_kit::Contributions::default();
    let pipeline = crate::analysis::Pipeline::builtin();
    let replay = |snapshot| {
        culprit_protocol::assemble_report::<RetainedReportParts, _>(
            ReportInput { snapshot, roster: &roster, owner, contributions: &contributions },
            |input| pipeline.build(input),
        )
        .unwrap()
    };
    let pertinent = |findings: &[Finding]| {
        findings
            .iter()
            .filter(|finding| {
                finding.facts.lock_wait.is_some()
                    || finding.facts.signal_slot == Some(DashboardSignalSlot::FailingQuery)
            })
            .cloned()
            .collect::<Vec<_>>()
    };
    let live = pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &contributions).unwrap();
    let retained = replay(snapshot.clone());
    let live = pertinent(&live.findings);
    let retained = pertinent(&retained.findings);
    assert_eq!(live.len(), 2);
    assert_eq!(serde_json::to_value(&retained).unwrap(), serde_json::to_value(&live).unwrap());
    assert!(
        live.iter().any(|finding| finding.facts.lock_wait.is_some()
            && finding.caveats.contains(&t!("check.lock_time.caveat.partial")))
    );
    assert!(live.iter().any(|finding| finding.facts.signal_slot == Some(DashboardSignalSlot::FailingQuery)));

    let query = query_mut(&mut snapshot);
    query.costs = None;
    query.waits.clear();
    assert!(pertinent(&replay(snapshot).findings).is_empty());
}
