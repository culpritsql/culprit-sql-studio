use super::{Finding, LockTimeCheck, QueryStat, t};
use crate::SnapshotDraft as Snapshot;
use crate::WaitStat;
use culprit_check_kit::{
    SharedCheck,
    engine_policy::{AnalysisPolicies, EngineAnalysisPolicy},
};
use culprit_model::waits::{QueryWaitCoverage, WaitClass};

fn capture(recorded_ms: f64) -> Snapshot {
    capture_for(culprit_portable_roster::engine_ids::MSSQL, recorded_ms)
}

fn lock_waits(snapshot: &Snapshot) -> Vec<Finding> {
    crate::analysis::checks::test_kit_run(&LockTimeCheck, snapshot)
}

fn capture_for(engine: culprit_model::EngineId, recorded_ms: f64) -> Snapshot {
    let mut snapshot = crate::analysis::waits::snapshot_with(engine);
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
    static OWNER_ID: culprit_model::EngineId = culprit_portable_roster::engine_ids::MYSQL;
    static WITHOUT_ERRORS: EngineAnalysisPolicy = EngineAnalysisPolicy {
        opt_in_checks: &[SharedCheck::FailingQuery],
        ..EngineAnalysisPolicy::default_for(&OWNER_ID)
    };
    let native = analyze(Pipeline::builtin());
    let without_errors = AnalysisPolicies::default().with_entry(&WITHOUT_ERRORS).unwrap();
    let custom = analyze(Pipeline::builtin().with_policies(Arc::new(without_errors)));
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
