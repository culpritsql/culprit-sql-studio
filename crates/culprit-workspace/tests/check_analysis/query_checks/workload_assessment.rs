//! Summary evidence consumed by every client, including the query cost panel.

use super::{Finding, Severity, Snapshot, WaitStat, measured_by_scans, set, snapshot};
use culprit_core::QueryCosts;
use culprit_model::finding::{DashboardSignalSlot, FindingCause, FindingRole};
use culprit_model::resources::SignalStatus;
use culprit_model::workload::assessment::{DailyWorkload, StatementMetric, WorkloadAssessment};
use culprit_model::{
    engine_access::EngineAccess,
    finding::{Actionability, QueryRef},
};

fn assessment(snapshot: &Snapshot, findings: &[Finding]) -> Option<WorkloadAssessment> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    culprit_core::analysis::summarize_in(snapshot, findings, EngineAccess::admitted(owner)).workload_assessment
}

#[test]
fn absent_history_and_empty_history_stay_distinct() {
    let mut scan = snapshot("mssql-demo.json");
    let workload = scan.workload.as_mut().unwrap();
    workload.queries.clear();
    workload.window_hours = None;
    assert_eq!(assessment(&scan, &[]), Some(WorkloadAssessment { per_day: None, statements: vec![] }));
    scan.workload = None;
    assert_eq!(assessment(&scan, &[]), None);
}

#[test]
fn daily_rates_require_a_sufficient_horizon_and_account_for_sparse_statements() {
    let mut scan = snapshot("mssql-demo.json");
    for (hours, expected) in [(None, None), (Some(19.99), None), (Some(20.0), Some(12.0)), (Some(48.0), Some(5.0))] {
        let workload = scan.workload.as_mut().unwrap();
        workload.total_time_ms = 100.0;
        workload.total_executions = 10.0;
        workload.window_hours = hours;
        workload.window_end = None;
        workload.timeline = None;
        workload.queries[0].executions = 10.0;
        workload.queries[1].executions = 1.0;
        let assessment = assessment(&scan, &[]).unwrap();
        assert_eq!(assessment.per_day, expected.map(|runs| DailyWorkload { time_ms: runs * 10.0, runs }));
        assert_eq!(assessment.statements[0].cost.runs_per_day, expected);
        if hours == Some(48.0) {
            assert_eq!(assessment.statements[1].cost.runs_per_day, None);
        }
    }
}

#[test]
fn rates_and_share_follow_observed_scans_instead_of_lifetime_counters() {
    let id = "3432126458605143571";
    let scan = measured_by_scans("postgres-demo.json", id, 50.0, 500.0);
    let assessment = assessment(&scan, &[]).unwrap();
    let position = scan.queries().iter().position(|q| q.id == id).unwrap();
    let statement = &assessment.statements[position];
    assert_eq!(statement.cost.runs_per_day, Some(100.0));
    assert_eq!(statement.cost.share, 0.05);
    assert_eq!(statement.share_band, Severity::Medium);
}

fn lock(wait_ms: Option<f64>) -> WaitStat {
    WaitStat { mechanism: None, category: "Lock".into(), wait_type: None, wait_ms, tasks: None }
}

#[test]
fn partial_measurements_never_invent_a_denominator_or_lock_duration() {
    let mut scan = snapshot("mssql-demo.json");
    let query = &mut scan.workload.as_mut().unwrap().queries[0];
    query.text = "SELECT * INTO #copy FROM orders".into();
    query.executions = 10.0;
    query.rows = Some(20_000.0);
    query.total_time_ms = 1200.0;
    query.waits = vec![lock(Some(300.0)), lock(None)];
    query.costs = Some(QueryCosts {
        base: culprit_model::workload::QueryCosts { plan_ms: Some(400.0), ..Default::default() },
        ..Default::default()
    });
    let measured = assessment(&scan, &[]).unwrap();
    let statement = &measured.statements[0];
    assert_eq!(statement.lead, None);
    assert_eq!(statement.signals.len(), 1);
    assert_eq!(
        statement.signals[0].detail,
        StatementMetric::Planning { share: 0.25, average_ms: None, runs_per_plan: None, each: false }
    );
    let query = &mut scan.workload.as_mut().unwrap().queries[0];
    query.executions = 0.0;
    query.total_time_ms = 0.0;
    query.costs = Some(QueryCosts {
        base: culprit_model::workload::QueryCosts {
            plan_ms: Some(0.0),
            jit_ms: Some(4.0),
            failed: Some(1.0),
            log_bytes: Some(65536.0),
            ..Default::default()
        },
        ..Default::default()
    });
    assert!(assessment(&scan, &[]).unwrap().statements[0].signals.is_empty());
}

#[test]
fn cost_visibility_is_independent_of_finding_severity() {
    let mut scan = snapshot("mssql-demo.json");
    let query = &mut scan.workload.as_mut().unwrap().queries[0];
    query.text = "SELECT * FROM orders".into();
    query.executions = 10.0;
    query.total_time_ms = 1000.0;
    query.rows = Some(10_000.0);
    query.waits = vec![lock(Some(200.0))];
    query.costs = Some(QueryCosts {
        base: culprit_model::workload::QueryCosts {
            failed: Some(0.0),
            aborted: Some(10.0),
            aborted_mean_ms: Some(30_000.0),
            plan_ms: Some(1000.0),
            plans: Some(10.0),
            jit_ms: Some(500.0),
            log_bytes: Some(655_360.0),
            row_bytes: Some(24.0),
            ..Default::default()
        },
        ..Default::default()
    });
    let measured = assessment(&scan, &[]).unwrap();
    let statement = &measured.statements[0];
    assert_eq!(statement.lead, None);
    assert!(statement.signals.iter().all(|signal| signal.status == SignalStatus::Info));
    assert_eq!(
        statement.signals.iter().map(|signal| &signal.detail).collect::<Vec<_>>(),
        [
            &StatementMetric::Unfinished { share: 1.0, timeout: true, all: true },
            &StatementMetric::Planning { share: 0.5, average_ms: Some(100.0), runs_per_plan: Some(1.0), each: true },
            &StatementMetric::Jit { share: 0.5, per_run_ms: 50.0, dominates: true },
            &StatementMetric::Lock { share: 0.2, per_run_ms: 20.0 },
            &StatementMetric::Log { bytes_per_run: 65536.0, bytes_per_row: Some(65.536), row_takeaway: false },
            &StatementMetric::Result { rows_per_run: 1000.0, bytes_per_run: Some(24_000.0) },
        ]
    );
}

#[test]
fn only_linked_actionable_facts_may_lead_a_statement_warning() {
    let mut scan = snapshot("mssql-demo.json");
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&scan.server.engine)).unwrap();
    let owner = roster.require(&scan.server.engine).unwrap();
    let mut warning =
        culprit_core::analysis::analyze_admitted(scan.clone(), &[], &roster, owner).unwrap().findings.remove(0);
    let query = &mut scan.workload.as_mut().unwrap().queries[0];
    query.text = "SELECT * FROM orders".into();
    query.executions = 10.0;
    query.total_time_ms = 1000.0;
    query.rows = Some(10_000.0);
    query.waits = vec![lock(Some(200.0))];
    query.costs = Some(QueryCosts {
        base: culprit_model::workload::QueryCosts {
            failed: Some(1.0),
            plan_ms: Some(600.0),
            jit_ms: Some(500.0),
            log_bytes: Some(1_024_000.0),
            ..Default::default()
        },
        ..Default::default()
    });
    let id = query.id.clone();
    warning.facts = Default::default();
    warning.check = culprit_model::CheckId::parse("plugin-query-pressure").unwrap();
    warning.actionability = Actionability::NeedsAttention;
    warning.severity = Severity::High;
    warning.inactive = false;
    warning.queries = vec![QueryRef { id, plan_node: None, note: None }];
    let lead = |warnings: &[Finding]| assessment(&scan, warnings).unwrap().statements[0].lead;
    assert_eq!(lead(std::slice::from_ref(&warning)), None);
    for (index, (cause, role, slot)) in [
        (None, None, Some(DashboardSignalSlot::FailingQuery)),
        (Some(FindingCause::PlanningOverhead), None, None),
        (Some(FindingCause::JitCompilation), None, None),
        (None, Some(FindingRole::LockTime), None),
        (None, Some(FindingRole::LogVolume), None),
        (Some(FindingCause::ResultVolume), None, None),
    ]
    .into_iter()
    .enumerate()
    {
        warning.facts.cause = cause;
        warning.facts.refine_role = role;
        warning.facts.signal_slot = slot;
        let assessed = assessment(&scan, std::slice::from_ref(&warning)).unwrap();
        assert_eq!(assessed.statements[0].lead, Some(index));
        assert_eq!(assessed.statements[0].signals[index].status, SignalStatus::Bad);
        let mut unrelated = warning.clone();
        unrelated.queries[0].id = "other".into();
        assert_eq!(lead(&[unrelated]), None);
        let mut history = warning.clone();
        history.inactive = true;
        assert_eq!(lead(&[history]), None);
    }
    let mut lesser = warning.clone();
    lesser.facts.cause = Some(FindingCause::PlanningOverhead);
    lesser.severity = Severity::Medium;
    let graded = assessment(&scan, &[lesser, warning]).unwrap();
    assert_eq!(graded.statements[0].signals[1].status, SignalStatus::Watch);
    assert_eq!(graded.statements[0].lead, Some(5));
}

#[test]
fn native_capabilities_and_sql_classification_control_display() {
    let mut scan = snapshot("postgres-demo.json");
    set(&mut scan, "pg_stat_statements.track_planning", "OFF");
    let query = &mut scan.workload.as_mut().unwrap().queries[0];
    query.text = "UPDATE orders SET status = 1".into();
    query.executions = 10.0;
    query.rows = Some(10.0);
    query.total_time_ms = 1000.0;
    query.waits = vec![lock(Some(100.0))];
    query.costs = Some(QueryCosts {
        base: culprit_model::workload::QueryCosts { log_bytes: Some(40960.0), ..Default::default() },
        ..Default::default()
    });
    let assessed = assessment(&scan, &[]).unwrap();
    let signals = &assessed.statements[0].signals;
    assert_eq!(signals.len(), 2);
    assert_eq!(signals[0].detail, StatementMetric::PlanningDisabled);
    assert_eq!(
        signals[1].detail,
        StatementMetric::Log { bytes_per_run: 4096.0, bytes_per_row: Some(4096.0), row_takeaway: true }
    );
    set(&mut scan, "pg_stat_statements.track_planning", "unknown");
    let query = &mut scan.workload.as_mut().unwrap().queries[0];
    query.text = "SELECT * FROM orders".into();
    assert!(assessment(&scan, &[]).unwrap().statements[0].signals.is_empty());
}
