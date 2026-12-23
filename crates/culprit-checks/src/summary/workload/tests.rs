//! Which figures a statement shows beside its text, and which finding may turn one into a warning.
use super::*;
use crate::refine::test_support::{Snapshot, finding, snapshot, subject};
use culprit_check_kit::test_support::profile::PROFILE;
use culprit_model::{
    CheckId,
    finding::{Actionability, Category, QueryRef, SubjectKind},
    profile::{ReportingProfile, StatementMetricValues},
    waits::WaitStat,
};

const PLANNING: &str = "track_planning";

/// An engine that can be told not to time planning, and one that also times the locks of each statement.
static TIMES_PLANNING: Profile = Profile {
    reporting: &ReportingProfile {
        statement_metrics: StatementMetricValues {
            planning_setting: Some(PLANNING),
            ..PROFILE.reporting.statement_metrics
        },
        ..*PROFILE.reporting
    },
    ..PROFILE
};
static TIMES_LOCKS: Profile = Profile {
    reporting: &ReportingProfile {
        statement_metrics: StatementMetricValues { lock_time: true, ..PROFILE.reporting.statement_metrics },
        ..*PROFILE.reporting
    },
    ..PROFILE
};

fn assessment_by(profile: &Profile, scan: &Snapshot, findings: &[Finding]) -> Option<WorkloadAssessment> {
    let workload = scan.workload.as_ref()?;
    Some(assess(workload, findings.iter(), |facts| facts, profile, &scan.settings))
}

fn assessment(scan: &Snapshot, findings: &[Finding]) -> Option<WorkloadAssessment> {
    assessment_by(&TIMES_LOCKS, scan, findings)
}

fn set(scan: &mut Snapshot, name: &str, value: &str) {
    scan.settings.retain(|setting| setting.name != name);
    let (name, value) = (name.into(), value.into());
    scan.settings.push(Setting { name, value, default_value: None, scope: "server".into() });
}

fn lock(wait_ms: Option<f64>) -> WaitStat {
    WaitStat { mechanism: None, category: Some(WaitClass::Lock), wait_type: None, wait_ms, tasks: None }
}

#[test]
fn daily_rates_require_a_sufficient_horizon_and_account_for_sparse_statements() {
    let mut scan = snapshot();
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
fn partial_measurements_never_invent_a_denominator_or_lock_duration() {
    let mut scan = snapshot();
    let query = &mut scan.workload.as_mut().unwrap().queries[0];
    query.text = "SELECT * INTO #copy FROM orders".into();
    query.executions = 10.0;
    query.rows = Some(20_000.0);
    query.total_time_ms = 1200.0;
    query.waits = vec![lock(Some(300.0)), lock(None)];
    query.costs = Some(QueryCosts { plan_ms: Some(400.0), ..Default::default() });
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
        plan_ms: Some(0.0),
        jit_ms: Some(4.0),
        failed: Some(1.0),
        log_bytes: Some(65536.0),
        ..Default::default()
    });
    assert!(assessment(&scan, &[]).unwrap().statements[0].signals.is_empty());
}

#[test]
fn cost_visibility_is_independent_of_finding_severity() {
    let mut scan = snapshot();
    let query = &mut scan.workload.as_mut().unwrap().queries[0];
    query.text = "SELECT * FROM orders".into();
    query.executions = 10.0;
    query.total_time_ms = 1000.0;
    query.rows = Some(10_000.0);
    query.waits = vec![lock(Some(200.0))];
    query.costs = Some(QueryCosts {
        failed: Some(0.0),
        aborted: Some(10.0),
        aborted_mean_ms: Some(30_000.0),
        plan_ms: Some(1000.0),
        plans: Some(10.0),
        jit_ms: Some(500.0),
        log_bytes: Some(655_360.0),
        row_bytes: Some(24.0),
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
    let mut scan = snapshot();
    let mut warning =
        finding("plugin-query-pressure", "q", Category::Queries, subject(SubjectKind::Query, "orders-by-state"));
    let query = &mut scan.workload.as_mut().unwrap().queries[0];
    query.text = "SELECT * FROM orders".into();
    query.executions = 10.0;
    query.total_time_ms = 1000.0;
    query.rows = Some(10_000.0);
    query.waits = vec![lock(Some(200.0))];
    query.costs = Some(QueryCosts {
        failed: Some(1.0),
        plan_ms: Some(600.0),
        jit_ms: Some(500.0),
        log_bytes: Some(1_024_000.0),
        ..Default::default()
    });
    let id = query.id.clone();
    warning.facts = Default::default();
    warning.check = CheckId::parse("plugin-query-pressure").unwrap();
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
    let mut scan = snapshot();
    set(&mut scan, PLANNING, "OFF");
    let query = &mut scan.workload.as_mut().unwrap().queries[0];
    query.text = "UPDATE orders SET status = 1".into();
    query.executions = 10.0;
    query.rows = Some(10.0);
    query.total_time_ms = 1000.0;
    query.waits = vec![lock(Some(100.0))];
    query.costs = Some(QueryCosts { log_bytes: Some(40960.0), ..Default::default() });
    let assessed = assessment_by(&TIMES_PLANNING, &scan, &[]).unwrap();
    let signals = &assessed.statements[0].signals;
    assert_eq!(signals.len(), 2);
    assert_eq!(signals[0].detail, StatementMetric::PlanningDisabled);
    assert_eq!(
        signals[1].detail,
        StatementMetric::Log { bytes_per_run: 4096.0, bytes_per_row: Some(4096.0), row_takeaway: true }
    );
    set(&mut scan, PLANNING, "unknown");
    let query = &mut scan.workload.as_mut().unwrap().queries[0];
    query.text = "SELECT * FROM orders".into();
    assert!(assessment_by(&TIMES_PLANNING, &scan, &[]).unwrap().statements[0].signals.is_empty());
}

/// The figures of a statement that ran 100 times for a second each.
fn figures(text: &str, rows: Option<f64>, costs: QueryCosts) -> Vec<StatementMetric> {
    let mut scan = snapshot();
    let query = &mut scan.workload.as_mut().unwrap().queries[0];
    (query.text, query.rows, query.costs) = (text.into(), rows, Some(costs));
    (query.executions, query.total_time_ms) = (100.0, 100_000.0);
    let mut assessed = assessment(&scan, &[]).unwrap();
    assessed.statements.remove(0).signals.into_iter().map(|signal| signal.detail).collect()
}

const READ: &str = "SELECT * FROM orders";
const WRITE: &str = "UPDATE orders SET state = 1";

#[test]
fn more_failures_than_runs_make_no_share() {
    let shown =
        |failed: f64| figures(READ, None, QueryCosts { failed: Some(failed), ..Default::default() }).into_iter().next();
    let unfinished = |share, all| Some(StatementMetric::Unfinished { share, timeout: false, all });
    assert_eq!(shown(100.0), unfinished(1.0, true));
    assert_eq!(shown(50.0), unfinished(0.5, false));
    assert_eq!(shown(101.0), None);
}

/// Up to one plan in ten may be used twice before it stops counting as planned on every run.
#[test]
fn a_statement_is_planned_each_run_from_nine_plans_in_ten() {
    let each = |plans: f64| {
        let costs = QueryCosts { plan_ms: Some(1_000.0), plans: Some(plans), ..Default::default() };
        match figures(READ, None, costs).remove(0) {
            StatementMetric::Planning { each, .. } => each,
            other => panic!("{other:?}"),
        }
    };
    assert!(each(100.0));
    assert!(each(90.1));
    assert!(!each(89.0));
}

#[test]
fn a_reads_log_is_shown_from_64_kilobytes_a_run() {
    let shown = |text: &str, rows: Option<f64>, per_run: f64| {
        let costs = QueryCosts { log_bytes: Some(per_run * 100.0), ..Default::default() };
        figures(text, rows, costs).into_iter().next()
    };
    assert_eq!(shown(READ, None, 65_535.0), None);
    let log = |bytes_per_run, bytes_per_row, row_takeaway| {
        Some(StatementMetric::Log { bytes_per_run, bytes_per_row, row_takeaway })
    };
    assert_eq!(shown(READ, None, 65_536.0), log(65_536.0, None, false));
    // A write shows any amount, and what each row takes once it wrote one.
    assert_eq!(shown(WRITE, Some(0.5), 100.0), log(100.0, None, false));
    assert_eq!(shown(WRITE, Some(1.0), 40.0), log(40.0, Some(4_000.0), false));
    assert_eq!(shown(WRITE, Some(100.0), 4_095.0), log(4_095.0, Some(4_095.0), false));
    assert_eq!(shown(WRITE, Some(100.0), 4_096.0), log(4_096.0, Some(4_096.0), true));
}

#[test]
fn a_result_is_shown_from_a_thousand_rows_that_reach_the_client() {
    let shown = |text: &str, rows: f64, row_bytes: Option<f64>| {
        figures(text, Some(rows * 100.0), QueryCosts { row_bytes, ..Default::default() }).into_iter().next()
    };
    let result = |rows_per_run, bytes_per_run| Some(StatementMetric::Result { rows_per_run, bytes_per_run });
    assert_eq!(shown(READ, 1_000.0, Some(8.0)), result(1_000.0, Some(8_000.0)));
    assert_eq!(shown(READ, 1_000.0, Some(0.0)), result(1_000.0, None), "its width wasn't estimated");
    assert_eq!(shown(READ, 999.0, None), None);
    assert_eq!(shown(WRITE, 1_000.0, None), None);
}

#[test]
fn a_statement_without_lock_waits_shows_none() {
    let shown = |waited: f64| {
        let mut scan = snapshot();
        scan.workload.as_mut().unwrap().queries[0].waits = vec![lock(Some(waited))];
        !assessment(&scan, &[]).unwrap().statements[0].signals.is_empty()
    };
    assert!(shown(0.1));
    assert!(!shown(0.0));
}
