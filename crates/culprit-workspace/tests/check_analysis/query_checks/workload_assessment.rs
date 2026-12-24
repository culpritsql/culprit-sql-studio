//! Summary evidence consumed by every client, including the query cost panel.

use super::{Finding, Severity, Snapshot, measured_by_scans, snapshot};
use culprit_model::{engine_access::EngineAccess, workload::assessment::WorkloadAssessment};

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
