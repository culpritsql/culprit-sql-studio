use crate::{SnapshotDraft as Snapshot, WaitStat};
use culprit_model::waits::{QueryWaitCoverage, WaitClass};

fn capture(recorded_ms: f64) -> Snapshot {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    let mut query = crate::analysis::support::tests::sample();
    query.text = "SELECT id, payload FROM application_events WHERE id > @id".into();
    query.executions = 2.0;
    query.total_time_ms = 10_000.0;
    query.mean_time_ms = 5_000.0;
    query.rows = Some(4_000.0);
    query.waits = vec![WaitStat {
        mechanism: None,
        category: WaitClass::Network.category().into(),
        wait_type: Some("Native.TransportWait".into()),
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
fn registered_network_wait_replays_partial_evidence_without_elapsed_share() {
    use crate::retained_synthesis::report_parts::{ReportInput, ReportPartsBuilder};
    use crate::synthesis_report::RetainedReportParts;

    let mut snapshot = capture(40_000.0);
    snapshot.workload.as_mut().unwrap().queries[0].waits_coverage =
        Some(QueryWaitCoverage { classes: vec![WaitClass::Network], complete: false });
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let contributions = culprit_check_kit::Contributions::default();
    let pipeline = crate::analysis::Pipeline::builtin();
    let live = pipeline.run_with_contributions(snapshot.clone(), &roster, owner, &contributions).unwrap();
    let replay = culprit_protocol::assemble_report::<RetainedReportParts, _>(
        ReportInput { snapshot, roster: &roster, owner, contributions: &contributions },
        |input| pipeline.build(input),
    )
    .unwrap();
    let select = |report: crate::Report| report.findings.into_iter().find(|f| f.check == "network-wait").unwrap();
    let live = select(live);
    assert_eq!(live.impact.db_time_share, None);
    assert!(!live.caveats.is_empty());
    assert_eq!(serde_json::to_value(live).unwrap(), serde_json::to_value(select(replay)).unwrap());
}
