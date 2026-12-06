use culprit_core::{NodeRuntime, Plan, PlanKind, SnapshotDraft, engines::PlanView};
use culprit_mssql_provider::native_test_support::scan_inspection;

#[test]
fn retained_runtime_rows_do_not_expose_last_run_at_in_actual_summary() {
    let roster = culprit_portable_roster::builtin_roster();
    let plan = culprit_core::facts::mssql::bind_plan(scan_inspection::retained_actual_plan_fixture()).unwrap();
    assert!(
        culprit_core::actual::actual_summary_in(PlanView::resolve(&plan, &roster).unwrap())
            .unwrap()
            .last_run_at
            .is_none()
    );
}

#[test]
fn lightweight_profile_zero_times_withdraw_typed_placeholders_and_keep_measured_fallbacks() {
    let roster = culprit_portable_roster::builtin_roster();
    let snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    let mut portable = snapshot.queries()[0].plan.as_ref().unwrap().portable().clone();
    portable.kind = PlanKind::Actual;
    portable.root.children.clear();
    portable.root.act_time_ms = Some(10.0);
    portable.root.runtime = Some(NodeRuntime { cpu_ms: Some(2.0), ..Default::default() });
    portable.facts.elapsed_ms = Some(0.0);
    portable.facts.cpu_ms = Some(0.0);
    portable.props.insert("ElapsedMs".into(), "0".into());
    portable.props.insert("CpuMs".into(), "0".into());
    let mut plan = Plan::new(portable).unwrap();
    culprit_mssql::plan_capture::clear_unrecorded_times(&mut plan).unwrap();
    let actual = culprit_core::actual::actual_summary_in(PlanView::resolve(&plan, &roster).unwrap()).unwrap();
    assert_eq!((actual.elapsed_ms, actual.cpu_ms), (Some(10.0), Some(2.0)));
    plan.facts_mut().elapsed_ms = Some(8.0);
    plan.facts_mut().cpu_ms = Some(3.0);
    culprit_mssql::plan_capture::clear_unrecorded_times(&mut plan).unwrap();
    assert_eq!((plan.facts().elapsed_ms, plan.facts().cpu_ms), (Some(8.0), Some(3.0)));
}

#[test]
fn bound_progress_supplies_raw_facts_without_invented_prose_or_request_key() {
    let progress = culprit_core::facts::mssql::bind_progress(scan_inspection::sample_progress_fixture()).unwrap();
    assert_eq!(progress.running, Some(true));
    assert_eq!(progress.page_server_reads.as_deref(), Some("9007199254740993"));
    assert!(progress.page_server_reads_report.is_none(), "providers supply raw facts; Engine owns prose");
    assert!(progress.request_key.is_none());
    assert!(progress.plan.is_some());
}
