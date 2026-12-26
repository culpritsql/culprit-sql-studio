use super::*;
use culprit_core::{EngineReport, EngineReportKind, Report};
use culprit_mssql::own_reports::{MssqlReport, MssqlReportKind};
use culprit_workspace::fixture_admission::cases::NumaNodeCase;
use culprit_workspace::fixture_admission::recorded::numa_node_evidence;

/// What the engine says about the saved read.
fn of_the_nodes(report: &Report) -> &EngineReport {
    let kind = EngineReportKind::Mssql(MssqlReportKind::NumaNodes);
    report.sections.engine_reports().find(|own| own.kind() == kind).expect("the scan has the saved read")
}

#[tokio::test]
async fn selected_native_node_original_survives_real_cli_save_offline_replay_and_sharing() {
    let (source, rows) = numa_node_evidence(NumaNodeCase::PartialMemory);
    let calls = Arc::new(AtomicUsize::new(0));
    let (_home, workspace) = workspace(calls.clone(), None);
    let mut fixture = snapshot_on(&workspace, source.clone(), rows).await;
    drop(fixture.outbox.take());
    let parsed = args(&[
        "--evidence-outbox",
        fixture.directory.to_str().unwrap(),
        "--numa-nodes-capture",
        &fixture.manifest.capture.observation_id,
        "--plans",
        "0",
    ])
    .unwrap();
    let report = observed_scan(&workspace, &parsed).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let original = culprit_mssql::facts::scan::SavedOriginals::NumaNodes.iter(&report.snapshot).next().unwrap();
    let EngineReport::Mssql(MssqlReport::NumaNodes(views)) = of_the_nodes(&report) else { panic!("another report") };
    let view = &views[0];
    let nodes = view.numa_nodes.as_ref().unwrap();
    assert_eq!(nodes.populations.len(), 2);
    assert_eq!(nodes.populations[1].source_state, culprit_model::coverage::SourceState::Partial);
    assert_eq!(nodes.context.as_ref().unwrap().native().unwrap().partition, source.partition);
    assert!(view.groups.is_empty());
    let path = workspace.reports().directory("local-evidence").unwrap().join(format!("{}.json", report.snapshot.id));
    let offline = Workspace::open_in(
        fixture.directory.parent().unwrap().join("offline"),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .with_provider(
        culprit_portable_roster::engine_ids::MSSQL,
        ProviderRegistration::new(
            culprit_portable_roster::engine_ids::MSSQL,
            Arc::new(|_, _context| panic!("source-free replay must not construct a provider")),
            culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
            vec![],
        )
        .unwrap(),
    )
    .unwrap();
    let saved = offline.reports().analyze_file(&path).unwrap();
    assert_eq!(culprit_mssql::facts::scan::SavedOriginals::NumaNodes.iter(&saved.snapshot).next().unwrap(), original);
    let as_json = |report: &Report| serde_json::to_value(of_the_nodes(report)).unwrap();
    assert_eq!(as_json(&saved), as_json(&report));
    let roster = culprit_portable_roster::builtin_roster();
    let snapshot = culprit_workspace::resolve_snapshot(&report.snapshot, &roster).unwrap();
    let shared = culprit_core::redact::redact_snapshot_in(&snapshot).unwrap();
    let shared = culprit_core::analysis::analyze_admitted(shared, &[], &roster, snapshot.engine()).unwrap();
    assert_eq!(as_json(&shared), as_json(&report));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let compact = serde_json::to_value(culprit_workspace::reports::display(&report).cli_v1()).unwrap();
    assert_eq!(compact["numa_nodes"][0]["numa_nodes"]["populations"].as_array().unwrap().len(), 2);
    let text = culprit_workspace::presentation::native::scan_text(&report.sections, true).join("\n");
    assert!(text.contains(&nodes.populations[0].title) && text.contains(&nodes.populations[1].title));
    assert!(!text.contains("source_sha256"));
}
#[test]
fn node_capture_is_explicit_and_does_not_enable_source_collection_or_accept_a_second_original() {
    assert!(args(&["--numa-nodes-capture", "original"]).is_err());
    assert!(args(&["--evidence-outbox", "outbox", "--numa-nodes-capture", "one", "--cdc-capture", "two"]).is_err());
    let args = args(&["--evidence-outbox", "outbox", "--numa-nodes-capture", "one"]).unwrap();
    assert!(!args.snapshot_options().collect_shared_resources);
}
