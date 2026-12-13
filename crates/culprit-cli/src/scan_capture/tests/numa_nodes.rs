use super::*;
use culprit_workspace::fixture_admission::cases::NumaNodeCase;
use culprit_workspace::fixture_admission::recorded::numa_node_evidence;
#[tokio::test]
async fn selected_native_node_original_survives_real_cli_save_offline_replay_and_share_withdrawal() {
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
    let original = culprit_core::facts::mssql::NUMA_NODES.iter(&report.snapshot).next().unwrap();
    let view = &report.sections.numa_nodes().unwrap()[0];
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
    assert_eq!(culprit_core::facts::mssql::NUMA_NODES.iter(&saved.snapshot).next().unwrap(), original);
    assert_eq!(
        serde_json::to_value(saved.sections.numa_nodes()).unwrap(),
        serde_json::to_value(report.sections.numa_nodes()).unwrap()
    );
    let roster = culprit_portable_roster::builtin_roster();
    let snapshot = culprit_workspace::resolve_snapshot(&report.snapshot, &roster).unwrap();
    let shared = culprit_core::redact::redact_snapshot_in(&snapshot).unwrap();
    let shared = culprit_core::analysis::analyze_admitted(shared, &[], &roster, snapshot.engine()).unwrap();
    let withdrawn = shared.sections.numa_nodes().unwrap()[0].numa_nodes.as_ref().unwrap();
    assert!(withdrawn.context.is_none() && withdrawn.populations.is_empty());
    assert!(!withdrawn.read_complete);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let mut compact = serde_json::json!({});
    let policy = culprit_model::disclosure::SqlDisclosure::redacted(snapshot.engine());
    culprit_workspace::presentation::waits::wire::write_prepared(&mut compact, &report.sections, policy);
    assert_eq!(compact["numa_nodes"][0]["numa_nodes"]["populations"].as_array().unwrap().len(), 2);
    let text = culprit_workspace::presentation::native::instance_resources(view);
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
