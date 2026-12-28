use super::*;
use culprit_model::error_detail::CollectionStop;
use culprit_workspace::fixture_admission::recorded::hyperscale_log_component_evidence_cases;

#[test]
fn component_attachment_requires_exactly_one_explicit_original_and_a_local_outbox() {
    assert!(args(&["--hyperscale-log-components-capture", "original"]).is_err());
    assert!(
        args(&[
            "--evidence-outbox",
            "outbox",
            "--memory-clerks-capture",
            "clerks",
            "--hyperscale-log-components-capture",
            "components"
        ])
        .is_err()
    );
    let parsed = args(&[
        "--evidence-outbox",
        "outbox",
        "--hyperscale-log-components-capture",
        "original",
        "--window",
        "6h",
        "--plans",
        "0",
    ])
    .unwrap();
    assert_eq!(
        parsed.captured.original().unwrap().attachment.analysis(),
        mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::HyperscaleLogComponents).analysis()
    );
    assert_eq!(parsed.captured.original().unwrap().observation_id, "original");
    assert!(!parsed.snapshot_options().collect_shared_resources);
    assert_eq!(parsed.snapshot_options().window_in_minutes(), 360);
}
#[tokio::test]
async fn real_cli_component_attachment_saves_exact_originals_and_reloads_without_outbox_or_provider() {
    let (source, rows) = hyperscale_log_component_evidence_cases().remove(0);
    let calls = Arc::new(AtomicUsize::new(0));
    let (_home, workspace) = workspace_with_incarnation(calls.clone(), None, Some("native-hs-logical-database"));
    let mut fixture = snapshot_on(&workspace, source.clone(), rows).await;
    drop(fixture.outbox.take());
    let parsed = args(&[
        "--evidence-outbox",
        fixture.directory.to_str().unwrap(),
        "--hyperscale-log-components-capture",
        &fixture.manifest.capture.observation_id,
        "--plans",
        "0",
    ])
    .unwrap();
    let report = observed_scan(&workspace, &parsed).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let read =
        culprit_mssql::facts::scan::saved_section(&report.snapshot, LabelledSection::HyperscaleLogComponents).unwrap();
    assert_eq!(read.description, source);
    assert_eq!(read.origin.capture.capture, fixture.manifest.capture);
    assert_eq!(read.captured_references().unwrap().len(), 2);
    assert!(read.read_complete);
    let view = report.sections.section("hyperscale_log_components").unwrap();
    let shown = |key| view.body.entries[0].value(key).unwrap().shown();
    assert_eq!(shown("current_max_log_rate_bps"), "9007199254740993 B/s");
    assert_eq!(shown("last_reported_time_without_offset"), "2026-11-18T12:00:00.003");
    let path = workspace.reports().directory("local-evidence").unwrap().join(format!("{}.json", report.snapshot.id));
    let offline = Workspace::open_in(
        fixture.directory.parent().unwrap().join("offline-workspace"),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .with_provider(
        culprit_portable_roster::engine_ids::MSSQL,
        ProviderRegistration::new(
            culprit_portable_roster::engine_ids::MSSQL,
            Arc::new(|_, _context| panic!("offline reanalysis opens no provider")),
            culprit_workspace::ProviderConstructionPolicy::DeferredNativeWork,
            vec![],
        )
        .unwrap(),
    )
    .unwrap();
    let reopened = offline.reports().analyze_file(&path).unwrap();
    assert_eq!(
        culprit_mssql::facts::scan::saved_section(&reopened.snapshot, LabelledSection::HyperscaleLogComponents),
        Some(read)
    );
    assert_eq!(
        reopened.sections.section("hyperscale_log_components"),
        report.sections.section("hyperscale_log_components")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn cancelled_component_read_never_dispatches_the_native_scan() {
    let (source, rows) = hyperscale_log_component_evidence_cases().remove(0);
    let pending = Arc::new(PendingScan::default());
    let (_home, workspace) = workspace(Arc::new(AtomicUsize::new(0)), Some(pending.clone()));
    let fixture = snapshot_on(&workspace, source, rows).await;
    let reader = OutboxLocalCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let selection = CapturedOriginal {
        observation_id: &fixture.manifest.capture.observation_id,
        attachment: mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::HyperscaleLogComponents),
    };
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let error =
        observed_captured_scan(&workspace, &args(&[]).unwrap(), &reader, selection, &cancellation).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert_eq!(pending.factories.load(Ordering::SeqCst), 0);
}
