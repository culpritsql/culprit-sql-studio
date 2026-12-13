use super::*;
use crate::capture_fixtures::managed_instance_resources::ManagedInstanceResourceCase;
use crate::capture_fixtures::managed_instance_resources::managed_instance_resource_case;
use culprit_model::{error::Result, limits::OperationGuard};
use culprit_protocol::SourceShutdown;
async fn analyze(
    reader: &OutboxCaptureReader,
    connection: &str,
    id: &str,
) -> Result<Box<LocalManagedInstanceResources>> {
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let result = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route(connection)),
            connection,
            observation_id: id,
            analysis: LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::ManagedInstanceResources,
            ),
            operation: guard.handle(),
        })
        .await?;
    let LocalCapturedAnalysis::Mssql(crate::MssqlCapturedAnalysis::ManagedInstanceResources(result)) = result else {
        panic!()
    };
    Ok(result)
}
#[tokio::test]
async fn original_local_history_uses_the_existing_canonical_worker_and_native_window() {
    for case in ManagedInstanceResourceCase::ALL {
        let (source, rows) = managed_instance_resource_case(case);
        let fixture = LocalCaptureFixture::with_shutdown(source.clone(), rows.clone(), SourceShutdown::Quiescent).await;
        let reader = OutboxCaptureReader::delivery(
            fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        let result = analyze(&reader, "local-evidence", &fixture.manifest.capture.observation_id).await.unwrap();
        assert_eq!(result.read().description, source);
        assert!(result.read().is_valid());
        assert_eq!(result.bytes_read(), fixture.original_bytes());
        assert_eq!(result.read().origin.capture.capture, fixture.manifest.capture);
        assert_eq!(result.report().observed_rows, rows.len() as u32);
        assert_eq!(result.report().observed_at.as_deref(), Some("2020-01-01T06:10:00Z"));
    }
}
#[tokio::test]
async fn local_history_rejects_foreign_connection_small_budget_and_changed_original_files() {
    let (source, rows) = managed_instance_resource_case(ManagedInstanceResourceCase::Complete);
    let mut fixture = LocalCaptureFixture::with_shutdown(source, rows, SourceShutdown::Quiescent).await;
    drop(fixture.outbox.take());
    let reader = OutboxCaptureReader::directory(
        fixture.directory.clone(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let id = &fixture.manifest.capture.observation_id;
    assert!(analyze(&reader, "foreign", id).await.is_err());
    assert!(analyze(&reader, "local-evidence", id).await.is_ok());
    let small = OutboxCaptureReader::directory(
        fixture.directory.clone(),
        CompletedCaptureBudget { max_bytes: 1, ..Default::default() },
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    assert!(analyze(&small, "local-evidence", id).await.is_err());
    let file = fixture.capture_directory.join(&fixture.manifest.files[0].file);
    let original = std::fs::read_to_string(&file).unwrap();
    let changed = original.replacen("9007199254740993", "9007199254740994", 1);
    assert_ne!(changed, original);
    std::fs::write(file, changed).unwrap();
    assert!(analyze(&reader, "local-evidence", id).await.is_err());
}
#[tokio::test]
async fn saved_history_is_independent_idempotent_conflict_checked_and_wholly_withdrawn_when_shared() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let (source, rows) = managed_instance_resource_case(ManagedInstanceResourceCase::Complete);
    let fixture = LocalCaptureFixture::with_shutdown(source.clone(), rows, SourceShutdown::Quiescent).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let result = analyze(&reader, "local-evidence", &fixture.manifest.capture.observation_id).await.unwrap();
    let read = result.into_read();
    let mut snapshot: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    snapshot.server.database = "unrelated-current-db".into();
    assert_eq!(
        culprit_core::ResolvedSnapshot::resolve(&snapshot, &roster).err(),
        Some(culprit_model::EngineRefusal::InvalidSource),
    );
    snapshot.identity.as_mut().unwrap().database = "unrelated-current-db".into();
    crate::scan::CapturedScanEvidence::managed_instance_resources(read.clone()).unwrap().attach(&mut snapshot).unwrap();
    crate::scan::CapturedScanEvidence::managed_instance_resources(read.clone()).unwrap().attach(&mut snapshot).unwrap();
    let analyzed = culprit_core::analysis::analyze_admitted(snapshot.clone(), &[], &roster, owner).unwrap();
    assert_eq!(analyzed.sections.managed_instance_resources().unwrap().observed_rows, 1);
    assert_eq!(
        culprit_core::facts::mssql::managed_instance_resources(&snapshot),
        Some(&RecordedManagedInstanceResourceRead::Captured { read: read.clone() })
    );
    let mut conflict = read;
    conflict.origin.capture.capture.observation_id = "other-original".into();
    assert!(crate::scan::CapturedScanEvidence::managed_instance_resources(conflict).is_err());
    let checked = culprit_core::ResolvedSnapshot::open(&snapshot, &roster, owner).unwrap();
    let shared = culprit_core::redact::redact_snapshot_in(&checked).unwrap();
    assert!(matches!(
        culprit_core::facts::mssql::managed_instance_resources(&shared),
        Some(RecordedManagedInstanceResourceRead::Unavailable { .. })
    ));
    let shared_report = culprit_core::analysis::analyze_admitted(shared.clone(), &[], &roster, owner).unwrap();
    let history = shared_report.sections.managed_instance_resources().unwrap();
    assert!(history.intervals.is_empty());
    assert!(history.observed_at.is_none());
    assert_eq!(history.source_state, culprit_model::coverage::SourceState::Unavailable);
}
