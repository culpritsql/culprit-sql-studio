//! One opaque local read attaches only after the scan owner settles; no native tempdb query is added.

use super::*;
use culprit_core::Report;
use culprit_model::{
    coverage::SourceState,
    error_detail::{CollectionStop, DeliveryProblem},
    identity::SharedResourceKind,
};
use culprit_protocol::{CollectionTarget, SourcePartition, SourceShutdown};
use culprit_workspace::capture_fixtures::tempdb_metadata_memory::TempdbMetadataMemoryCase;
use culprit_workspace::capture_fixtures::tempdb_metadata_memory::tempdb_metadata_memory_evidence;

fn assert_original(report: &Report, source: &CollectionDescription) {
    let read = culprit_core::facts::mssql::tempdb_metadata_memory(&report.snapshot).unwrap();
    assert!(read.is_valid() && read.read_complete);
    assert_eq!(&read.description, source);
    assert_eq!(read.captured_references().unwrap().len(), read.observations.len());
    let context = read.context().unwrap();
    assert!(matches!(&context.target, CollectionTarget::Shared(owner) if owner.kind==SharedResourceKind::Instance));
    assert!(matches!(&context.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }));
    let view = report.sections.tempdb_metadata_memory().unwrap();
    assert_eq!(view.context.native(), Some(&context));
    assert_eq!(view.native_rows, source.observation.snapshot().unwrap().sources[0].records);
    assert_eq!(view.observed_rows, view.native_rows);
    assert_eq!(view.feature_observed_at.as_deref(), Some("2020-01-01T12:00:00.2Z"));
    assert_ne!(context.observed_from, report.snapshot.taken_at);
    let retained = report.evidence.as_ref().unwrap().collected.as_ref().unwrap();
    assert_eq!(culprit_core::facts::mssql::tempdb_metadata_memory(retained), Some(read));
    assert_eq!(
        *culprit_workspace::reports::displayed_detail(
            &serde_json::to_value(culprit_workspace::reports::display(report)).unwrap(),
            "native",
            "tempdb_metadata_memory"
        )
        .unwrap(),
        serde_json::to_value(view).unwrap()
    );
}

#[tokio::test]
async fn original_metadata_scope_survives_unknown_current_identity_save_and_offline_reanalysis() {
    for case in TempdbMetadataMemoryCase::ALL {
        let (source, rows) = tempdb_metadata_memory_evidence(case);
        let captured = Captured::from_source("shop", source.clone(), rows).await;
        let mut batch = snapshots();
        batch.requested.identity = None;
        batch.requested.runtime_populations = None;
        batch.populations.clear();
        batch.catalog = None;
        let (_home, workspace, state) = captured.workspace(batch, SourceShutdown::Quiescent);
        let original = captured.read(ScanAttachment::TEMPDB_METADATA_MEMORY).await;
        let LocalCapturedAnalysis::Snapshot(view) = original.analysis() else { panic!("expected metadata report") };
        let expected = match view.report() {
            culprit_workspace::LocalSnapshotReport::Mssql(
                culprit_core::local_capture_analysis::MssqlSnapshotReport::TempdbMetadataMemory(view),
            ) => view.clone(),
            _ => panic!(),
        };
        let report = attach(&workspace, "shop", ScanAttachment::TEMPDB_METADATA_MEMORY, original).await.unwrap();
        assert_original(&report, &source);
        assert!(report.snapshot.identity.is_none());
        assert_eq!(report.sections.tempdb_metadata_memory(), Some(expected.as_ref()));
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
        let id = report.snapshot.id.clone();
        drop(captured);
        assert_original(&workspace.reports().at("shop", &id).unwrap(), &source);
        assert_eq!(state.factories.load(Ordering::SeqCst), 1, "saved replay opens no provider or local capture");
    }
}

#[tokio::test]
async fn wrong_connection_or_selected_report_kind_refuses_before_any_native_scan() {
    let (source, rows) = tempdb_metadata_memory_evidence(TempdbMetadataMemoryCase::Reserved);
    let captured = Captured::from_source("shop", source, rows).await;
    let (_home, workspace, state) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
    let original = captured.read(ScanAttachment::TEMPDB_METADATA_MEMORY).await;
    assert_mssql_capture_cannot_move(&workspace, ScanAttachment::TEMPDB_METADATA_MEMORY, original).await;
    let (source, rows) = culprit_workspace::capture_fixtures::performance_counters::performance_counter_evidence(
        culprit_workspace::capture_fixtures::performance_counters::PerformanceCounterCase::Exact,
    );
    let wrong = captured.next(source, rows).await;
    let original = wrong.read(ScanAttachment::DATABASE_PERFORMANCE_COUNTERS).await;
    assert_eq!(
        attach(&workspace, "shop", ScanAttachment::TEMPDB_METADATA_MEMORY, original).await.unwrap_err().detail,
        Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::InvalidContract))
    );
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    assert!(workspace.reports().history("shop").unwrap().is_empty());
}

#[tokio::test]
async fn conflicting_original_or_unconfirmed_scan_shutdown_cannot_publish_metadata_context() {
    for conflict in [true, false] {
        let (source, rows) = tempdb_metadata_memory_evidence(TempdbMetadataMemoryCase::Reserved);
        let captured = Captured::from_source("shop", source, rows).await;
        let mut batch = snapshots();
        if conflict {
            let read = captured
                .outbox
                .delivery()
                .completed_snapshot(
                    &captured.attempt,
                    SnapshotDataset::Operational,
                    CompletedCaptureBudget::default(),
                    &CollectionCancellation::default(),
                )
                .await
                .unwrap()
                .into_operational_read()
                .unwrap();
            culprit_core::facts::mssql::set_tempdb_metadata_memory(&mut batch.requested, Some(Box::new(read)));
        }
        let (_home, workspace, state) =
            captured.workspace(batch, if conflict { SourceShutdown::Quiescent } else { SourceShutdown::Unconfirmed });
        let original = captured.read(ScanAttachment::TEMPDB_METADATA_MEMORY).await;
        let error = attach(&workspace, "shop", ScanAttachment::TEMPDB_METADATA_MEMORY, original).await.unwrap_err();
        if conflict {
            assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Conflict)));
        } else {
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        }
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert!(state.analyzed.lock().unwrap().is_empty());
        assert!(workspace.reports().history("shop").unwrap().is_empty());
    }
}

#[tokio::test]
async fn sharing_withholds_indivisible_original_receipts_and_preserves_a_repeatable_unavailable_family() {
    let (source, rows) = tempdb_metadata_memory_evidence(TempdbMetadataMemoryCase::Reserved);
    let captured = Captured::from_source("shop", source, rows).await;
    let (_home, workspace, _) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
    let original = captured.read(ScanAttachment::TEMPDB_METADATA_MEMORY).await;
    let report = attach(&workspace, "shop", ScanAttachment::TEMPDB_METADATA_MEMORY, original).await.unwrap();
    let roster = workspace.roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let shared = culprit_core::redact::redact_snapshot_in(
        &culprit_core::ResolvedSnapshot::open(&report.snapshot, roster, owner).unwrap(),
    )
    .unwrap();
    assert!(culprit_core::facts::mssql::tempdb_metadata_memory(&shared).is_none());
    assert!(culprit_core::facts::mssql::tempdb_metadata_memory(&report.snapshot).is_some());
    let source =
        shared.sources.iter().find(|source| source.source == culprit_core::source_id::TEMPDB_METADATA_MEMORY).unwrap();
    assert_eq!(source.state, SourceState::Unavailable);
    assert_eq!(
        source.reason.as_ref().and_then(culprit_model::LocalizedText::source).cloned(),
        Some(culprit_model::message!("view.tempdb_metadata_memory.sharing_withheld"))
    );
    assert!(
        culprit_core::analysis::analyze_admitted(shared.clone(), &[], roster, owner)
            .unwrap()
            .sections
            .tempdb_metadata_memory()
            .is_none()
    );
    let again = culprit_core::redact::redact_snapshot_in(
        &culprit_core::ResolvedSnapshot::open(&shared, roster, owner).unwrap(),
    )
    .unwrap();
    assert_eq!(
        again
            .sources
            .iter()
            .find(|source| source.source == culprit_core::source_id::TEMPDB_METADATA_MEMORY)
            .unwrap()
            .reason
            .as_ref()
            .and_then(culprit_model::LocalizedText::source)
            .cloned(),
        source.reason.as_ref().and_then(culprit_model::LocalizedText::source).cloned()
    );
    let text = serde_json::to_string(&shared).unwrap();
    for private in ["native-instance-a", "native-instance-namespace", "native_consumer_id", "CapturedOperationalRead"] {
        assert!(!text.contains(private), "{private}");
    }
}
