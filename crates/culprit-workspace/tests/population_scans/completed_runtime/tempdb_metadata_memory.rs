//! One opaque local read attaches only after the scan owner settles; no native tempdb query is added.

use super::*;
use crate::capture_fixtures::tempdb_metadata_memory::TempdbMetadataMemoryCase;
use crate::capture_fixtures::tempdb_metadata_memory::tempdb_metadata_memory_evidence;
use culprit_core::Report;
use culprit_model::{
    error_detail::{CollectionStop, DeliveryProblem},
    identity::SharedResourceKind,
};
use culprit_mssql_portable::capture::LabelledSection;
use culprit_protocol::{CollectionTarget, SourcePartition, SourceShutdown};

fn assert_original(report: &Report, source: &CollectionDescription) {
    let read =
        culprit_mssql::facts::scan::saved_section(&report.snapshot, LabelledSection::TempdbMetadataMemory).unwrap();
    assert!(read.is_valid() && read.read_complete);
    assert_eq!(&read.description, source);
    assert_eq!(read.captured_references().unwrap().len(), read.observations.len());
    let context = read.context().unwrap();
    assert!(matches!(&context.target, CollectionTarget::Shared(owner) if owner.kind==SharedResourceKind::Instance));
    assert!(matches!(&context.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }));
    let view = report.sections.section("tempdb_metadata_memory").unwrap();
    assert_eq!(view.value("observed_from").unwrap().shown(), context.observed_from);
    let rows = source.observation.snapshot().unwrap().sources[0].records;
    assert_eq!(view.value("source_rows"), Some(&culprit_model::Counter::new(rows.into()).into()));
    assert_eq!(view.header.observed_rows, Some(rows));
    assert_eq!(view.value("feature_observed_at").unwrap().shown(), "2020-01-01T12:00:00.2Z");
    assert_ne!(context.observed_from, report.snapshot.taken_at);
    let retained = report.evidence.as_ref().unwrap().collected.as_deref().unwrap();
    assert_eq!(culprit_mssql::facts::scan::saved_section(retained, LabelledSection::TempdbMetadataMemory), Some(read));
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
        let original =
            captured.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::TempdbMetadataMemory)).await;
        let LocalCapturedAnalysis::Snapshot(view) = original.analysis() else { panic!("expected metadata report") };
        let culprit_workspace::LocalSnapshotReport::Engine(view) = view.report() else { panic!("metadata report") };
        let expected = crate::capture_fixtures::own_reports::labels(view).clone();
        let report = attach(
            &workspace,
            "shop",
            mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::TempdbMetadataMemory),
            original,
        )
        .await
        .unwrap();
        assert_original(&report, &source);
        assert!(report.snapshot.identity.is_none());
        assert_eq!(report.sections.section("tempdb_metadata_memory").unwrap().body, expected.body);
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
    let original =
        captured.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::TempdbMetadataMemory)).await;
    assert_mssql_capture_cannot_move(
        &workspace,
        mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::TempdbMetadataMemory),
        original,
    )
    .await;
    let (source, rows) = crate::capture_fixtures::performance_counters::performance_counter_evidence(
        crate::capture_fixtures::performance_counters::PerformanceCounterCase::Exact,
    );
    let wrong = captured.next(source, rows).await;
    let original = wrong.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::PerformanceCounters)).await;
    assert_eq!(
        attach(
            &workspace,
            "shop",
            mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::TempdbMetadataMemory),
            original
        )
        .await
        .unwrap_err()
        .detail,
        Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::InvalidContract))
    );
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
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
                    &CancellationToken::new(),
                )
                .await
                .unwrap()
                .into_operational_read()
                .unwrap()
                .into_read();
            culprit_mssql::facts::scan::set_saved_section(
                &mut batch.requested,
                LabelledSection::TempdbMetadataMemory,
                Some(Box::new(read)),
            )
            .unwrap();
        }
        let (_home, workspace, state) =
            captured.workspace(batch, if conflict { SourceShutdown::Quiescent } else { SourceShutdown::Unconfirmed });
        let original =
            captured.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::TempdbMetadataMemory)).await;
        let error = attach(
            &workspace,
            "shop",
            mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::TempdbMetadataMemory),
            original,
        )
        .await
        .unwrap_err();
        if conflict {
            assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Conflict)));
        } else {
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        }
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert!(state.analyzed.lock().unwrap().is_empty());
        assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
    }
}

#[tokio::test]
async fn a_shared_scan_keeps_the_captured_read_and_what_it_says() {
    let (source, rows) = tempdb_metadata_memory_evidence(TempdbMetadataMemoryCase::Reserved);
    let captured = Captured::from_source("shop", source, rows).await;
    let (_home, workspace, _) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
    let original =
        captured.read(mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::TempdbMetadataMemory)).await;
    let report = attach(
        &workspace,
        "shop",
        mssql_attachment(culprit_mssql::own_reports::MssqlReportKind::TempdbMetadataMemory),
        original,
    )
    .await
    .unwrap();
    let shared = shared_replay(&workspace, &report);
    let section = |report: &Report| serde_json::to_value(report.sections.section("tempdb_metadata_memory")).unwrap();
    assert!(section(&report).is_object());
    assert_eq!(section(&shared), section(&report));
    let read = |report: &Report| {
        culprit_mssql::facts::scan::saved_section(&report.snapshot, LabelledSection::TempdbMetadataMemory).cloned()
    };
    assert_eq!(read(&shared), read(&report));
}
