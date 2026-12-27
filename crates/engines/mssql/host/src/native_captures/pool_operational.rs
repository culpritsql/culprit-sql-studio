//! Reopen sealed SQL Server pool state over the native-shaped script. The fixture establishes no native cost qualification.

use crate::outbox_capture;
use culprit_core::telemetry::*;
use culprit_model::coverage::SourceState;
use culprit_model::error_detail::{CollectionStop, OutboxProblem};
use culprit_mssql::own_reports::{MssqlReport, MssqlReportKind, labels::explain_carried};
use culprit_mssql_portable::capture::LabelledSection;
use culprit_mssql_provider::native_test_support::pool_operational_fixture;
use culprit_native_collector::collector::outbox::{CompletedCaptureBudget, Outbox};
use culprit_protocol::{CollectionStatus, SourceShutdown};
use culprit_provider_contract::{TelemetryProvider, TelemetryRequest};
use tokio_util::sync::CancellationToken;

const SAVED_ID: &str = "pool-anchor";

async fn capture_source(total: u32, shutdown: SourceShutdown) -> (tempfile::TempDir, Outbox, CollectionManifest) {
    let (subject, budget, native) = pool_operational_fixture(total, shutdown).unwrap();
    let request = CollectionRequest {
        subject,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget,
    };
    let source = super::MssqlBinding(native).telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    let (directory, outbox, manifest, _) = outbox_capture::capture(SAVED_ID, request, source).await;
    (directory, outbox, manifest)
}

#[tokio::test]
async fn one_pool_original_reopens_to_eof_and_feeds_existing_scan_views_without_native_recollection() {
    let roster = culprit_portable_roster::builtin_roster();
    let (_directory, outbox, manifest) = capture_source(22, SourceShutdown::Quiescent).await;
    assert_eq!(manifest.status, CollectionStatus::Complete);
    assert_eq!(manifest.source_queries, 21);
    let attempt = outbox.attempt_receipt(&manifest.capture, None).await.unwrap();
    let captured = outbox
        .delivery()
        .completed_snapshot_for_connection(
            SAVED_ID,
            &attempt,
            SnapshotDataset::Operational,
            CompletedCaptureBudget::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    let original = captured.into_operational_read().unwrap().into_read();
    assert!(original.is_valid() && original.read_complete);
    assert!(original.captured_references().unwrap().len() == original.observations.len());
    let memory_clerks = culprit_core::EngineReportKind::Mssql(MssqlReportKind::MemoryClerks);
    let report = culprit_core::retained_synthesis::operational_reports::explain_rows(
        memory_clerks,
        &original.description,
        &original.observations,
        true,
    )
    .unwrap();
    let culprit_core::EngineReport::Mssql(report) = report else { panic!("the clerks of this capture") };
    let (_, clerks) = report.labels().unwrap();
    assert_eq!(clerks.body.entries.len(), 1);
    let mut scan = empty_scan();
    culprit_mssql::facts::scan::set_saved_section(
        &mut scan,
        LabelledSection::MemoryClerks,
        Some(Box::new(original.clone())),
    )
    .unwrap();
    let scan_report = explain_carried(&scan, LabelledSection::MemoryClerks).unwrap().unwrap();
    assert_eq!(scan_report.body.entries.len(), clerks.body.entries.len());
    let report = culprit_core::retained_synthesis::operational_reports::explain_rows(
        culprit_core::EngineReportKind::Mssql(MssqlReportKind::PerformanceCounters),
        &original.description,
        &original.observations,
        true,
    )
    .unwrap();
    let culprit_core::EngineReport::Mssql(MssqlReport::PerformanceCounters(reports)) = report else {
        panic!("the counters of this capture")
    };
    let [counters] = reports.as_slice() else { panic!("one capture is one report") };
    assert_eq!(
        counters.population,
        culprit_mssql_portable::reports::performance::PerformanceCounterPopulation::SharedPool
    );
    assert!(!counters.entries.is_empty());
    let report = culprit_core::retained_synthesis::operational_reports::explain_rows(
        culprit_core::EngineReportKind::Mssql(MssqlReportKind::InstanceResources),
        &original.description,
        &original.observations,
        true,
    )
    .unwrap();
    let culprit_core::EngineReport::Mssql(MssqlReport::InstanceResources(instance)) = report else {
        panic!("the pool's part of its instance")
    };
    assert_eq!(instance.schedulers.unwrap().entries.len(), 1);
    let report = culprit_core::retained_synthesis::operational_reports::explain_rows(
        culprit_core::EngineReportKind::Mssql(MssqlReportKind::Storage),
        &original.description,
        &original.observations,
        true,
    )
    .unwrap();
    let culprit_core::EngineReport::Mssql(MssqlReport::Storage(storage)) = report else {
        panic!("the space of the pool")
    };
    assert_eq!(storage.target, original.description.target);
    assert_eq!(storage.native_rows, 1);
    assert_eq!(storage.observed_rows, 1);
    assert_eq!(storage.source_state, SourceState::Collected);
    assert_eq!(storage.entries.len(), 1);
    assert!(storage.entries[0].fields.iter().any(|field| field.key == "user_bytes" && field.value.is_some()));
    assert!(storage.entries[0].fields.iter().any(|field| field.key == "internal_bytes" && field.value.is_some()));
    assert!(storage.entries[0].fields.iter().any(|field| field.key == "version_bytes" && field.value.is_some()));
    let public =
        culprit_core::redact::redact_snapshot_in(&culprit_core::ResolvedSnapshot::resolve(&scan, &roster).unwrap())
            .unwrap();
    assert_eq!(
        culprit_mssql::facts::scan::saved_section(&public, LabelledSection::MemoryClerks),
        culprit_mssql::facts::scan::saved_section(&scan, LabelledSection::MemoryClerks)
    );
    let mut tampered = original.clone();
    let SourceObservation::Snapshot {
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::MssqlPoolCurrentScope {
                authority,
                ..
            })),
        ..
    } = &mut tampered.description.observation
    else {
        panic!()
    };
    authority.native.as_mut().unwrap().after = "f".repeat(64);
    assert!(!tampered.is_valid());
    let keep = |read: &CapturedOperationalRead| {
        let owner = roster.require(&culprit_mssql::ID).unwrap();
        let access = culprit_model::engine_access::EngineAccess::admitted(owner);
        culprit_core::retained_synthesis::operational_reports::keep_original(memory_clerks, read, access).map(drop)
    };
    assert!(keep(&original).is_ok());
    assert!(keep(&tampered).is_err());
}

#[tokio::test]
async fn caller_twenty_or_twenty_one_never_commits_a_complete_pool_original_without_all_final_native_checks() {
    for total in [20, 21] {
        let (_directory, outbox, manifest) = capture_source(total, SourceShutdown::Quiescent).await;
        assert_eq!(manifest.status, CollectionStatus::Incomplete(CollectionStop::QueryLimit));
        assert_eq!(manifest.source_queries, total - 1);
        let attempt = outbox.attempt_receipt(&manifest.capture, None).await.unwrap();
        assert!(
            outbox
                .delivery()
                .completed_snapshot_for_connection(
                    SAVED_ID,
                    &attempt,
                    SnapshotDataset::Operational,
                    CompletedCaptureBudget::default(),
                    &CancellationToken::new(),
                )
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn unconfirmed_native_shutdown_keeps_failed_bytes_sealed_and_never_publishes_a_pool_original() {
    let (_directory, outbox, manifest) = capture_source(22, SourceShutdown::Unconfirmed).await;
    assert_eq!(manifest.status, CollectionStatus::Incomplete(CollectionStop::CancellationUnconfirmed));
    let attempt = outbox.attempt_receipt(&manifest.capture, None).await.unwrap();
    assert!(attempt.manifest_sha256.is_some());
    let error = outbox
        .delivery()
        .completed_snapshot_for_connection(
            SAVED_ID,
            &attempt,
            SnapshotDataset::Operational,
            CompletedCaptureBudget::default(),
            &CancellationToken::new(),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Outbox(OutboxProblem::SourceUnconfirmed)));
}

fn empty_scan() -> culprit_core::SnapshotDraft {
    use culprit_core::{SNAPSHOT_FORMAT, SnapshotDraft as Snapshot};
    use culprit_model::{Environment, ServerInfo};
    Snapshot {
        observations: Vec::new(),
        format: SNAPSHOT_FORMAT,
        id: "scripted-current-scan".into(),
        connection: SAVED_ID.into(),
        environment: Environment::Local,
        taken_at: "2020-01-01T07:00:00Z".into(),
        duration_ms: 0.0,
        server: ServerInfo {
            engine: culprit_portable_roster::engine_ids::MSSQL,
            product: "scripted".into(),
            version: "16".into(),
            edition: None,
            cloud: None,
            platform: None,
            database: "independent-current-database".into(),
            database_size_bytes: None,
            started_at: None,
            read_only_session: false,
            capabilities: vec![],
            missing: vec![],
        },
        runtime_populations: None,
        workload: None,
        tables: vec![],
        indexes: vec![],
        columns: vec![],
        foreign_keys: vec![],
        missing_indexes: vec![],
        statistics: vec![],
        waits: vec![],
        resources: vec![],
        settings: vec![],
        notes: vec![],
        pressure: None,
        options: None,
        query_families: vec![],
        native: None,
        deadlocks: None,
        constraints: vec![],
        histograms: None,
        evictions_before: None,
        sizes_before: None,
        sources: vec![],
        closed: vec![],
        identity: None,
    }
}
