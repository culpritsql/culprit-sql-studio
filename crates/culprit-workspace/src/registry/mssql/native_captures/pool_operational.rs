//! Reopen sealed SQL Server pool state over the native-shaped script. The fixture establishes no native cost qualification.

use super::scripted;
use crate::collector::outbox::{CompletedCaptureBudget, Outbox};
use crate::{TelemetryProvider, TelemetryRequest};
use culprit_core::analysis::memory_clerks::captured_coverage;
use culprit_core::telemetry::*;
use culprit_model::coverage::SourceState;
use culprit_model::error_detail::{CollectionStop, OutboxProblem};
use culprit_mssql_provider::native_test_support::pool_operational_fixture;
use culprit_protocol::{CollectionStatus, SourceShutdown};
use tokio_util::sync::CancellationToken;

const SAVED_ID: &str = "pool-anchor";
const PRIVATE_PHYSICAL_ID: &str = "22222222-2222-2222-2222-222222222222";

async fn capture_source(total: u32, shutdown: SourceShutdown) -> (tempfile::TempDir, Outbox, CollectionManifest) {
    let (subject, budget, native) = pool_operational_fixture(total, shutdown).unwrap();
    let request = CollectionRequest {
        subject,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget,
    };
    let source = super::MssqlBinding(native).telemetry_source(TelemetryRequest::Ordinary(&request)).unwrap();
    let (directory, outbox, manifest, _) = scripted::capture(SAVED_ID, request, source).await;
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
    let clerks = culprit_core::analysis::memory_clerks::explain_captured(&original).unwrap();
    assert_eq!(clerks.entries.len(), 1);
    let mut foreign_coverage = captured_coverage(&original).unwrap().clone();
    foreign_coverage.complete_scope = !foreign_coverage.complete_scope;
    let clerk_rows =
        original.observations.iter().filter(|row| row.source == foreign_coverage.source).collect::<Vec<_>>();
    assert!(
        culprit_core::analysis::memory_clerks::explain_source(
            &original.description,
            &foreign_coverage,
            &clerk_rows,
            true
        )
        .is_err()
    );
    let mut scan = empty_scan();
    culprit_core::facts::mssql::set_memory_clerks(&mut scan, Some(Box::new(original.clone()))).unwrap();
    let scan_report = culprit_core::analysis::memory_clerks::explain_snapshot(&scan).unwrap().unwrap();
    assert_eq!(scan_report.entries.len(), clerks.entries.len());
    let coverage = original.source_coverage(culprit_core::source_id::PERFORMANCE_COUNTERS).unwrap();
    let rows = original.observations.iter().filter(|row| row.source == coverage.source).collect::<Vec<_>>();
    let counters = culprit_core::analysis::performance_counters::explain_source_in(
        &original.description,
        coverage,
        &rows,
        true,
        culprit_model::engine_access::EngineAccess::admitted(
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap(),
        ),
    )
    .unwrap();
    assert_eq!(
        counters.population,
        culprit_mssql_portable::reports::performance::PerformanceCounterPopulation::SharedPool
    );
    assert!(!counters.entries.is_empty());
    let schedulers = culprit_core::analysis::instance_resources::explain_captured(&original).unwrap();
    assert_eq!(schedulers.schedulers.unwrap().entries.len(), 1);
    let storage = culprit_core::analysis::storage::explain_captured(&original).unwrap();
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
    assert!(culprit_core::facts::mssql::memory_clerks(&public).is_none());
    assert!(!serde_json::to_string(&public).unwrap().contains(PRIVATE_PHYSICAL_ID));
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
    assert!(culprit_core::analysis::memory_clerks::explain_captured(&tampered).is_err());
    assert!(culprit_core::analysis::storage::explain_captured(&tampered).is_err());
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
        suspect_pages: None,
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
        plan_cache: None,
        tuning: None,
        deadlocks: None,
        cloud_deadlock_total: None,
        constraints: vec![],
        histograms: None,
        escalations_before: None,
        compilations_before: None,
        contention_before: None,
        evictions_before: None,
        sizes_before: None,
        sources: vec![],
        identity: None,
        redaction_stamps: None,
    }
}
