//! Exercise the installed SQL Server snapshot and canonical collector writer on the same owned event fixture.

use culprit_mssql::native_failures::extended_events::MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE;

use culprit_mssql_portable::plan::MssqlExtendedEventKind;

use super::{InstalledSource, MssqlBinding};
use crate::mssql::telemetry::*;
use crate::{ScanSource, TelemetryProvider};
use culprit_admission::SourceGate;
use culprit_model::identity::{SharedResourceIdentity, SharedResourceKind};
use culprit_model::{coverage::SourceState, snapshot_options::SnapshotOptions};
use culprit_mssql::read_sources::native_failures::NATIVE_FAILURES;
use culprit_mssql_provider::native_test_support::{
    EventFile, receipt_directory, run_system_health_fixture, save_cost_receipt,
};
use culprit_native_collector::collector::capture;
use culprit_protocol::{CollectionBudget, CollectionStatus, CollectionSubject, SourceShutdown};
use serde_json::json;
use tokio_util::sync::CancellationToken;

#[tokio::test]
#[ignore = "requires nonce-owned loopback SQL Server and private native receipts; non-flushing system_health read only"]
async fn owned_system_health_native_failures_roundtrip_scan_and_outbox_without_target_flushing() {
    // 1. A server that nobody configured has only a file name here. Its files are found, and what SQL Server still
    // holds in memory stays there.
    run_system_health_fixture("native-failures-file-name", EventFile::Name, |fixture| {
        Box::pin(async move {
            let db_provider = MssqlBinding::bind(fixture.provider());
            let roster = culprit_portable_roster::builtin_roster();
            fixture.deadlock_in_memory().await?;
            let written = fixture.written_buffers().await?;
            assert_eq!(written, 0, "the second graph must still be buffered before the scan");
            let scan = db_provider
                .acquire(
                    "native-failures-file-name",
                    &SnapshotOptions { collect_native_failures: true, ..Default::default() },
                )
                .await
                .and_then(|input| input.compose(db_provider.engine(), &roster))?;
            let outcome = scan.sources.iter().find(|entry| entry.source == NATIVE_FAILURES.id).unwrap();
            let failures = culprit_mssql::facts::scan::extended_events(&scan).unwrap_or_else(|| panic!("{outcome:?}"));
            let deadlocks = failures
                .observations
                .iter()
                .filter(|event| matches!(event.kind, MssqlExtendedEventKind::DeadlockReport { graphs } if graphs >= 1));
            assert_eq!(fixture.written_buffers().await?, written, "SQL Server wrote buffers during the scan");
            assert_eq!(deadlocks.count(), 1, "the deadlock in the file, without the one in memory");
            assert_eq!(outcome.state, SourceState::Partial, "the session of a stock server filters its errors");
            let only_filtered = culprit_model::t!("collection.partial.filtered_log", source = NATIVE_FAILURES.id);
            assert_eq!(outcome.reason_text(), Some(only_filtered.as_str()), "no file was left out");
            assert_eq!(db_provider.0.source_shutdown(), SourceShutdown::Quiescent);
            Ok(())
        })
    })
    .await
    .unwrap();

    // 2. A relative path with a folder is refused without a fallback to the data of the target.
    run_system_health_fixture("native-failures-relative-path", EventFile::InFolder, |fixture| {
        Box::pin(async move {
            let db_provider = MssqlBinding::bind(fixture.provider());
            let roster = culprit_portable_roster::builtin_roster();
            let scan = db_provider
                .acquire(
                    "native-failures-relative",
                    &SnapshotOptions { collect_native_failures: true, ..Default::default() },
                )
                .await
                .and_then(|input| input.compose(db_provider.engine(), &roster))?;
            assert!(culprit_mssql::facts::scan::extended_events(&scan).is_none());
            let outcome = scan.sources.iter().find(|entry| entry.source == NATIVE_FAILURES.id).unwrap();
            assert_eq!(outcome.state, SourceState::Unavailable);
            assert_eq!(db_provider.0.source_shutdown(), SourceShutdown::Quiescent);
            Ok(())
        })
    })
    .await
    .unwrap();

    // 3. Owned absolute system_health .xel file with a real planted deadlock decodes identically across scan and collector.
    run_system_health_fixture("native-failures-system-health", EventFile::Absolute, |fixture| {
        Box::pin(async move {
            let db_provider = MssqlBinding::bind(fixture.provider());
            let roster = culprit_portable_roster::builtin_roster();
            let discovered = db_provider
                .telemetry_resources(&culprit_protocol::ResourceDiscoveryRequest {
                    kind: SharedResourceKind::Instance,
                    budget: CollectionBudget::default(),
                })
                .await?;
            assert_eq!(discovered.len(), 1);
            let instance: SharedResourceIdentity = discovered[0].identity.clone();
            assert!(
                discovered[0]
                    .collections
                    .contains(&culprit_core::telemetry::TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures))
            );

            let scan = db_provider
                .acquire(
                    "native-failures-fixture",
                    &SnapshotOptions { collect_native_failures: true, ..Default::default() },
                )
                .await
                .and_then(|input| input.compose(db_provider.engine(), &roster))?;
            let scan_failures =
                culprit_mssql::facts::scan::extended_events(&scan).expect("system_health native failures snapshot");
            assert_eq!(scan_failures.resource.as_ref(), Some(&instance));
            assert!(
                scan_failures.observations.iter().any(|event| {
                    matches!(event.kind, MssqlExtendedEventKind::DeadlockReport { graphs } if graphs >= 1)
                }),
                "real planted deadlock must decode from SQL Server 2022 system_health .xel file"
            );
            let outcome = scan.sources.iter().find(|entry| entry.source == NATIVE_FAILURES.id).unwrap();
            assert_eq!(
                outcome.state,
                SourceState::Partial,
                "default system_health predicates error_reported and must stay Partial rather than complete history"
            );

            let dir = tempfile::tempdir().unwrap();
            let request = CollectionRequest {
                subject: CollectionSubject::Shared { resource: instance },
                selection: CollectionSelection::plain_snapshot(SnapshotDataset::NativeFailures),
                budget: CollectionBudget::default(),
            };
            let collector = MssqlBinding::bind(fixture.provider());
            let factory = InstalledSource { provider: &collector, diagnostic: None };
            let cancellation = CancellationToken::new();
            let gate = SourceGate::default();
            let manifest =
                capture::collect_once(&gate, &factory, request, &dir.path().join("capture"), &cancellation).await?;
            assert_eq!(manifest.status, CollectionStatus::Complete);
            assert!(manifest.directory_synced);
            let description = manifest.description.as_ref().expect("completed source description");
            assert!(description.observation.snapshot().expect("snapshot description").records > 0);
            assert_eq!(description.source, MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE);
            assert_eq!(
                culprit_core::telemetry::diagnostic_original_input_qualification(Some(description)),
                culprit_core::telemetry::DiagnosticInputQualification::Qualified {
                    source: culprit_core::telemetry::DiagnosticSourceKind::NativeFailures,
                }
            );
            assert_eq!(db_provider.0.source_shutdown(), SourceShutdown::Quiescent);
            assert_eq!(collector.0.source_shutdown(), SourceShutdown::Quiescent);

            let receipt_dir = receipt_directory();
            save_cost_receipt(
                &receipt_dir,
                "system-health-native-failures",
                &json!({
                    "completed": true,
                    "source": MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE,
                    "scan_records": scan_failures.observations.len(),
                    "scan_state": outcome.state,
                    "capture_queries": manifest.source_queries,
                    "target_flushing_used": false,
                    "production_admission": "unqualified",
                }),
            )?;
            Ok(())
        })
    })
    .await
    .unwrap();
}
