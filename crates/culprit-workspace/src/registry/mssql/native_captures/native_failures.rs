//! Exercise the installed SQL Server snapshot and canonical collector writer on the same owned event fixture.

use culprit_mssql::native_failures::extended_events::MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE;

use culprit_mssql_portable::plan::MssqlExtendedEventKind;

use super::{InstalledSource, MssqlBinding};
use crate::collector::capture;
use culprit_admission::SourceGate;
use culprit_core::{ProviderReads, TelemetryProvider, telemetry::*};
use culprit_model::identity::{SharedResourceIdentity, SharedResourceKind};
use culprit_model::{coverage::SourceState, snapshot_options::SnapshotOptions};
use culprit_mssql::read_sources::native_failures::NATIVE_FAILURES;
use culprit_mssql_provider::native_test_support::{receipt_directory, run_system_health_fixture, save_cost_receipt};
use culprit_protocol::{CollectionBudget, CollectionStatus, CollectionSubject, SourceShutdown};
use culprit_read::cancellation::CollectionCancellation;
use serde_json::json;

#[tokio::test]
#[ignore = "requires nonce-owned loopback SQL Server and private native receipts; non-flushing system_health read only"]
async fn owned_system_health_native_failures_roundtrip_scan_and_outbox_without_target_flushing() {
    // 1. Relative configured filename on stock system_health is refused cleanly without target-data fallback.
    run_system_health_fixture("native-failures-relative-path", false, |fixture| {
        Box::pin(async move {
            let db_provider = MssqlBinding(fixture.provider());
            let roster = culprit_portable_roster::builtin_roster();
            let scan = db_provider
                .acquire(
                    "native-failures-relative",
                    &SnapshotOptions { collect_native_failures: true, ..Default::default() },
                )
                .await
                .and_then(|input| input.compose(db_provider.engine(), &roster))?;
            assert!(culprit_core::facts::mssql::extended_events(&scan).is_none());
            let outcome = scan.sources.iter().find(|entry| entry.source == NATIVE_FAILURES.id).unwrap();
            assert_eq!(outcome.state, SourceState::Unavailable);
            assert_eq!(db_provider.0.source_shutdown(), SourceShutdown::Quiescent);
            Ok(())
        })
    })
    .await
    .unwrap();

    // 2. Owned absolute system_health .xel file with a real planted deadlock decodes identically across scan and collector.
    run_system_health_fixture("native-failures-system-health", true, |fixture| {
        Box::pin(async move {
            let db_provider = MssqlBinding(fixture.provider());
            let roster = culprit_portable_roster::builtin_roster();
            let discovered = db_provider
                .telemetry_resources(&culprit_core::telemetry::ResourceDiscoveryRequest {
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
                culprit_core::facts::mssql::extended_events(&scan).expect("system_health native failures snapshot");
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
            let collector = MssqlBinding(fixture.provider());
            let factory = InstalledSource { provider: &collector, diagnostic: None };
            let cancellation = CollectionCancellation::default();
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
