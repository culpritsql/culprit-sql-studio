//! Qualify replication recipe selection, receipts, native roles and sealed archives through the installed binding.

use super::OwnedCaptures;
use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::CaptureIdentity;
use culprit_model::{coverage::SourceState, error::Result};
use culprit_mssql::replication::{ReplicationFrame, samples::AVAILABILITY_STATE_SOURCE};
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_provider::{
    MssqlProvider,
    native_test_support::{MeasurementReceipt, ReplicationQualificationHost, run_replication_qualification},
};
use culprit_protocol::{CollectionBudget, CollectionStatus, CollectionSubject, NativeReadContext, SourceShutdown};
use culprit_read::cancellation::CollectionCancellation;
use serde_json::{Value, json};

fn selected_recipe() -> RecipeDescriptor {
    let recipe = super::super::recipes::declarations()
        .into_iter()
        .find(|recipe| recipe.id == "mssql.replication")
        .expect("selected installed replication recipe");
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
    let installed = crate::registry::registration(culprit_portable_roster::engine_ids::MSSQL)
        .expect("installed SQL Server registration")
        .telemetry_recipes()
        .to_vec()
        .into_iter()
        .find(|candidate| candidate.id == "mssql.replication")
        .expect("registered replication recipe");
    assert_eq!(installed, recipe);
    recipe
}

struct WorkspaceReplicationHost;

#[async_trait::async_trait(?Send)]
impl ReplicationQualificationHost for WorkspaceReplicationHost {
    type Bound = FrozenObservation;

    fn recipe(&self) -> Value {
        json!(selected_recipe())
    }

    fn read_work(work: SourceReadMetrics) -> MeasurementReceipt {
        let bound = culprit_core::telemetry::ReadWorkMetrics::from(work);
        MeasurementReceipt { valid: bound.is_valid(), metrics: json!(bound) }
    }

    fn bind_frame(&self, frame: ReplicationFrame) -> Result<Self::Bound> {
        culprit_core::facts::mssql::bind_replication_frame(frame)
    }

    fn receipt_fields(&self, bound: &Self::Bound) -> (Value, Value, usize) {
        (json!(&bound.description), json!(&bound.records), bound.records.len())
    }

    fn assert_complete(
        &self,
        bound: &Self::Bound,
        scope: &NativeReadContext,
        database: &str,
        budget: &CollectionBudget,
        accounting: &Value,
    ) {
        let roster = culprit_portable_roster::builtin_roster();
        let source = &bound.description;
        let header = source.observation.snapshot().expect("native replication snapshot");
        assert_eq!(source.target, scope.target);
        assert_eq!(source.partition, scope.partition);
        assert!(scope.has_qualified_local_owner() && source.partition_is_consistent());
        assert_eq!(source.target.database().unwrap().database, database);
        assert_eq!(header.dataset, SnapshotDataset::Replication);
        assert!(header.is_valid());
        assert_eq!(header.records as usize, bound.records.len());
        assert!(header.records <= budget.max_snapshot_rows);
        assert_eq!(header.sources.len(), 1, "a boxed fixture cannot qualify MI or Azure Geo families");
        assert_eq!(header.sources[0].source, AVAILABILITY_STATE_SOURCE);
        assert_eq!(header.sources[0].records, header.records);
        if bound.records.is_empty() {
            assert_eq!(header.sources[0].state, SourceState::Empty);
            assert!(header.sources[0].complete_scope, "known native absence differs from an unavailable interface");
        }
        let capture = CaptureIdentity { observation_id: "owned-replication-cost".into(), revision: None };
        for record in &bound.records {
            let exported = ExportedRecord::new_in(
                source,
                &capture,
                record.clone(),
                roster.require(&source.target.engine()).unwrap(),
            )
            .unwrap();
            assert!(exported.record_id.is_some());
            let TelemetryRecord::Replication(row) = &exported.record else { panic!("replication row") };
            assert!(
                matches!(
                    &row.fact,
                    ReplicationFact::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::AvailabilityGroup(_)
                    ))
                ) && row.is_valid()
            );
        }
        let metrics: ReadWorkMetrics = serde_json::from_value(accounting["source_read_metrics"].clone()).unwrap();
        assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
        assert_eq!(metrics.active_tasks, 0);
        assert!(metrics.templates.iter().all(|phase| phase.failures == 0));
    }

    fn assert_populated_topology(&self, bound: &Self::Bound, role: &str, group: &str, rows: usize) {
        let primary = role == "primary";
        assert_eq!(bound.records.len(), rows);
        let header = bound.description.observation.snapshot().expect("native AG snapshot");
        let [coverage] = header.sources.as_slice() else { panic!("one native AG source") };
        assert_eq!(
            coverage.complete_scope, primary,
            "secondary visibility cannot establish complete partner inventory"
        );
        assert_eq!(coverage.state, if primary { SourceState::Collected } else { SourceState::Partial });
        assert_eq!(coverage.error_code, None);
        assert_eq!(coverage.stopped, None);
        let mut local = 0;
        for record in &bound.records {
            let TelemetryRecord::Replication(point) = record else { panic!("replication fact") };
            let ReplicationFact::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::AvailabilityGroup(sample),
            )) = &point.fact
            else {
                panic!("native AG fact")
            };
            assert_eq!(sample.group.as_ref().and_then(|group| group.name.as_deref()), Some(group));
            if sample.is_local == Some(true) {
                local += 1;
                assert_eq!(sample.progress.is_primary, Some(primary));
            }
        }
        assert_eq!(local, 1, "one independently identified local member in each native observation");
    }

    fn verify_recipe_admission(&self) {
        assert_eq!(selected_recipe().admission, RecipeAdmission::Unqualified);
    }

    async fn verify_archive(
        &self,
        provider: MssqlProvider,
        expected_topology: Option<(&str, &str, usize)>,
    ) -> Result<()> {
        let mut captures = OwnedCaptures::new(provider)?;
        let captured = captures
            .capture(
                CollectionSelection::plain_snapshot(SnapshotDataset::Replication),
                &CollectionCancellation::default(),
            )
            .await?;
        assert_eq!(captured.manifest.status, CollectionStatus::Complete);
        let source = captured.source()?;
        assert!(source.partition_is_consistent());
        let context = source.snapshot_read_context()?;
        assert!(context.has_qualified_local_owner());
        // Boxed AG replication publishes a plain snapshot (MssqlReplicationScope is Hyperscale topology only),
        // so snapshot_read_context() never invents database_writable; the driver scope check covers it directly.
        assert_eq!(context.database_writable, None);
        let header = source.observation.snapshot().expect("archived replication snapshot");
        assert_eq!(header.dataset, SnapshotDataset::Replication);
        assert!(header.is_valid());
        let observations = captured
            .records
            .iter()
            .map(|row| match &row.record {
                TelemetryRecord::Replication(point) => point.clone(),
                _ => panic!("replication fact"),
            })
            .collect::<Vec<_>>();
        let snapshot = ReplicationSnapshot::from_source(source, observations)?;
        assert!(snapshot.is_valid());
        let [coverage] = header.sources.as_slice() else { panic!("one boxed replication source") };
        assert_eq!(coverage.source, AVAILABILITY_STATE_SOURCE);
        assert_eq!(header.records as usize, captured.records.len());
        match expected_topology {
            None => {
                assert!(captured.records.is_empty());
                assert_eq!(coverage.state, SourceState::Empty);
                assert!(coverage.complete_scope);
            }
            Some((role, group, rows)) => {
                let primary = role == "primary";
                assert_eq!(captured.records.len(), rows);
                assert_eq!(coverage.complete_scope, primary);
                assert_eq!(coverage.state, if primary { SourceState::Collected } else { SourceState::Partial });
                let mut local = 0;
                for row in &captured.records {
                    let TelemetryRecord::Replication(point) = &row.record else { panic!("replication fact") };
                    let ReplicationFact::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::AvailabilityGroup(sample),
                    )) = &point.fact
                    else {
                        panic!("native AG fact")
                    };
                    assert_eq!(sample.group.as_ref().and_then(|group| group.name.as_deref()), Some(group));
                    if sample.is_local == Some(true) {
                        local += 1;
                        assert_eq!(sample.progress.is_primary, Some(primary));
                    }
                }
                assert_eq!(local, 1, "one independently identified local member in archived capture");
            }
        }
        captures.verify_retained(&captured).await?;
        assert_eq!(captures.provider.0.source_shutdown(), SourceShutdown::Quiescent);
        Ok(())
    }
}

#[tokio::test]
#[ignore = "requires a nonce-owned loopback smoke database and private native-cost receipt directory"]
async fn owned_replication_profile_measures_the_actual_reader_scope_limits_and_settlement() {
    run_replication_qualification(&WorkspaceReplicationHost).await;
}

#[test]
fn installed_replication_recipe_matches_driver_bounds_and_remains_unqualified() {
    let recipe = selected_recipe();
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Replication),
        budget: CollectionBudget::default(),
    };
    assert!(recipe.accepts(&request));
    assert_eq!(recipe.admission, RecipeAdmission::Unqualified);
    assert_eq!(recipe.budget, culprit_mssql_provider::capture_budgets::replication(&CollectionBudget::upper_limits()));
}
