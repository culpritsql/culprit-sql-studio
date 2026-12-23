//! Source scope, native sample admission and publication of diagnostic evidence.

use super::Mssql;
use crate::engines::{
    NativeDiagnosticInputs, NativeOperationalPublication, NativeSamples, NativeSourceScope, QualifiedDiagnosticInput,
};
use crate::telemetry::DiagnosticSourceKind;
use culprit_mssql::dataset::IncidentFamily;

impl From<IncidentFamily> for DiagnosticSourceKind {
    fn from(family: IncidentFamily) -> Self {
        match family {
            IncidentFamily::WorkerQueues => DiagnosticSourceKind::WorkerQueues,
            IncidentFamily::Cleanup => DiagnosticSourceKind::Cleanup,
            IncidentFamily::MemoryFailures => DiagnosticSourceKind::MemoryFailures,
            IncidentFamily::TaskSpace => DiagnosticSourceKind::TaskSpace,
        }
    }
}

fn resource_scope(
    family: IncidentFamily,
    target: &culprit_protocol::CollectionTarget,
    partition: &culprit_protocol::SourcePartition,
) -> QualifiedDiagnosticInput {
    Ok((family.into(), family.qualify(target, partition)?))
}

impl NativeDiagnosticInputs for Mssql {
    fn snapshot(&self, source: &crate::telemetry::CollectionDescription) -> Option<QualifiedDiagnosticInput> {
        let dataset = source.observation.snapshot()?.dataset.try_map_native(crate::telemetry::NativeDataset::mssql)?;
        let family = IncidentFamily::for_dataset(dataset, &source.target.engine())?;
        Some(resource_scope(family, &source.target, &source.partition))
    }

    fn query_history_owner(
        &self,
        name: &str,
        target: &culprit_protocol::CollectionTarget,
        partition: &culprit_protocol::SourcePartition,
        owner: Option<&culprit_protocol::NativeReadContext>,
    ) -> std::result::Result<(), culprit_protocol::DiagnosticInputIneligibility> {
        culprit_mssql::query_store::identity::qualify_query_history_owner(name, target, partition, owner)
    }

    fn replay(
        &self,
        condition: &crate::telemetry::DiagnosticOriginalCondition,
        scope: &crate::telemetry::DiagnosticScope,
    ) -> QualifiedDiagnosticInput {
        use culprit_mssql::diagnostic_signal::original::MssqlOriginalCondition;
        use culprit_protocol::DiagnosticInputIneligibility::UnsupportedSource;

        let crate::telemetry::DiagnosticOriginalCondition::Mssql(native) = condition else {
            return Err(UnsupportedSource);
        };
        let target = &scope.target;
        let partition = &scope.partition;
        if matches!(native, MssqlOriginalCondition::QueryHistory { .. }) {
            culprit_mssql::query_store::identity::qualify_query_history_namespace(&scope.source, target, partition)?;
            return Ok((DiagnosticSourceKind::QueryHistory, culprit_model::MeasurementScope::Database));
        }
        let family = native.resource_family().ok_or(UnsupportedSource)?;
        resource_scope(family, target, partition)
    }

    fn database_failure_events(
        &self,
        target: &culprit_protocol::CollectionTarget,
        partition: &culprit_protocol::SourcePartition,
        source: &str,
    ) -> std::result::Result<(), culprit_protocol::DiagnosticInputIneligibility> {
        culprit_mssql::native_failures::extended_events::qualify_database_events(target, partition, source)
    }
}

impl NativeSourceScope for Mssql {
    fn requires_operational_scope(&self, target: &culprit_protocol::CollectionTarget) -> bool {
        culprit_mssql::resources::pool::is_mssql_pool_shared_target(target)
    }

    fn local_resource_accepts_partition(
        &self,
        snapshot: &crate::telemetry::StateSnapshotDescription,
        target: &culprit_protocol::CollectionTarget,
        partition: &culprit_protocol::SourcePartition,
    ) -> bool {
        crate::telemetry::mssql_local_resource_accepts_partition(snapshot, target, partition)
    }

    fn permits_failure_history_target(&self, target: &culprit_protocol::CollectionTarget, source: &str) -> bool {
        match target {
            culprit_protocol::CollectionTarget::Shared(_) => true,
            culprit_protocol::CollectionTarget::Database(database) => {
                culprit_mssql::native_failures::extended_events::owns_database_events(database, source)
            }
            culprit_protocol::CollectionTarget::ConfiguredConnection(_) => false,
        }
    }

    fn claims_scoped_sample_history_source(&self, source: &str) -> bool {
        source == culprit_mssql::resources::readable_history::MSSQL_READABLE_RESOURCE_HISTORY_SOURCE
            || source == crate::telemetry::MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE
    }

    fn permits_unidentified_failure_member(
        &self,
        target: &culprit_protocol::CollectionTarget,
        partition: &culprit_protocol::SourcePartition,
        source: &str,
    ) -> bool {
        culprit_mssql::native_failures::extended_events::permits_unidentified_member(target, partition, source)
    }

    fn focused_references_complete(
        &self,
        source: &crate::telemetry::CollectionDescription,
        references: &crate::telemetry::ObservationReferences,
    ) -> bool {
        references.mssql_focused_complete(source)
    }

    fn only_probed_profile(
        &self,
        metrics: &crate::telemetry::ReadWorkMetrics,
        first: &culprit_protocol::ReadConnectionPhase,
        code: culprit_model::ErrorCode,
    ) -> bool {
        culprit_mssql::database_identity::profile::is_empty_profile_probe(metrics, first, code)
    }
}

impl NativeSamples for Mssql {
    fn accepts_space(&self) -> bool {
        true
    }

    fn claims_counter_set(&self, sample: &culprit_model::native_counters::NativeCounterSet, source: &str) -> bool {
        culprit_mssql::resources::counter_samples::claims_mssql_counter_set(sample, source)
    }

    fn valid_portable_counter_set(
        &self,
        sample: &culprit_model::native_counters::NativeCounterSet,
        observed: &culprit_protocol::ObservedSample<'_>,
    ) -> bool {
        culprit_mssql::resources::counter_samples::CounterReadBinding::from_observation(sample, observed).is_some()
    }

    fn unscoped_verdict(
        &self,
        source: &crate::telemetry::CollectionDescription,
        row: &crate::Observation,
    ) -> culprit_model::Result<Option<bool>> {
        Ok(match &row.body {
            crate::ObservationBody::CounterSet(sample) => {
                Some(source.accepts_unscoped_counter_set(sample, &row.observed_sample())?)
            }
            crate::ObservationBody::OperationalSpace(point) => Some(point.fits_source(source)),
            _ => None,
        })
    }

    fn wait_counter_fits_source(
        &self,
        row: &culprit_protocol::wait_semantics::WaitCounterObservation,
        source: &crate::telemetry::CollectionDescription,
    ) -> bool {
        crate::telemetry::mssql_wait_counter_fits_source(row, source)
    }
}

impl NativeOperationalPublication for Mssql {
    fn prepare(&self, row: &crate::Observation, document: &mut serde_json::Value) -> culprit_model::Result<()> {
        use culprit_model::error_detail::DeliveryProblem;
        use culprit_model::locate_error;
        use culprit_mssql::resources::performance::PERFORMANCE_COUNTER_PROFILE_PROPERTY;
        if let crate::ObservationBody::CounterSet(sample) = &row.body
            && culprit_mssql::publication_references::uses_database_performance_identity(
                sample.properties.get(PERFORMANCE_COUNTER_PROFILE_PROPERTY).map(String::as_str),
            )
        {
            *document.pointer_mut("/record/data/body/data/identity").ok_or_else(|| {
                locate_error!(DeliveryProblem::Integrity.error(), "evidence.operational_projection.counter_identity")
            })? = culprit_mssql::publication_references::database_reference(
                &sample.identity,
                culprit_model::time::valid_local_time,
            )?;
        }
        Ok(())
    }

    fn restore(
        &self,
        source: &crate::telemetry::CollectionDescription,
        kind: &str,
        details: &mut serde_json::Value,
    ) -> culprit_model::Result<()> {
        if culprit_mssql::publication_references::is_page_wait(kind) {
            source.restore_page_target_reference(details)?;
        }
        if kind == "counter-set" {
            source.restore_database_counter_reference(details)?;
        }
        Ok(())
    }
}
