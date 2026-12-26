//! Source scope, native sample admission and publication of diagnostic evidence.

use super::Mssql;
use crate::engines::{NativeDiagnosticInputs, NativeOperationalPublication, NativeSamples, NativeSourceScope};

impl NativeDiagnosticInputs for Mssql {
    fn query_history_namespace(
        &self,
        name: &str,
        target: &culprit_protocol::CollectionTarget,
        partition: &culprit_protocol::SourcePartition,
        query_ids: &culprit_protocol::QueryIdGeneration,
    ) -> std::result::Result<(), culprit_protocol::DiagnosticInputIneligibility> {
        culprit_mssql::query_store::identity::qualify_query_history_namespace(name, target, partition, query_ids)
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
