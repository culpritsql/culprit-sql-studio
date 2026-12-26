//! SQL Server native facts (`MssqlFact`).

use culprit_mssql::{operations::transactions::MssqlCleanupHorizon, resources::files::MssqlDatabaseFile};

use culprit_mssql::native_failures::extended_events::MssqlExtendedEventsSnapshot;

use culprit_model::{ActivityKey, identity::NativeIdentity};

mod investigations;
#[cfg(test)]
mod reader_work;
mod replication;
pub(super) mod sharing;
pub use investigations::{PageWaitTargetCapture, focused_request_memory};
mod snapshot;
mod telemetry;
pub use snapshot::{
    FULL_TEXT_POPULATIONS, INDEX_CONFIGURATIONS, INDEXED_VIEW_ORIGINALS, NUMA_NODES, PROCESS_CPU_ORIGINALS,
    TABLE_MEMORY, agent_jobs, append_change_capture, attach_section, attached_section, cached_runtime,
    cached_runtime_mut, cached_runtime_sources, change_capture, change_capture_originals, cleanups, clear_cleanups,
    compiler_admission, compiler_admission_mut, database_performance_counters, database_performance_counters_mut,
    database_properties, extended_events, extended_events_mut, has_instance_resource_inputs, indexed_views,
    indexed_views_mut, managed_instance_resources, memory_failures, memory_failures_mut, page_waits, page_waits_mut,
    pool_settings, push_cleanup, query_compilation, query_compilation_mut, saved_section, saved_section_mut,
    set_agent_jobs, set_cached_runtime, set_change_capture, set_cleanups, set_compiler_admission,
    set_database_performance_counters, set_database_properties, set_extended_events, set_indexed_views,
    set_managed_instance_resources, set_memory_failures, set_page_waits, set_pool_settings, set_query_compilation,
    set_saved_section, set_storage_read, set_task_space, storage_read, storage_read_mut, take_cached_runtime,
    take_database_properties, take_storage_read, task_space, task_space_mut,
};

impl EngineFact {
    pub(crate) fn original_resource_condition(
        &self,
        source: crate::telemetry::DiagnosticSourceKind,
        owner: &culprit_model::EngineId,
    ) -> Option<crate::telemetry::DiagnosticOriginalCondition> {
        let Self::Mssql(fact) = self else { return None };
        if &self.engine() != owner {
            return None;
        }
        let condition = fact.original_resource_condition()?;
        (source == crate::telemetry::DiagnosticSourceKind::from(condition.resource_family()?))
            .then_some(crate::telemetry::DiagnosticOriginalCondition::Mssql(condition))
    }

    pub(crate) fn scope_diagnostic_focus(&self) -> Option<crate::telemetry::DiagnosticFocus> {
        let Self::Mssql(fact) = self else { return None };
        fact.scope_diagnostic_focus().map(crate::telemetry::DiagnosticFocus::Mssql)
    }

    pub(crate) fn selection_diagnostic_focus(
        &self,
        dataset: crate::telemetry::SnapshotDataset,
    ) -> Option<crate::telemetry::DiagnosticFocus> {
        let Self::Mssql(fact) = self else { return None };
        fact.selection_diagnostic_focus(dataset.try_map_native(crate::telemetry::NativeDataset::mssql)?)
            .map(crate::telemetry::DiagnosticFocus::Mssql)
    }

    pub(crate) fn tuning_evidence(&self) -> Option<culprit_mssql::workload_advice::capture::TuningEvidence<'_>> {
        let Self::Mssql(fact) = self else { return None };
        fact.tuning_evidence()
    }

    pub(super) fn log_file_reset(&self) -> Option<&culprit_model::time::ResetMarker> {
        let Self::Mssql(fact) = self else { return None };
        fact.log_file_reset()
    }
}

/// Attach an owner-finished SQL Server plan to the native plan union.
pub fn bind_plan(
    plan: culprit_model::plan::PlanWire<culprit_mssql_portable::plan::MssqlPlanFacts>,
) -> culprit_model::error::Result<culprit_portable_roster::BuiltinPlan> {
    if plan.engine_id() != &culprit_mssql_portable::ID {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    let (portable, native) = plan.into_parts();
    culprit_portable_roster::BuiltinPlan::from_parts(
        portable,
        native.map(|facts| culprit_portable_roster::AnyNativePlan::Mssql(Box::new(facts))),
    )
}

use super::EngineFact;
use crate::telemetry::*;
/// Host instantiation of the SQL Server catalogue. The owner defines the wire cases.
pub type MssqlFact = culprit_mssql::facts::MssqlFact<ActivityObservation, CollectionDescription, crate::Observation>;

impl culprit_mssql::facts::snapshot::SnapshotSample for crate::Observation {
    type NativeFact = MssqlFact;

    fn native_fact(&self) -> Option<&Self::NativeFact> {
        let EngineFact::Mssql(point) = self.body.engine_fact()? else { return None };
        Some(point)
    }

    fn sample_identity(&self) -> culprit_protocol::ObservedSample<'_> {
        self.observed_sample()
    }
    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}

pub(crate) trait MssqlHostFact {
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion>;
    fn project_unowned_failures(&mut self, disclosure: culprit_model::AdviceDisclosure) -> bool;
}

impl MssqlHostFact for MssqlFact {
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion> {
        match self {
            Self::SourceQuestion(question) => Some(SourceReadQuestion::Mssql(*question)),
            Self::ReadableSecondaryRecoveryScope => Some(SourceReadQuestion::ReadableSecondaryRecovery),
            _ => None,
        }
    }

    fn project_unowned_failures(&mut self, disclosure: culprit_model::AdviceDisclosure) -> bool {
        let Self::ExtendedEvents(input) = self else {
            return false;
        };
        if input.resource.is_some() {
            return false;
        }
        if !disclosure.allows_original() {
            input.redact_for_sharing();
        }
        true
    }
}

impl From<culprit_mssql_portable::capture::MssqlQuestion> for EngineFact {
    fn from(question: culprit_mssql_portable::capture::MssqlQuestion) -> Self {
        MssqlFact::SourceQuestion(question).into()
    }
}

impl EngineFact {
    pub(super) fn mssql_secondary_recovery_scope() -> Self {
        MssqlFact::ReadableSecondaryRecoveryScope.into()
    }
}

impl crate::Observation {
    pub(crate) fn cleanup_boundary(&self) -> Option<(&str, &MssqlCleanupHorizon)> {
        let crate::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCleanupHorizon(boundary))) = &self.body
        else {
            return None;
        };
        Some((&self.source, boundary))
    }
}

impl crate::ObservationBody {
    pub(crate) fn task_allocation(&self) -> Option<&TaskSpaceObservation> {
        let Self::Engine(EngineFact::Mssql(MssqlFact::TaskSpace(point))) = self else { return None };
        Some(point)
    }

    pub(crate) fn retaining_task_request(
        &self,
        owner: &culprit_model::EngineId,
    ) -> Option<(&ActivityKey, &NativeIdentity)> {
        self.task_allocation()?.retaining_task_request(owner)
    }

    pub(crate) fn database_file(&self) -> Option<&MssqlDatabaseFile> {
        let Self::Engine(EngineFact::Mssql(MssqlFact::MssqlDatabaseFile(file))) = self else { return None };
        Some(file)
    }
}

mod report_projection;

pub(crate) use report_projection::MssqlReportFact;
pub(crate) use telemetry::MssqlCaptureFact;
pub use telemetry::{
    cache_entry_memory_selection, columnstore_rowgroups_selection, full_text_populations_selection,
    page_task_holders_selection, page_wait_tasks_selection, page_wait_writers_selection,
    resource_pool_settings_selection, resource_pool_settings_selector, table_memory_selection,
};

impl EngineFact {
    pub(super) fn mssql_failure_point(&self) -> Option<&culprit_mssql_portable::plan::MssqlExtendedEventObservation> {
        let Self::Mssql(native) = self else { return None };
        native.failure_point()
    }
}

impl From<MssqlExtendedEventsSnapshot> for EngineFact {
    fn from(snapshot: MssqlExtendedEventsSnapshot) -> Self {
        MssqlFact::ExtendedEvents(Box::new(snapshot)).into()
    }
}

impl From<crate::telemetry::MssqlReadableSecondaryRecoveryPoint> for EngineFact {
    fn from(point: crate::telemetry::MssqlReadableSecondaryRecoveryPoint) -> Self {
        MssqlFact::ReadableSecondaryRecovery(Box::new(point)).into()
    }
}
