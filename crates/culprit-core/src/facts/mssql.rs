//! SQL Server native facts (`MssqlFact`).

use culprit_mssql::{operations::transactions::MssqlCleanupHorizon, resources::files::MssqlDatabaseFile};

use culprit_mssql::native_failures::extended_events::MssqlExtendedEventsSnapshot;

use culprit_model::{ActivityKey, identity::NativeIdentity};

mod logical_capture;
pub(super) mod sharing;
pub use logical_capture::LogicalBinding;
mod backup_history;
pub use backup_history::{bind_backup_history, prepare_backup_history_capture};
mod blocking;
pub use blocking::{blocking_lookup, blocking_request, prepare_blocking_capture};
mod cleanup_capture;
pub use cleanup_capture::{
    bind_cleanup_horizon, bind_cleanup_row, bind_persistent_versions, bind_version_store, prepare_cleanup_capture,
    require_cleanup_selection,
};
mod agent_capture;
pub use agent_capture::{bind_agent_inventory, prepare_agent_capture, require_agent_selection};
mod page_capture;
pub use page_capture::{
    bind_page_wait, bind_page_wait_snapshot, holder_request, holder_wire_size, page_population_request,
    prepare_holder_capture, prepare_page_population_capture, prepare_writer_capture, writer_request, writer_wire_size,
};
mod task_capture;
pub use task_capture::{bind_task_space_snapshot, prepare_task_space_capture, task_space_request};
mod capture_binding;
pub use capture_binding::CaptureBinding;
mod compiler_capture;
mod current_work_capture;
mod execution_capture;
mod recovery_capture;
pub use current_work_capture::{bind_current_work, current_work_request, prepare_current_work_capture};
pub use execution_capture::{execution_profile_request, prepare_execution_capture};
pub use recovery_capture::{prepare_recovery_capture, recovery_request};
mod grant_capture;
mod worker_capture;
pub use grant_capture::{grant_request, prepare_grant_capture};
pub use worker_capture::{prepare_worker_capture, worker_request};
mod query_store_history;
mod query_store_source;
#[cfg(test)]
mod reader_work;
pub use query_store_source::QueryStoreHistoryBinding;
const STATE_RECORD_ENVELOPE_BYTES: usize = culprit_mssql::read_sources::STATE_RECORD_ENVELOPE_BYTES;
mod counter_capture;
pub use counter_capture::prepare_counter_capture;
mod operational_capture;
pub use operational_capture::prepare_operational_capture;
mod processor_capture;
pub use processor_capture::prepare_processor_capture;
mod resource_observations;
pub use resource_observations::{bind_file_io, bind_operational_batch, bind_processor_topology, bind_queue};
mod local_point;
pub use local_point::prepare_local_point;
mod settings_capture;
pub use settings_capture::prepare_settings_capture;
mod pool_settings_capture;
pub use pool_settings_capture::prepare_pool_settings_capture;
mod missing_index_capture;
pub use missing_index_capture::prepare_missing_index_capture;
mod qualification;
pub use qualification::assess_recipe_qualification;
mod query_plan_capture;
mod query_store_definitions;
pub use query_plan_capture::prepare_query_plan_capture;
mod tuning_capture;
pub use tuning_capture::bind_tuning_row;
mod columnstore_capture;
mod selected_snapshot;
pub use columnstore_capture::{columnstore_target, prepare_columnstore_capture};
mod full_text_capture;
pub use full_text_capture::{full_text_target, prepare_full_text_capture};
mod table_memory_capture;
pub use table_memory_capture::{prepare_table_memory_capture, table_memory_target};
mod cache_entry_capture;
pub use cache_entry_capture::{cache_entry_focus, prepare_cache_entry_capture};
mod cache_capture;
pub use cache_capture::{CacheBinding, bind_cache_summary, cache_dataset};
mod catalog_capture;
pub use catalog_capture::{CatalogBinding, catalog_dataset, prepare_catalog_capture};
mod census;
mod investigations;
pub use census::{activity_read_approval, bind_census, prepare_census_capture, require_census_selection};
mod live;
pub use live::bind_live;
mod replication;
pub use investigations::{PageWaitTargetCapture, focused_request_memory};
mod populations;
mod retained_history_source;
pub use retained_history_source::{DeadlockHistoryBinding, ResourceHistoryBinding, deadlock_record_size};
mod change_capture;
pub use change_capture::prepare_change_capture;
mod replication_capture;
pub use replication_capture::{bind_replication_frame, prepare_replication_capture};
mod extended_events_capture;
pub use extended_events_capture::{bind_extended_events, prepare_extended_events_capture};
mod managed_instance_capture;
pub use managed_instance_capture::prepare_managed_instance_capture;
mod resource_history;
pub use resource_history::{bind_resource_discovery, bind_resource_header, bind_resource_sample};
mod scan;
pub use scan::{
    bind_compiler_gateway, bind_database_property, bind_execution_grant, bind_performance_counters, bind_pressure,
    bind_statement_grants, database_resource_measurement,
};
mod snapshot;
mod storage;
mod telemetry;
pub(crate) use snapshot::memory_clerk_samples;
pub use snapshot::{
    FULL_TEXT_POPULATIONS, INDEX_CONFIGURATIONS, INDEXED_VIEW_ORIGINALS, NUMA_NODES, PROCESS_CPU_ORIGINALS,
    TABLE_MEMORY, agent_jobs, append_change_capture, append_memory_clerks, cached_runtime, cached_runtime_mut,
    cached_runtime_sources, change_capture, change_capture_originals, cleanups, clear_cleanups, compiler_admission,
    compiler_admission_mut, database_performance_counters, database_performance_counters_mut, database_properties,
    extended_events, extended_events_mut, has_instance_resource_inputs, hyperscale_log_components,
    hyperscale_log_components_mut, indexed_views, indexed_views_mut, managed_instance_resources, memory_clerks,
    memory_failures, memory_failures_mut, page_waits, page_waits_mut, pool_settings, push_cleanup, query_compilation,
    query_compilation_mut, query_wait_fragments, runtime_fragments, set_agent_jobs, set_cached_runtime,
    set_change_capture, set_cleanups, set_compiler_admission, set_database_performance_counters,
    set_database_properties, set_extended_events, set_hyperscale_log_components, set_indexed_views,
    set_managed_instance_resources, set_memory_clerks, set_memory_failures, set_page_waits, set_pool_settings,
    set_query_compilation, set_query_wait_fragments, set_runtime_fragments, set_storage_read, set_task_space,
    set_tempdb_metadata_memory, storage_read, storage_read_mut, take_agent_jobs, take_cached_runtime,
    take_database_properties, take_hyperscale_log_components, take_memory_clerks, take_storage_read,
    take_tempdb_metadata_memory, task_space, task_space_mut, tempdb_metadata_memory,
};

impl From<MssqlFact> for EngineFact {
    fn from(fact: MssqlFact) -> Self {
        Self::Mssql(fact)
    }
}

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

    /// The physical stream alone cannot distinguish tables from indexes or columns from keys.
    pub(crate) fn require_catalog_dataset(
        &self,
        observed: Option<crate::telemetry::SnapshotDataset>,
    ) -> culprit_model::Result<()> {
        if let Self::Mssql(fact) = self
            && let Some(required) = fact.catalog_dataset()
            && observed.and_then(|dataset| dataset.try_map_native(crate::telemetry::NativeDataset::mssql))
                != Some(required)
        {
            return Err(culprit_model::locate_error!(
                culprit_model::error_detail::CollectionStop::InvalidPage.error(),
                "telemetry.replay.catalog_dataset_matches"
            ));
        }
        Ok(())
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
pub type MssqlFact = culprit_mssql::facts::MssqlFact<
    ActivityObservation,
    CollectionDescription,
    crate::Observation,
    NativeSessionReadWork,
>;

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

/// Publish only the database-dated catalog changes selected by the SQL Server reader.
pub fn bind_catalog_change(change: culprit_mssql::catalog::changes::CatalogChange) -> crate::ChangeEvent {
    crate::ChangeEvent::from_catalog_change(change.into_event())
}

/// Bind an independently settled request point. Reader connection identity carries no cross-poll cache authority.
pub fn bind_progress(
    read: culprit_mssql::request_work::progress::MssqlProgress,
) -> culprit_model::error::Result<crate::QueryProgress> {
    read.into_query_progress(bind_plan)
}

pub fn bind_query_compilation(
    point: culprit_mssql::query_store::compilation::MssqlQueryCompilation,
) -> culprit_model::error::Result<crate::Observation> {
    Ok(bind_keyed_compilation(culprit_mssql::query_store::compilation::capture::CompilationPoint::new(point)?))
}

fn bind_keyed_compilation(
    point: culprit_mssql::query_store::compilation::capture::CompilationPoint,
) -> crate::Observation {
    let (key, point) = point.into_parts();
    crate::Observation::engine_sample(
        culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id,
        key,
        MssqlFact::MssqlQueryCompilation(Box::new(point)).into(),
    )
}

pub fn bind_activity_point(point: culprit_mssql::activity::MssqlActivityPoint) -> ActivityObservation {
    point.map_native(
        |context| context.map(|context| Box::new(context.map_native(SessionNativeContext::Mssql))),
        |lock| match lock {
            culprit_mssql::activity::locks::MssqlActivityLock::BlockingSession(point) => {
                crate::blocking::NativeLockEvidence::MssqlBlockingSession(point)
            }
            culprit_mssql::activity::locks::MssqlActivityLock::Object(point) => {
                crate::blocking::NativeLockEvidence::MssqlObject(point)
            }
        },
    )
}

impl From<crate::telemetry::MssqlReadableSecondaryRecoveryPoint> for EngineFact {
    fn from(point: crate::telemetry::MssqlReadableSecondaryRecoveryPoint) -> Self {
        MssqlFact::ReadableSecondaryRecovery(Box::new(point)).into()
    }
}

#[cfg(feature = "native-plan-codecs")]
pub type DecodedImportedMssqlEvents =
    culprit_mssql::native_failures::extended_events::DecodedImportedEvents<crate::JobExecutionIdentity>;

/// Decode an offline SQL Server Extended Events XML or binary `.xel` buffer without claiming a native feed (`Issue 6`).
#[cfg(feature = "native-plan-codecs")]
pub fn decode_imported_extended_events(
    input: &[u8],
    limits: culprit_model::plan::NativeLogLimits,
    artifact: &str,
    binary_xel: bool,
) -> DecodedImportedMssqlEvents {
    culprit_mssql::native_failures::extended_events::decode_imported_events(input, limits, artifact, binary_xel)
}

/// Build and validate an unowned SQL Server offline Extended Events fact without exposing `EngineFact` variant assembly.
pub fn unowned_extended_events_fact(
    observations: Vec<culprit_mssql_portable::plan::MssqlExtendedEventObservation>,
    source: String,
    observed_from: String,
    observed_until: String,
) -> Option<EngineFact> {
    let fact =
        EngineFact::Mssql(MssqlFact::ExtendedEvents(Box::new(culprit_model::native_failures::NativeFailureBatch {
            source,
            observed_from,
            observed_until,
            resource: None,
            observations,
        })));
    fact.is_valid_native_failures_read().then_some(fact)
}
