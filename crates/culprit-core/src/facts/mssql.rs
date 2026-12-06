//! SQL Server native facts (`MssqlFact`).

mod logical_capture;
pub use logical_capture::LogicalBinding;
mod agent_incident;
mod backup_history;
pub use backup_history::{bind_backup_history, bind_backup_history_capture};
mod blocking;
pub use blocking::{bind_blocking, bind_blocking_capture, blocking_lookup, blocking_request};
mod cleanup_capture;
pub use cleanup_capture::{
    bind_cleanup_capture, bind_cleanup_horizon, bind_cleanup_row, bind_persistent_versions, bind_version_store,
    require_cleanup_selection,
};
mod agent_capture;
pub use agent_capture::{bind_agent_capture, bind_agent_inventory, require_agent_selection};
mod page_capture;
pub use page_capture::{
    bind_page_population_capture, bind_page_wait, bind_page_wait_check, bind_page_wait_snapshot,
    page_population_request, page_wait_lookup,
};
mod task_capture;
pub use task_capture::{bind_task_space_capture, bind_task_space_snapshot, task_space_request};
mod compiler_capture;
mod current_work_capture;
mod execution_capture;
mod recovery_capture;
pub use compiler_capture::{bind_compiler_capture, compiler_lookup, compiler_request};
pub use current_work_capture::{
    bind_current_work, bind_current_work_capture, current_work_origin, current_work_request,
};
pub use execution_capture::{
    bind_execution_capture, bind_execution_point, execution_profile_focus, execution_profile_request,
};
pub use recovery_capture::{bind_recovery_capture, bind_recovery_point, recovery_origin, recovery_request};
mod grant_capture;
mod holder_capture;
pub use holder_capture::{
    bind_holder_capture, bind_holder_observation, holder_lookup, holder_request, holder_wire_size,
};
mod writer_capture;
pub use writer_capture::{
    bind_writer_capture, bind_writer_observation, writer_lookup, writer_request, writer_wire_size,
};
mod worker_capture;
pub use grant_capture::{bind_grant_capture, bind_grant_participants, grant_lookup, grant_request};
pub use worker_capture::{bind_worker_capture, worker_request};
mod query_store_history;
mod reader_work;
pub use reader_work::{admit_qualification_phase, bind_reader_work};
mod query_store_source;
pub use query_store_source::QueryStoreSource;
const STATE_RECORD_ENVELOPE: culprit_read::RecordEnvelope =
    culprit_read::RecordEnvelope::new(culprit_mssql::read_sources::STATE_RECORD_ENVELOPE_BYTES);
mod counter_capture;
pub use counter_capture::bind_counter_capture;
mod operational_capture;
pub use operational_capture::bind_operational_capture;
mod processor_capture;
pub use processor_capture::bind_processor_capture;
mod resource_observations;
pub use resource_observations::{bind_file_io, bind_operational_batch, bind_processor_topology, bind_queue};
mod local_point;
pub use local_point::bind_local_point;
mod settings_capture;
pub use settings_capture::bind_settings_capture;
mod pool_settings_capture;
pub use pool_settings_capture::bind_pool_settings_capture;
mod missing_index_capture;
pub use missing_index_capture::bind_missing_index_capture;
mod qualification;
pub use qualification::assess_recipe_qualification;
mod query_plan_capture;
mod query_store_definitions;
pub use query_plan_capture::bind_query_plan_capture;
mod tuning_capture;
pub use tuning_capture::bind_tuning_row;
mod columnstore_capture;
mod selected_snapshot;
pub use columnstore_capture::{bind_columnstore_capture, columnstore_target};
mod full_text_capture;
pub use full_text_capture::{bind_full_text_capture, full_text_target};
mod table_memory_capture;
pub use table_memory_capture::{bind_table_memory_capture, table_memory_target};
mod cache_entry_capture;
pub use cache_entry_capture::{bind_cache_entry_capture, cache_entry_focus};
mod cache_capture;
pub use cache_capture::{CacheBinding, bind_cache_summary, cache_dataset};
mod cache_definitions;
pub use cache_definitions::{bind_cached_definition, bind_retained_definition, cache_input_origin};
mod catalog_capture;
pub use catalog_capture::{CatalogBinding, bind_catalog_capture, catalog_dataset};
mod census;
mod investigations;
pub use census::{
    activity_read_approval, bind_census, bind_census_capture, bind_census_description, require_census_selection,
};
mod live;
pub use live::bind_live;
mod replication;
pub use investigations::PageWaitTargetCapture;
mod populations;
mod retained_history_source;
pub use retained_history_source::{RetainedHistorySource, deadlock_record_size};
mod change_capture;
pub use change_capture::bind_change_capture;
mod replication_capture;
pub use replication_capture::{bind_replication_capture, bind_replication_frame};
mod extended_events_capture;
pub use extended_events_capture::{bind_extended_events, bind_extended_events_capture};
mod managed_instance_capture;
pub use managed_instance_capture::bind_managed_instance_capture;
mod resource_history;
pub use resource_history::{bind_resource_discovery, bind_resource_header, bind_resource_sample};
mod scan;
pub use scan::{
    bind_compiler_gateway, bind_database_property, bind_execution_grant, bind_performance_counters, bind_pressure,
    bind_statement_grants, bind_wait_counters, database_resource_measurement,
};
mod snapshot;
mod storage;
pub use storage::{BoundOperationalScan, bind_operational_rows, bind_operational_scan};
mod telemetry;
pub use snapshot::{
    agent_jobs, append_change_capture, append_full_text_population, append_index_configuration,
    append_indexed_view_original, append_numa_node, append_process_cpu_original, append_table_memory, cached_runtime,
    cached_runtime_mut, change_capture, change_capture_originals, cleanups, clear_cleanups, compiler_admission,
    compiler_admission_mut, database_performance_counters, database_performance_counters_mut, database_properties,
    extended_events, extended_events_mut, full_text_populations, hyperscale_log_components,
    hyperscale_log_components_mut, index_configurations, indexed_view_originals, indexed_views, indexed_views_mut,
    managed_instance_resources, memory_clerks, memory_failures, memory_failures_mut, numa_nodes, page_waits,
    page_waits_mut, pool_settings, process_cpu_originals, push_cleanup, push_index_configuration,
    push_indexed_view_original, push_numa_node, push_process_cpu_original, query_compilation, query_compilation_mut,
    query_wait_fragments, read_contract, runtime_fragments, set_agent_jobs, set_cached_runtime, set_change_capture,
    set_cleanups, set_compiler_admission, set_database_performance_counters, set_database_properties,
    set_extended_events, set_full_text_populations, set_hyperscale_log_components, set_index_configurations,
    set_indexed_view_originals, set_indexed_views, set_managed_instance_resources, set_memory_clerks,
    set_memory_failures, set_numa_nodes, set_page_waits, set_pool_settings, set_process_cpu_originals,
    set_query_compilation, set_query_wait_fragments, set_runtime_fragments, set_storage_read, set_table_memory,
    set_task_space, set_tempdb_metadata_memory, storage_read, storage_read_mut, table_memory, take_agent_jobs,
    take_cached_runtime, take_database_properties, take_hyperscale_log_components, take_memory_clerks,
    take_storage_read, take_tempdb_metadata_memory, task_space, task_space_mut, tempdb_metadata_memory,
};

/// Attach an owner-finished SQL Server plan to the native plan union.
pub fn bind_plan(
    plan: culprit_model::plan::PlanWire<culprit_mssql_portable::plan::MssqlPlanFacts>,
) -> crate::Result<crate::Plan> {
    if plan.engine_id() != &culprit_mssql_portable::ID {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    let (portable, native) = plan.into_parts();
    crate::Plan::from_parts(portable, native.map(|facts| crate::AnyNativePlan::Mssql(Box::new(facts))))
}

use super::EngineFact;
use crate::telemetry::*;
/// Host instantiation of the SQL Server catalogue. The owner defines the wire cases.
pub type MssqlFact = culprit_mssql::facts::MssqlFact<
    ActivityObservation,
    ActivityRequestFocus,
    ActivityRequestMemoryFocusResult,
    RecordedOperationalRead,
    RecordedManagedInstanceResourceRead,
    RecordedPoolSettingsRead,
    CachedRuntimeRead,
    CapturedOperationalRead,
    RecordedChangeCaptureHistories,
    CompilationSnapshot,
    MssqlAgentJobsSnapshot,
    CleanupSnapshot,
    StorageRead,
    CompilerAdmissionSnapshot,
    RecordedPerformanceCounters,
    RecordedQueryHistoryRead,
    MssqlReadableSecondaryRecoveryPoint,
    MssqlQualificationReadWork,
    ActivityWaitFocusResult,
    PageTaskHolderFocus,
    PageWaitWriterFocus,
    ActivityCompilationAdmissionFocusResult,
    ActivityRequestSelector,
>;

pub(crate) trait MssqlHostFact {
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion>;
    fn recovery_reader(
        &self,
        source: &CollectionDescription,
    ) -> Option<(FocusedRequestMembership, &ActivityObservation)>;
    fn as_cluster_health(&self) -> Option<&crate::operations::ClusterHealth>;
    fn as_multixact(&self) -> Option<&crate::operations::FreezeAge>;
    fn as_file_health(&self) -> Option<&crate::operations::SqliteFileHealth>;
    fn is_valid_sample(&self) -> bool;
    fn matches_sample_key(&self, key: &str) -> bool;
    fn matches_sample_source(&self, source: &str) -> bool;
    fn redact_sample(&mut self, profile: &crate::Profile);
    fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>>;
    fn jobs_from_source(
        &self,
        source: &CollectionDescription,
        observations: Vec<crate::Observation>,
        read_complete: bool,
    ) -> crate::Result<Self>
    where
        Self: Sized;
    fn is_valid_jobs_read(&self) -> bool;
    fn jobs_context(&self) -> Option<&NativeReadContext>;
    fn maintenance_progress(&self) -> Option<&MaintenanceProgressSnapshot>;
    fn maintenance_progress_mut(&mut self) -> Option<&mut MaintenanceProgressSnapshot>;
    fn singleton_envelope(&self) -> Option<(&str, crate::MeasurementScope)>;
    fn withdraw_for_sharing(&mut self) -> crate::redact::FactShareDisposition;
    fn redact_for_sharing(
        &mut self,
        grammar: &crate::dialect::GrammarProfile,
        obs_source: &mut crate::SourceId,
        sources: &mut [crate::SourceOutcome],
        lookup: &culprit_model::StampLookup<'_>,
    ) -> crate::redact::FactShareDisposition;
    fn is_withheld_replication_fact(&self) -> bool;
    fn redact_replication_for_sharing(&mut self, lookup: &culprit_model::StampLookup<'_>) -> crate::Result<()>;
    fn fits_current_request_work_source(&self, source: &CollectionDescription) -> bool;
    fn matches_current_request_work_snapshot(
        &self,
        profile: CurrentRequestWorkProfile,
        context: &NativeReadContext,
        result: &FocusedRequestResult,
    ) -> bool;
    fn is_maintenance_progress_sample(&self) -> bool;
    fn fits_maintenance_progress_source(&self, _source: &CollectionDescription) -> bool;
    fn matches_maintenance_progress_snapshot(
        &self,
        _context: &NativeReadContext,
        _result: &FocusedRequestResult,
    ) -> bool;
    fn redact_maintenance_statement(&mut self, _redact_fn: &dyn Fn(&mut NativeIdentity));
    fn visit_sensitive(&self, visit: &mut dyn FnMut(culprit_model::SensitiveKind, &str));
    fn visit_replication_sensitive(&self, visit: &mut dyn FnMut(culprit_model::SensitiveKind, &str));
}

impl MssqlHostFact for MssqlFact {
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion> {
        match self {
            Self::SourceQuestion(question) => Some(SourceReadQuestion::Mssql(*question)),
            Self::ReadableSecondaryRecoveryScope => Some(SourceReadQuestion::ReadableSecondaryRecovery),
            _ => None,
        }
    }

    fn recovery_reader(
        &self,
        source: &CollectionDescription,
    ) -> Option<(FocusedRequestMembership, &ActivityObservation)> {
        match self {
            Self::ReadableSecondaryRecovery(point) if point.fits_source(source) => {
                Some((point.membership, &point.focus.original))
            }
            _ => None,
        }
    }

    fn as_cluster_health(&self) -> Option<&crate::operations::ClusterHealth> {
        None
    }

    fn as_multixact(&self) -> Option<&crate::operations::FreezeAge> {
        None
    }

    fn as_file_health(&self) -> Option<&crate::operations::SqliteFileHealth> {
        None
    }

    fn is_valid_sample(&self) -> bool {
        match self {
            Self::ReadableSecondaryRecovery(point) => point.is_valid(),
            _ => self.is_valid_native_sample(),
        }
    }

    fn matches_sample_key(&self, key: &str) -> bool {
        match self {
            Self::ReadableSecondaryRecovery(point) => point.key().is_ok_and(|value| value == key),
            _ => self.matches_native_sample_key(key),
        }
    }

    fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::ReadableSecondaryRecovery(_) => source == crate::source_id::READABLE_SECONDARY_RECOVERY,
            _ => self.matches_native_sample_source(source),
        }
    }

    fn redact_sample(&mut self, profile: &crate::Profile) {
        let grammar = profile.grammar();
        match self {
            Self::ReadableSecondaryRecovery(point) => point.redact_for_grammar(grammar),
            _ => self.redact_native_sample(grammar),
        }
    }

    fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>> {
        let reference = |kind, suffix: String, payload| DefinitionReference {
            kind,
            pointer: format!("{prefix}/{suffix}").into(),
            payload,
        };
        match self {
            Self::MssqlCacheEntryMemory(value) => value
                .statements
                .iter()
                .enumerate()
                .map(|(index, statement)| {
                    reference(DefinitionContentKind::Sql, format!("statements/{index}/statement"), &statement.statement)
                })
                .collect(),
            Self::MssqlIndex(value) => value
                .filter
                .as_ref()
                .map(|v| reference(DefinitionContentKind::Expression, "filter/payload".into(), &v.payload))
                .into_iter()
                .collect(),
            Self::TaskSpace(value) => value
                .request
                .as_ref()
                .map(|r| reference(DefinitionContentKind::Sql, "request/statement".into(), &r.statement))
                .into_iter()
                .collect(),
            Self::PageWait(value) => {
                vec![reference(DefinitionContentKind::Sql, "request/statement".into(), &value.request.statement)]
            }
            Self::PageTaskHolders(value) => {
                let mut fields = Vec::new();
                if let Some(page) = &value.page {
                    fields.push(reference(
                        DefinitionContentKind::Sql,
                        "page/request/statement".into(),
                        &page.request.statement,
                    ));
                }
                for (bound, point) in [("before", &value.before), ("after", &value.after)] {
                    if let Some(request) = &point.holder.request {
                        fields.push(reference(
                            DefinitionContentKind::Sql,
                            format!("{bound}/holder/request/statement"),
                            &request.statement,
                        ));
                    }
                }
                fields
            }
            Self::PageWaitWriters(value) => {
                let mut fields = Vec::new();
                if let Some(page) = &value.page {
                    fields.push(reference(
                        DefinitionContentKind::Sql,
                        "page/request/statement".into(),
                        &page.request.statement,
                    ));
                }
                for (index, candidate) in value.candidates.iter().enumerate() {
                    fields.push(reference(
                        DefinitionContentKind::Plan,
                        format!("candidates/{index}/plan"),
                        &candidate.plan,
                    ));
                    if let Some(request) = &candidate.request {
                        fields.push(reference(
                            DefinitionContentKind::Sql,
                            format!("candidates/{index}/request/statement"),
                            &request.statement,
                        ));
                    }
                }
                fields
            }
            Self::MssqlCurrentExecutionProfile(value) => {
                let mut fields = vec![reference(DefinitionContentKind::Sql, "statement".into(), &value.statement)];
                if let Some(work) = &value.work
                    && let MssqlCurrentRequestPlan::Observed { plan, .. } = &work.current_plan
                {
                    fields.push(reference(DefinitionContentKind::Plan, "work/current_plan/plan".into(), plan));
                }
                if let MssqlExecutionProfiles::Observed {
                    operators: MssqlExecutionOperators::Observed { nodes, .. },
                    ..
                } = &value.profiles
                {
                    for (index, node) in nodes.iter().enumerate() {
                        fields.push(reference(
                            DefinitionContentKind::Expression,
                            format!("profiles/operators/nodes/{index}/predicate"),
                            &node.predicate,
                        ));
                        fields.push(reference(
                            DefinitionContentKind::Expression,
                            format!("profiles/operators/nodes/{index}/seek_predicate"),
                            &node.seek_predicate,
                        ));
                    }
                }
                fields
            }
            Self::MssqlWorkerStarvation(value) => value
                .requests
                .iter()
                .enumerate()
                .map(|(index, request)| {
                    reference(
                        DefinitionContentKind::Sql,
                        format!("requests/{index}/observation/statement"),
                        &request.observation.statement,
                    )
                })
                .collect(),
            Self::CompilerWaiter(value) => {
                vec![reference(DefinitionContentKind::Sql, "request/statement".into(), &value.request.statement)]
            }
            Self::MssqlExtendedEvent(value) => {
                vec![reference(DefinitionContentKind::Sql, "statement".into(), &value.statement)]
            }
            Self::MssqlStatementGrants(value) => {
                vec![reference(DefinitionContentKind::Sql, "statement".into(), &value.statement)]
            }
            Self::MssqlQueryCompilation(value) => {
                vec![reference(DefinitionContentKind::Sql, "statement".into(), &value.statement)]
            }
            Self::MssqlColumn(column) => [
                column
                    .default
                    .as_ref()
                    .map(|v| reference(DefinitionContentKind::Expression, "default/payload".into(), &v.payload)),
                column
                    .computed
                    .as_ref()
                    .map(|v| reference(DefinitionContentKind::Expression, "computed/payload".into(), &v.payload)),
            ]
            .into_iter()
            .flatten()
            .collect(),
            Self::MssqlCheckConstraint(value) => {
                vec![reference(
                    DefinitionContentKind::Expression,
                    "definition/payload".into(),
                    &value.definition.payload,
                )]
            }
            Self::MssqlPartitionBoundary(value) => value
                .display_value
                .as_ref()
                .map(|v| reference(DefinitionContentKind::Expression, "display_value/payload".into(), &v.payload))
                .into_iter()
                .collect(),
            Self::MssqlCachedDefinition(value) => vec![
                reference(DefinitionContentKind::Sql, "statement/payload".into(), &value.statement.payload),
                reference(DefinitionContentKind::Plan, "estimated_plan/payload".into(), &value.estimated_plan.payload),
            ],
            Self::MssqlRetainedPlan(value) => vec![
                reference(DefinitionContentKind::Sql, "statement/payload".into(), &value.statement.payload),
                reference(DefinitionContentKind::Plan, "batch_plan/payload".into(), &value.batch_plan.payload),
            ],
            Self::ExecutionGrant(value) => value
                .request
                .as_ref()
                .map(|r| reference(DefinitionContentKind::Sql, "request/statement".into(), &r.statement))
                .into_iter()
                .collect(),
            Self::ReadableSecondaryRecovery(value) => vec![reference(
                DefinitionContentKind::Sql,
                "focus/original/statement".into(),
                &value.focus.original.statement,
            )],
            Self::CurrentRequestWork(value) => {
                let mut fields = vec![reference(DefinitionContentKind::Sql, "statement".into(), &value.statement)];
                if let MssqlCurrentRequestPlan::Observed { plan, .. } = &value.work.current_plan {
                    fields.push(reference(DefinitionContentKind::Plan, "work/current_plan/plan".into(), plan));
                }
                fields
            }
            Self::MssqlTuningRecommendation(value) => {
                vec![reference(DefinitionContentKind::Script, "script".into(), &value.script)]
            }
            Self::MssqlTuningQueryHint(value) => {
                vec![reference(DefinitionContentKind::Hint, "hint".into(), &value.hint)]
            }
            _ => Vec::new(),
        }
    }

    fn jobs_from_source(
        &self,
        source: &CollectionDescription,
        observations: Vec<crate::Observation>,
        read_complete: bool,
    ) -> crate::Result<Self> {
        match self {
            Self::MssqlAgentJobsScope { .. } => {
                let snapshot = MssqlAgentJobsSnapshot::from_source(source, observations)?;
                if !snapshot.is_valid_read(read_complete) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Ok(Self::AgentJobs { snapshot: Box::new(snapshot), read_complete })
            }
            _ => Err(CollectionStop::InvalidPage.error()),
        }
    }

    fn is_valid_jobs_read(&self) -> bool {
        match self {
            Self::AgentJobs { snapshot, read_complete } => snapshot.is_valid_read(*read_complete),
            _ => false,
        }
    }

    fn jobs_context(&self) -> Option<&NativeReadContext> {
        match self {
            Self::AgentJobs { snapshot, .. } => Some(&snapshot.context),
            _ => None,
        }
    }

    fn maintenance_progress(&self) -> Option<&MaintenanceProgressSnapshot> {
        None
    }

    fn maintenance_progress_mut(&mut self) -> Option<&mut MaintenanceProgressSnapshot> {
        None
    }

    fn singleton_envelope(&self) -> Option<(&str, crate::MeasurementScope)> {
        use crate::{MeasurementScope, source_id};
        match self {
            Self::IndexedViews(_) => Some((source_id::INDEXES, MeasurementScope::Database)),
            Self::ManagedInstanceResources(_) => {
                Some((MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE, MeasurementScope::Server))
            }
            Self::PoolSettings(_) => Some((MSSQL_POOL_SETTINGS_SOURCE, MeasurementScope::Server)),
            Self::CachedRuntime(_) => Some((CACHED_RUNTIME_READ_SOURCE, MeasurementScope::Database)),
            Self::MemoryClerks(_) => Some((source_id::MEMORY_CLERKS, MeasurementScope::Server)),
            Self::ChangeCapture(_) => Some((MSSQL_CDC_STATUS_SOURCE, MeasurementScope::Database)),
            Self::TempdbMetadataMemory(_) => Some((source_id::TEMPDB_METADATA_MEMORY, MeasurementScope::Server)),
            Self::HyperscaleLogComponents(_) => Some((HYPERSCALE_LOG_COMPONENTS_SOURCE, MeasurementScope::Database)),
            Self::QueryCompilation(_) => Some((source_id::QUERY_COMPILATION, MeasurementScope::Database)),
            Self::AgentJobs { .. } => Some((MSSQL_AGENT_JOBS_SOURCE, MeasurementScope::Server)),
            Self::ExtendedEvents(v) => Some((v.source.as_str(), MeasurementScope::Server)),
            Self::MemoryFailures(v) => Some((v.source.as_str(), v.scope)),
            Self::Storage(_) => Some((source_id::FILE_CAPACITY, MeasurementScope::Database)),
            Self::DatabasePropertiesRead(_) => Some((DATABASE_PROPERTIES_SOURCE, MeasurementScope::Database)),
            Self::PageWaits(_) => Some((source_id::PAGE_WAIT_TARGETS, MeasurementScope::Database)),
            Self::TaskSpaceRead(_) => Some((source_id::TASK_SPACE, MeasurementScope::Server)),
            Self::CompilerAdmission(_) => Some((source_id::COMPILATION_GATEWAYS, MeasurementScope::Server)),
            Self::DatabasePerformanceCounters(_) => Some((source_id::PERFORMANCE_COUNTERS, MeasurementScope::Database)),
            Self::RuntimeFragments(_) => Some((source_id::QUERY_STORE, MeasurementScope::Database)),
            Self::QueryWaitFragments(_) => Some((source_id::QUERY_WAITS, MeasurementScope::Database)),
            _ => None,
        }
    }

    fn withdraw_for_sharing(&mut self) -> crate::redact::FactShareDisposition {
        crate::redact::mssql::snapshot::withdraw_for_sharing(self)
    }

    fn redact_for_sharing(
        &mut self,
        grammar: &crate::dialect::GrammarProfile,
        obs_source: &mut crate::SourceId,
        sources: &mut [crate::SourceOutcome],
        lookup: &culprit_model::StampLookup<'_>,
    ) -> crate::redact::FactShareDisposition {
        crate::redact::mssql::snapshot::redact_for_sharing(self, grammar, obs_source, sources, lookup)
    }

    fn is_withheld_replication_fact(&self) -> bool {
        crate::redact::mssql::replication::is_withheld_fact(self)
    }

    fn redact_replication_for_sharing(&mut self, lookup: &culprit_model::StampLookup<'_>) -> crate::Result<()> {
        crate::redact::mssql::replication::redact_fact(self, lookup)
    }

    fn fits_current_request_work_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::CurrentRequestWork(point) => mssql_request_work_fits_source(point, source),
            _ => false,
        }
    }

    fn matches_current_request_work_snapshot(
        &self,
        profile: CurrentRequestWorkProfile,
        context: &NativeReadContext,
        result: &FocusedRequestResult,
    ) -> bool {
        match self {
            Self::CurrentRequestWork(point) => {
                profile == CurrentRequestWorkProfile::MssqlRequest
                    && mssql_request_work_matches_result(point, context, result)
            }
            _ => false,
        }
    }

    fn is_maintenance_progress_sample(&self) -> bool {
        false
    }

    fn fits_maintenance_progress_source(&self, _source: &CollectionDescription) -> bool {
        false
    }

    fn matches_maintenance_progress_snapshot(
        &self,
        _context: &NativeReadContext,
        _result: &FocusedRequestResult,
    ) -> bool {
        false
    }

    fn redact_maintenance_statement(&mut self, _redact_fn: &dyn Fn(&mut NativeIdentity)) {}

    fn visit_sensitive(&self, visit: &mut dyn FnMut(culprit_model::SensitiveKind, &str)) {
        use crate::redact::visit::{
            visit_native_qualifiers, visit_page_target, visit_partition, visit_read_context, visit_resource_identity,
            visit_target,
        };
        use culprit_model::SensitiveKind;
        match self {
            Self::MemoryFailures(evidence) => {
                if let Some(resource) = &evidence.resource {
                    visit_resource_identity(resource, visit);
                }
            }
            Self::CachedRuntime(read) => {
                visit_target(&read.description.target, visit);
                visit_partition(&read.description.partition, visit);
                visit(SensitiveKind::SourceName, &read.description.source);
                if let Some(header) = read.description.observation.snapshot() {
                    for source in &header.sources {
                        visit(SensitiveKind::SourceName, &source.source);
                    }
                }
                for row in &read.observations {
                    visit(SensitiveKind::SourceName, row.source.as_str());
                    if let crate::ObservationBody::Engine(EngineFact::Mssql(Self::MssqlCachedRuntime(runtime))) =
                        &row.body
                        && let crate::ResetMarker::Generation(generation) = &runtime.reset
                    {
                        visit(SensitiveKind::ResetGeneration, generation);
                    }
                }
            }
            Self::ExtendedEvents(evidence) => {
                if let Some(resource) = &evidence.resource {
                    visit_resource_identity(resource, visit);
                }
            }
            Self::CompilerAdmission(evidence) => {
                if let Some(context) = &evidence.context {
                    visit_read_context(context, visit);
                }
            }
            Self::QueryCompilation(read) => {
                if let Some(context) = &read.context {
                    visit_read_context(context, visit);
                }
            }
            Self::PageWaits(evidence) => {
                for observation in &evidence.observations {
                    if let Some(target) = &observation.target {
                        visit_page_target(target, visit);
                    }
                    if let Some(PageIndexOperations::Observed { object: Some(object), .. }) =
                        &observation.index_operations
                    {
                        visit_native_qualifiers(object, visit);
                    }
                }
            }
            _ => {}
        }
    }

    fn visit_replication_sensitive(&self, visit: &mut dyn FnMut(culprit_model::SensitiveKind, &str)) {
        use culprit_model::SensitiveKind;
        match self {
            Self::AvailabilityGroup(sample) => {
                if let Some(name) = &sample.database_name {
                    visit(SensitiveKind::DatabaseName, name);
                }
                if let Some(name) = &sample.native_name {
                    visit(SensitiveKind::Replica, name);
                }
                if let Some(group) = &sample.group {
                    if let Some(name) = &group.name {
                        visit(SensitiveKind::AvailabilityGroup, name);
                    }
                    if let Some(primary) = &group.primary_replica {
                        visit(SensitiveKind::Replica, primary);
                    }
                }
                if let Some(replica) = &sample.replica {
                    for url in [&replica.endpoint_url, &replica.read_only_routing_url, &replica.read_write_routing_url]
                        .into_iter()
                        .flatten()
                    {
                        visit(SensitiveKind::EndpointUrl, url);
                    }
                }
            }
            Self::GeoLink(sample) => {
                if let Some(server) = &sample.partner_server {
                    visit(SensitiveKind::HostEndpoint, server);
                }
                if let Some(database) = &sample.partner_database {
                    visit(SensitiveKind::DatabaseName, database);
                }
            }
            _ => {}
        }
    }
}

impl From<crate::telemetry::MssqlQuestion> for EngineFact {
    fn from(question: crate::telemetry::MssqlQuestion) -> Self {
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

    pub(crate) fn retaining_task_request(&self, owner: &crate::EngineId) -> Option<(&ActivityKey, &NativeIdentity)> {
        use culprit_mssql::operations::task_incidents::{RetainedTaskAllocation, TaskRequest};

        let task = self.task_allocation()?;
        let request = task.request.as_ref()?;
        RetainedTaskAllocation {
            user_allocated: task.user_allocated_pages.as_deref(),
            user_released: task.user_deallocated_pages.as_deref(),
            internal_allocated: task.internal_allocated_pages.as_deref(),
            internal_released: task.internal_deallocated_pages.as_deref(),
            checked_at_both_bounds: task.request_context() == TaskRequestContext::CheckedAtBounds,
            statement: task.statement_identity.as_ref(),
        }
        .retaining_request(
            owner,
            TaskRequest {
                key: &request.key,
                statement: request.statement_identity.as_ref(),
                session_generation_known: request
                    .has_session_generation_authority_for_profile(crate::engines::native_policy::mssql()),
            },
        )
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
    pub(super) fn mssql_failure_point(&self) -> Option<&MssqlExtendedEventObservation> {
        let Self::Mssql(MssqlFact::MssqlExtendedEvent(row)) = self else { return None };
        Some(row.as_ref())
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

impl From<culprit_mssql::activity::WaitSample> for crate::telemetry::WaitCounterObservation {
    fn from(sample: culprit_mssql::activity::WaitSample) -> Self {
        Self {
            mechanism: sample.mechanism(),
            source: sample.source_id().into(),
            reset: sample.reset_marker(),
            wait_type: sample.name,
            scope: sample.scope,
            waiting_tasks_count: sample.waiting_tasks_count.get().to_string(),
            wait_time_ms: sample.wait_time_ms.get().to_string(),
            signal_wait_time_ms: sample.signal_wait_time_ms.get().to_string(),
            max_wait_time_ms: sample.max_wait_time_ms.get().to_string(),
        }
    }
}

/// Bind an independently settled request point. Reader connection identity carries no cross-poll cache authority.
pub fn bind_progress(
    read: culprit_mssql::request_work::progress::MssqlProgress,
) -> crate::Result<crate::QueryProgress> {
    use culprit_mssql::request_work::progress::CommandCompletion;
    let mut progress = crate::QueryProgress::unobserved(&read.session, culprit_mssql::ID, read.taken_at);
    progress.running = read.running;
    progress.state = read.state;
    progress.wait = read.wait;
    progress.wait_ms = read.wait_ms;
    progress.elapsed_ms = read.elapsed_ms;
    progress.cpu_ms = read.cpu_ms;
    progress.logical_reads = read.logical_reads;
    progress.page_server_reads = read.page_server_reads;
    progress.statement = read.statement;
    progress.plan = read.plan.map(bind_plan).transpose()?;
    progress.nodes = read.nodes;
    progress.note = read.note;
    progress.summarize_nodes();
    if let Some(completion) = read.command_completion {
        progress.percent = Some(completion.fraction);
        progress.percent_basis = Some(CommandCompletion::basis(&completion.command));
    }
    Ok(progress)
}

pub fn bind_query_compilation(
    point: culprit_mssql::query_store::compilation::MssqlQueryCompilation,
) -> crate::Result<crate::Observation> {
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
    ActivityObservation::from_point(
        point,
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
