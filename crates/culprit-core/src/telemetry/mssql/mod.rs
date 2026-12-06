//! SQL Server telemetry observations, catalog definitions, and operational snapshots.
use super::{
    ActivityRequestSelector, CollectionDescription, CollectionSelection, CollectionSubject, DiagnosticCaptureRef,
    MSSQL_POOL_SETTINGS_SOURCE, MSSQL_PROCESS_CPU_KIND, MssqlNumaNodePoint, MssqlProcessCpuPoint, NativeCounterSet,
    NativeReadContext, Observation, PageTaskHolderFocus, PageWaitWriterFocus, Result, SharedResourceKind,
    SnapshotDataset, cpu_history_candidate, cpu_pool_candidate, database_performance_candidate,
    database_performance_sample_fits_source, numa_node_candidate, numa_node_header_is_valid,
    resource_governor_candidate, resource_governor_fits_source,
};

#[cfg(test)]
mod azure_replica_state;
mod backup_history;
mod cache_entry_memory;
mod cached_definitions;
mod cached_runtime_read;
mod cdc;
mod change_capture;
mod change_feed;
mod cleanup;
mod columnstore_rowgroups;
mod compilation;
pub(in crate::telemetry) mod compiler_admission;
mod configured_log_rates;
mod counter_samples;
pub(crate) use counter_samples::{counter_set_has_valid_payload, counter_set_matches_source};
mod current_execution_profile;
mod database_properties;
mod full_text_populations;
mod hyperscale_log_components;
mod hyperscale_replicas;
#[cfg(test)]
mod indexes;
mod instance_resources;
mod memory_failures;
mod page_waits;
mod pool_current;
mod relational_input_proof;
pub(in crate::telemetry) mod request_resources;
mod sources;
mod storage;
mod suspect_pages;
mod table_memory;
mod tempdb_metadata_memory;
pub(crate) mod tuning;
pub(in crate::telemetry) mod worker_starvation;

pub use backup_history::{
    MAX_MSSQL_BACKUP_HISTORY_ROWS, MSSQL_BACKUP_HISTORY_SOURCE, MssqlAzureSqlBackup, MssqlBackupFlags,
    MssqlBackupHistoryObservation, MssqlBackupHistoryProfile, MssqlBackupHistoryScope, MssqlBackupLsns,
    MssqlBackupRecord, MssqlBackupSoftware, MssqlBackupType, MssqlMsdbBackup, backup_history_context,
    backup_history_header_is_valid,
};
pub(crate) use backup_history::{backup_history_point_fits_source, qualified_backup_original};
pub use cache_entry_memory::{
    CacheEntryMemoryFocus, CacheEntryStatement, CacheKeyAttribute, MAX_CACHE_ENTRY_STATEMENTS,
    MAX_CACHE_KEY_ATTRIBUTES, MAX_CACHE_KEY_VALUE_BYTES, MssqlCacheEntryMemory,
};
pub(super) use cached_definitions::binding;
pub use cached_definitions::{
    MAX_MSSQL_CURRENT_TYPE_COLUMNS, MAX_MSSQL_CURRENT_TYPE_INDEX_COLUMNS, MAX_MSSQL_CURRENT_TYPE_INDEXES,
    MAX_MSSQL_CURRENT_TYPE_PARAMETERS, MAX_MSSQL_CURRENT_TYPE_SCHEMA_BYTES, MAX_MSSQL_CURRENT_TYPES,
    MAX_MSSQL_PARAMETER_CONTEXT_BYTES, MssqlCachedDefinition, MssqlCachedPayload, MssqlCurrentTableType,
    MssqlCurrentTypeColumn, MssqlCurrentTypeIndex, MssqlCurrentTypeModule, MssqlCurrentTypeParameter,
    MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaExt, MssqlCurrentTypeSchemaStatus, MssqlModuleParameters,
    MssqlParameterContextProof, MssqlRetainedPlanDefinition, bind_retained_parameter_context,
    parameter_context_matches_source, source_supports_parameter_context,
};
pub use cached_runtime_read::{
    CACHED_RUNTIME_READ_SOURCE, CachedRuntimeRead, CachedRuntimeReadOrigin, cached_statement_read_id,
    cached_statement_read_key,
};
pub use cdc::cdc_point_fits_source;
pub use cdc::{
    MAX_MSSQL_CDC_ERROR_ROWS, MAX_MSSQL_CDC_SCAN_ROWS, MSSQL_CDC_ERRORS_SOURCE, MSSQL_CDC_SCANS_SOURCE,
    MSSQL_CDC_STATUS_SOURCE, MssqlCdcData, MssqlCdcError, MssqlCdcObservation, MssqlCdcPermission, MssqlCdcScanSession,
    MssqlCdcStatus, cdc_header_is_valid,
};
pub use change_capture::{
    MssqlChangeCaptureFamily, MssqlChangeCapturePoint, RecordedChangeCaptureHistories, valid_change_capture_header,
};
pub use change_feed::change_feed_point_fits_source;
pub use change_feed::{
    MAX_MSSQL_CHANGE_FEED_ERROR_ROWS, MAX_MSSQL_CHANGE_FEED_SCAN_ROWS, MSSQL_CHANGE_FEED_ERRORS_SOURCE,
    MSSQL_CHANGE_FEED_SCANS_SOURCE, MSSQL_CHANGE_FEED_STATUS_SOURCE, MssqlChangeFeedAvailability, MssqlChangeFeedData,
    MssqlChangeFeedError, MssqlChangeFeedObservation, MssqlChangeFeedScanSession,
};
pub use cleanup::{CleanupSnapshot, MAX_CLEANUP_OBSERVATIONS};
pub(crate) use columnstore_rowgroups::qualified_columnstore_original;
pub use columnstore_rowgroups::{
    MAX_COLUMNSTORE_ROWGROUPS, MSSQL_COLUMNSTORE_ROWGROUPS_SOURCE, MssqlColumnstoreRowgroup, MssqlColumnstoreTarget,
    columnstore_point_fits_source, columnstore_rowgroup_context, columnstore_rowgroup_header_is_valid,
};
pub use compilation::{
    CompilationBaseline, CompilationCounterPoint, CompilationSnapshot, MAX_COMPILATION_BASELINE_BYTES,
    MAX_QUERY_COMPILATION_OBSERVATIONS, MssqlCompilationStage, MssqlCompilationTimings, MssqlQueryCompilation,
    compilation_baseline_from_observations, compilation_baseline_from_snapshot, compilation_counter_point,
    compilation_namespace,
};
pub use compiler_admission::CompilerAdmissionReferences;
pub use compiler_admission::{
    CompilerAdmissionSnapshot, CompilerGatewayFacts, CompilerWaiterObservation, MAX_COMPILER_GATEWAYS,
    MAX_FOCUSED_COMPILER_GATEWAYS, compiler_gateway_facts,
};
pub use configured_log_rates::{
    CONFIGURED_LOG_RATES_SOURCE, ConfiguredLogRateLimits, ConfiguredLogRateRead, configured_log_rate_read,
};
pub use culprit_mssql::catalog::check_constraints::MssqlCheckConstraint;
pub use culprit_mssql::catalog::columns::MssqlColumnDefinition;
pub use culprit_mssql::catalog::foreign_keys::{MssqlForeignKey, MssqlForeignKeyAction, MssqlForeignKeyColumn};
pub use culprit_mssql::catalog::index_operations::{MssqlIndexCounter, MssqlIndexIdentity, MssqlIndexOperations};
pub use culprit_mssql::catalog::indexes::{
    MAX_CURRENT_MSSQL_INDEX_ROWS, MAX_MSSQL_CONFIGURATION_PARTITIONS, MAX_MSSQL_INDEX_COLUMNS, MssqlColumnstoreColumn,
    MssqlColumnstoreConfiguration, MssqlIndexConfiguration, MssqlIndexParentKind, MssqlIndexSnapshot, MssqlIndexUsage,
    MssqlIndexUsageCounters, MssqlIndexedViewCatalog, MssqlPartitionCompression, MssqlStoredIndexOptions,
    mssql_index_rows_are_consistent,
};
pub use culprit_mssql::catalog::missing_indexes::MssqlMissingIndexSnapshot;
pub use culprit_mssql::catalog::objects::MssqlCatalogObject;
pub use culprit_mssql::catalog::partitions::MssqlPartitionBoundary;
pub use culprit_mssql::catalog::statistics::MssqlStatisticsSnapshot;
pub use culprit_mssql::catalog::tables::{
    MssqlFullTextChangeTracking, MssqlFullTextIndex, MssqlTableFullText, MssqlTableSizeSource, MssqlTableSnapshot,
    MssqlTableStorageConfiguration, MssqlTableTemporalConfiguration,
};
pub use culprit_mssql::catalog::triggers::MssqlDmlTrigger;
pub use culprit_mssql::operations::persistent_versions::{MssqlPersistentVersionStore, MssqlVersionCleanupSweep};
pub use culprit_mssql::operations::queues::{QueueKind, QueueSample};
pub use culprit_mssql::operations::transactions::{MssqlCleanupHorizon, MssqlCleanupTransaction};
pub use culprit_mssql::replication::samples::{
    MSSQL_AZURE_REPLICA_STATE_SOURCE, MssqlAzureReplicaState, MssqlReplicaDatabaseProgress,
};
pub use current_execution_profile::{
    CurrentExecutionProfileEvidence, CurrentExecutionProfileReport, ExecutionInputRows, ExecutionInputRowsUnavailable,
    ExecutionProfileAvailability, ExecutionProfileNodeEvidence, ExecutionProfileThreadEvidence, ExecutionTaskContext,
    ExecutionTaskWaitKind, ExecutionThreadRange, MAX_EXECUTION_PROFILE_PREDICATE_BYTES, MAX_EXECUTION_PROFILE_ROWS,
    MAX_PRESENTED_EXECUTION_NODES, MssqlCurrentExecutionProfilePoint, MssqlExecutionOperator, MssqlExecutionOperators,
    MssqlExecutionOperatorsUnavailable, MssqlExecutionProfiles, MssqlExecutionProfilesUnavailable,
    MssqlExecutionRelationalInputs, MssqlOperatorThreadCounters, MssqlOperatorThreadProfile, MssqlParallelExchangeWait,
    MssqlSelectedWorkerPoint, OutputRowsSoFar, ParallelOperatorContext, ParallelOperatorContextGap,
    ParallelOperatorObservation, execution_profile_fits_source,
};
pub(crate) use database_properties::database_properties_point_fits_source;
pub use database_properties::database_properties_read;
pub use database_properties::{
    DATABASE_PROPERTIES_SOURCE, DatabasePropertiesObservation, DatabasePropertiesRead, DatabasePropertyCode,
    DatabasePropertyCodeKind, DatabasePropertyState, MssqlDatabaseReplicaRole, MssqlDatabaseReplicaRoleSource,
    MssqlDatabaseReplicaRoleUnavailable,
};
pub use full_text_populations::full_text_point_fits_source;
pub use full_text_populations::{
    MAX_FULL_TEXT_POPULATIONS, MSSQL_FULL_TEXT_POPULATIONS_SOURCE, MssqlFullTextPopulation,
    MssqlFullTextPopulationMetadata, MssqlFullTextPopulationTarget, full_text_population_context,
    full_text_population_header_is_valid,
};
pub use hyperscale_log_components::{
    HYPERSCALE_LOG_COMPONENTS_SOURCE, HyperscaleLogComponent, HyperscaleLogComponentRead,
    MAX_HYPERSCALE_LOG_COMPONENT_ROWS,
};
pub(crate) use hyperscale_log_components::{component_fits_source, component_read};
pub use hyperscale_replicas::{MSSQL_HYPERSCALE_REPLICAS_SOURCE, MssqlHyperscaleReplica, MssqlReplicationScope};
pub(crate) use instance_resources::instance_resource_point_fits_source;
pub use instance_resources::instance_resource_read;
pub use instance_resources::{
    INSTANCE_RESOURCES_SOURCE, InstanceResourceRead, MAX_INSTANCE_RESOURCE_GRANT_REQUESTS,
    MAX_INSTANCE_RESOURCE_PENDING_IOS, MAX_INSTANCE_RESOURCE_SCHEDULERS, MAX_INSTANCE_RESOURCE_WAITING_TASKS,
    MssqlInstanceMemoryPoint, MssqlInstanceResourceObservation, MssqlInstanceSchedulerPoint, MssqlIoWaitPoint,
    MssqlPendingIoPoint,
};
pub use memory_failures::{
    MAX_MEMORY_FAILURE_JSON_UTF16, MAX_MEMORY_FAILURE_OBSERVATIONS, MemoryFailureJsonDocument,
    MemoryFailureJsonQualification, MemoryFailureSnapshot, MssqlOutOfMemoryObservation,
};
pub use page_waits::{
    MAX_PAGE_TASK_HOLDER_ROWS, MAX_PAGE_WAIT_OBSERVATIONS, MAX_PAGE_WAIT_WRITE_ACCESSES,
    MAX_PAGE_WAIT_WRITER_CANDIDATES, MSSQL_SHARED_TEMPDB_DATABASE_KIND, MSSQL_TEMPDB_PRIMARY_FILE_KIND,
    MappedPageTarget, MssqlPageTaskHolder, MssqlPageTaskHolderPoint, MssqlPageTaskIdentity, MssqlPageTaskWait,
    MssqlPageWriteAccess, MssqlPageWritePlanProof, PageHeaderFacts, PageIndexOperationRelation, PageIndexOperations,
    PageTargetIdentityBasis, PageTargetScope, PageTaskHolderFocus, PageTaskHolderObservation, PageTaskHolderRelation,
    PageTaskHolderTargetCheck, PageWaitAddress, PageWaitObject, PageWaitObservation, PageWaitObservedWait,
    PageWaitRecheck, PageWaitRelation, PageWaitRequestState, PageWaitResolution, PageWaitSnapshot, PageWaitTargetKind,
    PageWaitWriterCandidate, PageWaitWriterFocus, PageWaitWriterObservation, PageWaitWriterRequest, PageWriteOperation,
    PageWriterRelation, PageWriterTargetState, classify_sql_server_page_header, page_wait_fits_source,
    same_sql_server_page,
};
pub(super) use pool_current::mssql_pool_current_rejects_operational;
pub use pool_current::{
    MAX_MSSQL_POOL_MEMBERS, MAX_MSSQL_POOL_SCOPE_BYTES, MSSQL_POOL_CURRENT_SOURCE, MSSQL_POOL_OPERATIONAL_SOURCE,
    MSSQL_POOL_OPERATIONAL_SOURCES, MssqlPoolCurrentAuthority, MssqlPoolCurrentPoint, MssqlPoolNativeAuthority,
    MssqlPoolNativeLimitation, MssqlPoolNativeMember, MssqlPoolNativeScope, MssqlPoolOperationalRead,
    MssqlPoolScopeQualification, mssql_pool_current_authority, mssql_pool_operational_candidate,
    operational_qualification, settings,
};
pub(crate) use pool_current::{pool_accepts_operational, pool_authority_matches_snapshot};
pub use relational_input_proof::{
    MAX_MSSQL_RELATIONAL_INPUT_BINDINGS, MAX_MSSQL_RELATIONAL_INPUT_PROOF_BYTES, MssqlRelationalInputBinding,
    MssqlRelationalInputProof, bind_cached_relational_inputs, bind_execution_relational_inputs,
    bind_retained_relational_inputs, cached_plan_proofs_match, cached_relational_inputs_match,
    execution_relational_inputs_match, retained_plan_proofs_match, retained_relational_inputs_match,
    source_supports_relational_inputs,
};
pub(crate) use request_resources::request_grant_fits_source;
pub use request_resources::{
    ExecutionGrantObservation, ExecutionGrantQueue, ExecutionGrantResourceObservation, ExecutionGrantState,
    GrantStatementRelationship, MAX_REQUEST_MEMORY_OBSERVATIONS, MssqlStoredTempdbDataLimits,
    MssqlWorkloadGroupTempdbObservation, RequestGrantAssociation, RequestMemorySnapshot,
    request_memory_acquisition_context,
};
pub use sources::MSSQL_REPLICATION_STATE_SOURCE;
pub(crate) use storage::database_file_fits_source;
pub use storage::{MssqlDatabaseFile, MssqlDatabaseFileProfile, StorageFileSizeBasis};
pub(crate) use suspect_pages::retained_suspect_pages_from_captured;
pub use suspect_pages::{
    SUSPECT_PAGES_CAPTURE, retained_suspect_pages, suspect_page_context, suspect_page_observation, suspect_page_sample,
    suspect_pages_header_is_valid,
};
pub use table_memory::table_memory_point_fits_source;
pub use table_memory::{
    MSSQL_TABLE_MEMORY_SOURCE, MssqlTableMemory, MssqlTableMemoryMetadata, table_memory_context,
    table_memory_header_is_valid,
};
pub use tempdb_metadata_memory::{
    MAX_MSSQL_TEMPDB_METADATA_CONSUMERS, MSSQL_TEMPDB_METADATA_CONSUMER_KIND, MSSQL_TEMPDB_METADATA_CONSUMERS,
    MSSQL_TEMPDB_METADATA_EDITIONS, MSSQL_TEMPDB_METADATA_FEATURE_KIND, MSSQL_TEMPDB_METADATA_MIN_MAJOR,
    TempdbMetadataConsumer, TempdbMetadataFeature, tempdb_metadata_memory_owner_is_qualified,
    tempdb_metadata_memory_source_is_valid,
};
pub use tuning::{NativeForcedPlan, NativeQueryHint, NativeTuningRecommendation, TuningPlanStatistics};
pub use worker_starvation::{
    MAX_PRESENTED_WORKER_ACTORS, MAX_WORKER_REQUESTS, MAX_WORKER_TASKS, MAX_WORKER_WAITERS, MssqlWorkerBinding,
    MssqlWorkerRequest, MssqlWorkerStarvationPoint, MssqlWorkerTask, MssqlWorkerWait, WorkerBlockingContribution,
    WorkerContribution, WorkerContributionKind, WorkerStarvationEvidence, WorkerStarvationReport, mssql_lock_wait_type,
    worker_point_fits_source, worker_starvation_evidence,
};
pub(super) use worker_starvation::{original_worker_queue_matches, positive_worker_queue};

pub(in crate::telemetry) fn is_valid_source_snapshot_selection(
    subject: &CollectionSubject,
    dataset: SnapshotDataset,
    source: &str,
) -> bool {
    dataset == SnapshotDataset::Settings
        && source == MSSQL_POOL_SETTINGS_SOURCE
        && (matches!(subject, CollectionSubject::Database)
            || matches!(
                subject,
                CollectionSubject::Shared { resource }
                    if resource.engine == crate::engine_ids::MSSQL && resource.kind == SharedResourceKind::Pool
            ))
}

pub(in crate::telemetry) fn counter_set_fits_source(
    sample: &NativeCounterSet,
    row: &crate::Observation,
    source: &CollectionDescription,
) -> Result<bool> {
    if cpu_pool_candidate(sample) || cpu_history_candidate(sample) {
        return Ok(false);
    }
    if numa_node_candidate(sample) {
        return Ok(numa_node_header_is_valid(source)
            && MssqlNumaNodePoint::from_sample(sample).is_ok_and(|point| row.source == point.kind().source()));
    }
    if database_performance_candidate(sample) {
        return Ok(database_performance_sample_fits_source(sample, source));
    }
    if resource_governor_candidate(sample) {
        return Ok(
            row.source == crate::source_id::PERFORMANCE_COUNTERS && resource_governor_fits_source(sample, source)
        );
    }
    if sample.identity.qualifiers.get("kind").map(String::as_str) == Some(MSSQL_PROCESS_CPU_KIND) {
        return Ok(row.source == crate::source_id::PROCESSOR_TOPOLOGY
            && MssqlProcessCpuPoint::from_original(sample, &source.snapshot_read_context()?).is_ok());
    }
    Ok(true)
}

pub(in crate::telemetry) fn page_wait_tasks_selection(
    activity: DiagnosticCaptureRef,
    original_context: Box<NativeReadContext>,
    original_requests: Vec<ActivityRequestSelector>,
) -> CollectionSelection {
    crate::facts::mssql::page_wait_tasks_selection(activity, original_context, original_requests)
}

impl PageWaitWriterFocus {
    pub fn selection(&self) -> CollectionSelection {
        crate::facts::mssql::page_wait_writers_selection(Box::new(self.clone()))
    }
}

impl PageTaskHolderFocus {
    pub fn selection(&self) -> CollectionSelection {
        crate::facts::mssql::page_task_holders_selection(Box::new(self.clone()))
    }
}

mod grants;
pub use grants::{StatementGrantSnapshot, StatementGrantStatistics};

mod wait_counter_snapshot;
pub use wait_counter_snapshot::{MAX_WAIT_COUNTER_OBSERVATIONS, WaitCounterSnapshot};
