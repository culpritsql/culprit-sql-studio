//! Bounded source observations. Export completeness describes reads, never atomicity or proven source continuity.

pub use culprit_protocol::{CollectedFile, CollectionStatus, NativeRecordIdentity, TelemetryRange};
pub type CollectionManifest = culprit_protocol::CollectionManifest<
    CollectionRequest,
    DiagnosticInvestigationLineage,
    CollectionDescription,
    ReadWorkMetrics,
>;

impl culprit_protocol::ManifestInvestigation<CollectionRequest, CollectionDescription>
    for DiagnosticInvestigationLineage
{
    type Intent = DiagnosticInvestigationIntent;

    fn intent(&self, request: &CollectionRequest) -> Result<Self::Intent> {
        self.intent_for_request(request)
    }

    fn validate_source(source: &CollectionDescription, request: &CollectionRequest) -> Result<()> {
        source.matches_request(request)
    }
}

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use crate::derived_diagnosis::{
    DERIVED_DIAGNOSIS_SOURCE, DerivedAttributionStatus, DerivedCaller, DerivedCatalogProvenance, DerivedCatalogTime,
    DerivedCausalRole, DerivedCausalRoleKind, DerivedCause, DerivedChange, DerivedChangeEvaluation,
    DerivedCheckEvaluation, DerivedContextIssue, DerivedDiagnosis, DerivedDiagnosisCounts, DerivedDiagnosisDescription,
    DerivedDisplayContext, DerivedFinding, DerivedFindingAssessment, DerivedFindingEvaluations, DerivedFindingScope,
    DerivedGuidance, DerivedIncident, DerivedIncidentQuery, DerivedInputReference, DerivedInputRole,
    DerivedOutputCoverage, DerivedOutputCoverageSet, DerivedOutputGap, DerivedQuery, DerivedQueryIdentity,
    IncidentDatabaseSelector, MAX_DERIVED_CAPTURES, MAX_DERIVED_CHECK_STATES, MAX_DERIVED_EVALUATION_BYTES,
    MAX_DERIVED_OUTPUT_BYTES, MAX_DERIVED_QUERIES, MAX_DERIVED_RECORD_BYTES, MAX_DERIVED_REFERENCES, MAX_DERIVED_ROWS,
    MAX_DERIVED_SQL_BYTES,
};
// Concrete legacy read types remain below their existing names in this module.
pub use crate::observation::{Observation, ObservationBody, ObservationWindow, SourceId};
use crate::{DatabaseIdentity, Error, ErrorCode, Result, t};
pub use culprit_model::time::{SourceContinuity, TelemetryInterval};
pub use culprit_protocol as protocol;
pub use culprit_protocol::{
    CapturedRead, CapturedReadFields, CollectionBudget, CollectionDescriptionFields, CollectionReadFields,
    CollectionRequestFields, DatasetFields, EngineTypes, MAX_CURSOR_BYTES, MAX_HISTORY_WINDOW_SECONDS,
    ObservationFrame, Sample, SelectionFields, SettledSession, SourceCompletionFields, SourceShutdown,
    TelemetrySemantics, TelemetryStream, confirm_shutdown,
};
pub(crate) use storage::{storage_name, storage_time};

#[doc(hidden)]
pub mod publication;

mod primitives;
pub use primitives::{
    ActivityClient, CollectionStop, ConfiguredConnectionIdentity, ConfiguredConnectionIdentityExt, DatabaseIdentityExt,
    MAX_NATIVE_FAILURE_OBSERVATIONS, MssqlCatalogIndexColumn, MssqlObjectIdentity, ObservationBounds, OutboxProblem,
    ReportedMssqlAgentStep, TIMESCALE_FRESHNESS_OPTION, canonical_time, digest, parse_utc_instant, valid_digest,
};
pub(crate) use primitives::{
    exact_counter, mssql_agent_tsql_step, positive_id, scoped_id, valid_counter, valid_key, valid_reset,
    valid_utc_instant,
};

mod activity;
mod activity_census;
pub mod family_activity;
pub use activity_census::ActivityCensusRead;
pub(crate) mod activity_frame;
mod admission;
mod blocking;
mod cached_statements;
mod capture_files;
pub use capture_files::BuiltinCaptureFiles;
mod captured_operational_read;
mod captured_reference;
mod captured_snapshot;
pub use captured_operational_read::{
    CapturedOperationalRead, MAX_RECORDED_OPERATIONAL_READS, RecordedOperationalRead, append_recorded_operational_read,
};
pub use captured_reference::{
    CapturedPosition, CapturedReadBinding, CapturedReadRef, CapturedRecordReference, CapturedStreamRows,
};
pub use captured_snapshot::{CapturedSnapshotOrigin, CapturedSnapshotPosition};
mod catalog;
pub(crate) use catalog::MssqlDefinitionFact;
mod collection_activity;
mod collection_references;
pub use collection_activity::ActivityRecords;
pub use collection_references::ObservationReferences;
mod counter_history;
mod counters;
mod current_request_work;
mod definitions;
mod delivery;
pub mod diagnostic_custody;
mod diagnostic_focus;
pub(crate) use diagnostic_focus::MssqlFocusFact;
mod diagnostic_observation;
mod diagnostics;
mod discovery;
mod events;
mod export;
mod fleet;
mod focus;
mod focused_request;
mod identity;
mod investigation_events;
mod investigations;
mod io;
mod jobs;
mod maintenance_progress;
mod memory_clerks;
pub use memory_clerks::{MEMORY_CLERK_NATIVE_OBJECT, memory_clerk_candidate, memory_clerk_source_is_valid};
mod monitor;
mod monitoring;
mod mssql;
mod mysql;
pub(crate) use crate::facts::ClickHouseInvestigationSelection;
pub use culprit_clickhouse_knowledge::evidence::{
    CLICKHOUSE_INCIDENT_SOURCES, CLICKHOUSE_MAX_PLAN_NODES, CLICKHOUSE_NODE_SOURCE, CLICKHOUSE_OPERATIONAL_SOURCE,
    CLICKHOUSE_PART_CONTEXT_US, CLICKHOUSE_PART_RETENTION_SOURCE, CLICKHOUSE_PLAN_COMPARISON_SOURCE,
    CLICKHOUSE_PRESSURE_SOURCE, CLICKHOUSE_PRESSURE_WINDOW_MINUTES, CLICKHOUSE_PROFILE_EVENTS,
    CLICKHOUSE_REGRESSION_DELTA_MS, CLICKHOUSE_REGRESSION_FACTOR, CLICKHOUSE_REGRESSION_MIN_RUNS,
    CLICKHOUSE_SLOW_VIEW_MS, CLICKHOUSE_WORKER_POOL_MINUTES, CLICKHOUSE_WORKER_POOL_SOURCE, ClickHouseActivityMinute,
    ClickHouseAsyncInsert, ClickHouseDiskSpace, ClickHouseDistributedQueue, ClickHouseDistributedRegression,
    ClickHouseExecution, ClickHouseExecutionPressure, ClickHouseFailure, ClickHouseIncident, ClickHouseInsertFailures,
    ClickHouseInvestigation, ClickHouseMerge, ClickHouseMutation, ClickHouseNodeMinute, ClickHouseNodePressure,
    ClickHouseObservation, ClickHouseOperatorShape, ClickHousePartEvent, ClickHousePartRetention, ClickHouseParts,
    ClickHousePartsMinute, ClickHousePlanComparison, ClickHousePopulation, ClickHousePostponement,
    ClickHousePressureEvent, ClickHousePressureMetric, ClickHouseQueryFamily, ClickHouseQueryResources,
    ClickHouseQuerySample, ClickHouseReplica, ClickHouseReplicationTask, ClickHouseRequestIdentity,
    ClickHouseViewEvent, ClickHouseWorkerExecution, ClickHouseWorkerPoolMinute, ClickHouseWorkerPoolWindow,
    MIN_PRESSURE_EXECUTION_MS, OBSERVATION_SOURCES, clickhouse_profile_events, identity_key, valid_clickhouse_endpoint,
};
pub use culprit_protocol::{FileFeedPosition, FileFeedRange};
#[cfg(test)]
pub(in crate::telemetry) use mssql::compiler_admission;
pub(in crate::telemetry) use mssql::worker_starvation;
pub use mssql::{
    CACHED_RUNTIME_READ_SOURCE, CONFIGURED_LOG_RATES_SOURCE, CacheEntryMemoryFocus, CacheEntryStatement,
    CacheKeyAttribute, CachedRuntimeRead, CachedRuntimeReadOrigin, CleanupSnapshot, CompilationBaseline,
    CompilationCounterPoint, CompilationSnapshot, CompilerAdmissionReferences, CompilerAdmissionSnapshot,
    CompilerGatewayFacts, CompilerWaiterObservation, ConfiguredLogRateLimits, ConfiguredLogRateRead,
    CurrentExecutionProfileEvidence, CurrentExecutionProfileReport, DATABASE_PROPERTIES_SOURCE,
    DatabasePropertiesObservation, DatabasePropertiesRead, DatabasePropertyCode, DatabasePropertyCodeKind,
    DatabasePropertyState, ExecutionGrantObservation, ExecutionGrantQueue, ExecutionGrantResourceObservation,
    ExecutionGrantState, ExecutionInputRows, ExecutionInputRowsUnavailable, ExecutionProfileAvailability,
    ExecutionProfileNodeEvidence, ExecutionProfileThreadEvidence, ExecutionTaskContext, ExecutionTaskWaitKind,
    ExecutionThreadRange, GrantStatementRelationship, HYPERSCALE_LOG_COMPONENTS_SOURCE, HyperscaleLogComponent,
    HyperscaleLogComponentRead, INSTANCE_RESOURCES_SOURCE, InstanceResourceRead, MAX_CACHE_ENTRY_STATEMENTS,
    MAX_CACHE_KEY_ATTRIBUTES, MAX_CACHE_KEY_VALUE_BYTES, MAX_CLEANUP_OBSERVATIONS, MAX_COLUMNSTORE_ROWGROUPS,
    MAX_COMPILATION_BASELINE_BYTES, MAX_COMPILER_GATEWAYS, MAX_CURRENT_MSSQL_INDEX_ROWS,
    MAX_EXECUTION_PROFILE_PREDICATE_BYTES, MAX_EXECUTION_PROFILE_ROWS, MAX_FOCUSED_COMPILER_GATEWAYS,
    MAX_FULL_TEXT_POPULATIONS, MAX_HYPERSCALE_LOG_COMPONENT_ROWS, MAX_INSTANCE_RESOURCE_GRANT_REQUESTS,
    MAX_INSTANCE_RESOURCE_PENDING_IOS, MAX_INSTANCE_RESOURCE_SCHEDULERS, MAX_INSTANCE_RESOURCE_WAITING_TASKS,
    MAX_MEMORY_FAILURE_JSON_UTF16, MAX_MEMORY_FAILURE_OBSERVATIONS, MAX_MSSQL_BACKUP_HISTORY_ROWS,
    MAX_MSSQL_CDC_ERROR_ROWS, MAX_MSSQL_CDC_SCAN_ROWS, MAX_MSSQL_CHANGE_FEED_ERROR_ROWS,
    MAX_MSSQL_CHANGE_FEED_SCAN_ROWS, MAX_MSSQL_CONFIGURATION_PARTITIONS, MAX_MSSQL_CURRENT_TYPE_COLUMNS,
    MAX_MSSQL_CURRENT_TYPE_INDEX_COLUMNS, MAX_MSSQL_CURRENT_TYPE_INDEXES, MAX_MSSQL_CURRENT_TYPE_PARAMETERS,
    MAX_MSSQL_CURRENT_TYPE_SCHEMA_BYTES, MAX_MSSQL_CURRENT_TYPES, MAX_MSSQL_INDEX_COLUMNS,
    MAX_MSSQL_PARAMETER_CONTEXT_BYTES, MAX_MSSQL_POOL_MEMBERS, MAX_MSSQL_POOL_SCOPE_BYTES,
    MAX_MSSQL_RELATIONAL_INPUT_BINDINGS, MAX_MSSQL_RELATIONAL_INPUT_PROOF_BYTES, MAX_MSSQL_TEMPDB_METADATA_CONSUMERS,
    MAX_PAGE_TASK_HOLDER_ROWS, MAX_PAGE_WAIT_OBSERVATIONS, MAX_PAGE_WAIT_WRITE_ACCESSES,
    MAX_PAGE_WAIT_WRITER_CANDIDATES, MAX_PRESENTED_EXECUTION_NODES, MAX_PRESENTED_WORKER_ACTORS,
    MAX_QUERY_COMPILATION_OBSERVATIONS, MAX_REQUEST_MEMORY_OBSERVATIONS, MAX_WAIT_COUNTER_OBSERVATIONS,
    MAX_WORKER_REQUESTS, MAX_WORKER_TASKS, MAX_WORKER_WAITERS, MSSQL_AZURE_REPLICA_STATE_SOURCE,
    MSSQL_BACKUP_HISTORY_SOURCE, MSSQL_CDC_ERRORS_SOURCE, MSSQL_CDC_SCANS_SOURCE, MSSQL_CDC_STATUS_SOURCE,
    MSSQL_CHANGE_FEED_ERRORS_SOURCE, MSSQL_CHANGE_FEED_SCANS_SOURCE, MSSQL_CHANGE_FEED_STATUS_SOURCE,
    MSSQL_COLUMNSTORE_ROWGROUPS_SOURCE, MSSQL_FULL_TEXT_POPULATIONS_SOURCE, MSSQL_HYPERSCALE_REPLICAS_SOURCE,
    MSSQL_POOL_CURRENT_SOURCE, MSSQL_POOL_OPERATIONAL_SOURCE, MSSQL_POOL_OPERATIONAL_SOURCES,
    MSSQL_REPLICATION_STATE_SOURCE, MSSQL_SHARED_TEMPDB_DATABASE_KIND, MSSQL_TABLE_MEMORY_SOURCE,
    MSSQL_TEMPDB_METADATA_CONSUMER_KIND, MSSQL_TEMPDB_METADATA_CONSUMERS, MSSQL_TEMPDB_METADATA_EDITIONS,
    MSSQL_TEMPDB_METADATA_FEATURE_KIND, MSSQL_TEMPDB_METADATA_MIN_MAJOR, MSSQL_TEMPDB_PRIMARY_FILE_KIND,
    MappedPageTarget, MemoryFailureJsonDocument, MemoryFailureJsonQualification, MemoryFailureSnapshot,
    MssqlAzureReplicaState, MssqlAzureSqlBackup, MssqlBackupFlags, MssqlBackupHistoryObservation,
    MssqlBackupHistoryProfile, MssqlBackupHistoryScope, MssqlBackupLsns, MssqlBackupRecord, MssqlBackupSoftware,
    MssqlBackupType, MssqlCacheEntryMemory, MssqlCachedDefinition, MssqlCachedPayload, MssqlCatalogObject,
    MssqlCdcData, MssqlCdcError, MssqlCdcObservation, MssqlCdcPermission, MssqlCdcScanSession, MssqlCdcStatus,
    MssqlChangeCaptureFamily, MssqlChangeCapturePoint, MssqlChangeFeedAvailability, MssqlChangeFeedData,
    MssqlChangeFeedError, MssqlChangeFeedObservation, MssqlChangeFeedScanSession, MssqlCheckConstraint,
    MssqlCleanupHorizon, MssqlCleanupTransaction, MssqlColumnDefinition, MssqlColumnstoreColumn,
    MssqlColumnstoreConfiguration, MssqlColumnstoreRowgroup, MssqlColumnstoreTarget, MssqlCompilationStage,
    MssqlCompilationTimings, MssqlCurrentExecutionProfilePoint, MssqlCurrentTableType, MssqlCurrentTypeColumn,
    MssqlCurrentTypeIndex, MssqlCurrentTypeModule, MssqlCurrentTypeParameter, MssqlCurrentTypeSchema,
    MssqlCurrentTypeSchemaExt, MssqlCurrentTypeSchemaStatus, MssqlDatabaseFile, MssqlDatabaseFileProfile,
    MssqlDatabaseReplicaRole, MssqlDatabaseReplicaRoleSource, MssqlDatabaseReplicaRoleUnavailable, MssqlDmlTrigger,
    MssqlExecutionOperator, MssqlExecutionOperators, MssqlExecutionOperatorsUnavailable, MssqlExecutionProfiles,
    MssqlExecutionProfilesUnavailable, MssqlExecutionRelationalInputs, MssqlForeignKey, MssqlForeignKeyAction,
    MssqlForeignKeyColumn, MssqlFullTextChangeTracking, MssqlFullTextIndex, MssqlFullTextPopulation,
    MssqlFullTextPopulationMetadata, MssqlFullTextPopulationTarget, MssqlHyperscaleReplica, MssqlIndexConfiguration,
    MssqlIndexCounter, MssqlIndexIdentity, MssqlIndexOperations, MssqlIndexParentKind, MssqlIndexSnapshot,
    MssqlIndexUsage, MssqlIndexUsageCounters, MssqlIndexedViewCatalog, MssqlInstanceMemoryPoint,
    MssqlInstanceResourceObservation, MssqlInstanceSchedulerPoint, MssqlIoWaitPoint, MssqlMissingIndexSnapshot,
    MssqlModuleParameters, MssqlMsdbBackup, MssqlOperatorThreadCounters, MssqlOperatorThreadProfile,
    MssqlOutOfMemoryObservation, MssqlPageTaskHolder, MssqlPageTaskHolderPoint, MssqlPageTaskIdentity,
    MssqlPageTaskWait, MssqlPageWriteAccess, MssqlPageWritePlanProof, MssqlParallelExchangeWait,
    MssqlParameterContextProof, MssqlPartitionBoundary, MssqlPartitionCompression, MssqlPendingIoPoint,
    MssqlPersistentVersionStore, MssqlPoolCurrentAuthority, MssqlPoolCurrentPoint, MssqlPoolNativeAuthority,
    MssqlPoolNativeLimitation, MssqlPoolNativeMember, MssqlPoolNativeScope, MssqlPoolOperationalRead,
    MssqlPoolScopeQualification, MssqlQueryCompilation, MssqlRelationalInputBinding, MssqlRelationalInputProof,
    MssqlReplicaDatabaseProgress, MssqlReplicationScope, MssqlRetainedPlanDefinition, MssqlSelectedWorkerPoint,
    MssqlStatisticsSnapshot, MssqlStoredIndexOptions, MssqlStoredTempdbDataLimits, MssqlTableFullText,
    MssqlTableMemory, MssqlTableMemoryMetadata, MssqlTableSizeSource, MssqlTableSnapshot,
    MssqlTableStorageConfiguration, MssqlTableTemporalConfiguration, MssqlVersionCleanupSweep, MssqlWorkerBinding,
    MssqlWorkerRequest, MssqlWorkerStarvationPoint, MssqlWorkerTask, MssqlWorkerWait,
    MssqlWorkloadGroupTempdbObservation, NativeForcedPlan, NativeQueryHint, NativeTuningRecommendation,
    OutputRowsSoFar, PageHeaderFacts, PageIndexOperationRelation, PageIndexOperations, PageTargetIdentityBasis,
    PageTargetScope, PageTaskHolderFocus, PageTaskHolderObservation, PageTaskHolderRelation, PageTaskHolderTargetCheck,
    PageWaitAddress, PageWaitObject, PageWaitObservation, PageWaitObservedWait, PageWaitRecheck, PageWaitRelation,
    PageWaitRequestState, PageWaitResolution, PageWaitSnapshot, PageWaitTargetKind, PageWaitWriterCandidate,
    PageWaitWriterFocus, PageWaitWriterObservation, PageWaitWriterRequest, PageWriteOperation, PageWriterRelation,
    PageWriterTargetState, ParallelOperatorContext, ParallelOperatorContextGap, ParallelOperatorObservation, QueueKind,
    QueueSample, RecordedChangeCaptureHistories, RequestGrantAssociation, RequestMemorySnapshot, SUSPECT_PAGES_CAPTURE,
    StatementGrantSnapshot, StatementGrantStatistics, StorageFileSizeBasis, TempdbMetadataConsumer,
    TempdbMetadataFeature, TuningPlanStatistics, WaitCounterSnapshot, WorkerBlockingContribution, WorkerContribution,
    WorkerContributionKind, WorkerStarvationEvidence, WorkerStarvationReport, backup_history_context,
    backup_history_header_is_valid, bind_cached_relational_inputs, bind_execution_relational_inputs,
    bind_retained_parameter_context, bind_retained_relational_inputs, cached_plan_proofs_match,
    cached_relational_inputs_match, cached_statement_read_id, cached_statement_read_key, cdc_header_is_valid,
    classify_sql_server_page_header, columnstore_point_fits_source, columnstore_rowgroup_context,
    columnstore_rowgroup_header_is_valid, compilation_baseline_from_observations, compilation_baseline_from_snapshot,
    compilation_counter_point, compilation_namespace, compiler_gateway_facts, configured_log_rate_read,
    execution_profile_fits_source, execution_relational_inputs_match, full_text_population_context,
    full_text_population_header_is_valid, mssql_index_rows_are_consistent, mssql_lock_wait_type,
    mssql_pool_current_authority, mssql_pool_operational_candidate, operational_qualification, page_wait_fits_source,
    parameter_context_matches_source, request_memory_acquisition_context, retained_plan_proofs_match,
    retained_relational_inputs_match, retained_suspect_pages, same_sql_server_page, source_supports_parameter_context,
    source_supports_relational_inputs, suspect_page_context, suspect_page_observation, suspect_page_sample,
    suspect_pages_header_is_valid, table_memory_context, table_memory_header_is_valid,
    tempdb_metadata_memory_owner_is_qualified, tempdb_metadata_memory_source_is_valid, valid_change_capture_header,
    worker_point_fits_source, worker_starvation_evidence,
};
pub(crate) use mssql::{
    backup_history_point_fits_source, component_fits_source, component_read, counter_set_has_valid_payload,
    counter_set_matches_source, database_file_fits_source, database_properties_point_fits_source,
    instance_resource_point_fits_source, pool_accepts_operational, pool_authority_matches_snapshot,
    qualified_backup_original, qualified_columnstore_original, request_grant_fits_source,
    retained_suspect_pages_from_captured,
};
use mssql::{binding, mssql_pool_current_rejects_operational};
pub use mssql::{
    cdc_point_fits_source, change_feed_point_fits_source, database_properties_read, full_text_point_fits_source,
    instance_resource_read, table_memory_point_fits_source,
};
pub(crate) use mysql::MetadataLockContextReceipt;
pub use mysql::{
    MARIADB_GALERA_FIELDS, MARIADB_GALERA_SOURCE, MARIADB_SERVER_UID_NAMESPACE, MARIADB_THREAD_POOL_GROUPS,
    MAX_SESSION_MEMORY_OBSERVATIONS, MYSQL_GLOBAL_STATUS_SOURCE, MYSQL_GROUP_MAX_MEMBERS, MYSQL_GROUP_MEMBERS_SOURCE,
    MYSQL_GROUP_REPLICATION_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE, MYSQL_REPLICATION_CHANNELS_SOURCE,
    MYSQL_SOURCE_PREFIX, MYSQL_TABLES_SOURCE, MariadbGaleraMetadata, MariadbGaleraPoint, MariadbThreadGroup,
    MetadataLockContextDescription, MysqlGroupMember, MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint,
    MysqlGroupStatistics, SessionMemoryContext, SessionMemoryObservation, SessionMemorySnapshot,
    bind_mariadb_thread_group, galera_context, galera_header_is_valid, galera_point_fits_source,
    group_point_fits_source, group_replication_context, group_replication_header_is_valid, mysql_telemetry_source,
};
mod native_failures;
mod native_identity;
mod native_range;
pub use native_range::NativeRange;
mod native_read_context;
mod observation;
mod outbox;
mod parallel_workers;
pub use parallel_workers::{PG_WORKERS_LAUNCHED, PG_WORKERS_REQUESTED, ParallelWorkerCounts};
mod payloads;
pub use payloads::DefinitionContentKind;
mod performance_counters;
pub use performance_counters::{
    DATABASE_PERFORMANCE_COUNTER_PROFILE, DATABASE_PERFORMANCE_NAME_PROPERTY, DATABASE_PERFORMANCE_NAME_UNITS,
    MSSQL_COMMON_COUNTER_PROFILE, MSSQL_RESOURCE_GOVERNOR_COUNTER_KIND, MSSQL_RESOURCE_GOVERNOR_COUNTER_PROFILE,
    MSSQL_RESOURCE_GOVERNOR_REQUEST_PROPERTY, MssqlResourceGovernorCounterContext, MssqlResourceGovernorCounterKind,
    MssqlResourceGovernorCounterSet, PERFORMANCE_COUNTER_CLOCK_PROPERTY, PERFORMANCE_COUNTER_PROFILE,
    PERFORMANCE_COUNTER_PROFILE_PROPERTY, PERFORMANCE_COUNTER_ROWS_PROPERTY, PERFORMANCE_COUNTER_WITHHELD_PROPERTY,
    PerformanceCounterFamily, PerformanceCounterInstances, PerformanceCounterProfile, PerformanceCounterSpec,
    RecordedPerformanceCounters, database_performance_candidate, database_performance_context,
    database_performance_header_is_valid, database_performance_name_is_admissible,
    database_performance_sample_fits_source, resource_governor_candidate, resource_governor_counter_set,
    resource_governor_fits_source, resource_governor_requested_rows, validate_database_performance_identity,
};
mod postgres;
#[cfg(test)]
pub(in crate::telemetry) use postgres::transaction_metadata;
pub use postgres::{
    CLEANUP_SLOT_ATTENTION_XIDS, CleanupHorizon, MAX_RETENTION_HOLDERS, MAX_TRANSACTION_METADATA_BACKENDS,
    MAX_TRANSACTION_METADATA_RETAINERS, POSTGRES_CLEANUP_SOURCE, POSTGRES_INDEXES_SOURCE,
    POSTGRES_INSTANCE_STATE_SOURCE, POSTGRES_OPERATIONAL_STATE_SOURCE, POSTGRES_REPLICATION_SOURCE,
    POSTGRES_SEQUENCES_SOURCE, POSTGRES_SETTINGS_SOURCE, POSTGRES_STATEMENT_COUNTERS_SOURCE,
    POSTGRES_STATEMENT_DEFINITIONS_SOURCE, POSTGRES_TABLES_SOURCE, POSTGRES_TRANSACTION_METADATA_SOURCE,
    PostgresErrorFrame, PostgresErrorInterval, PostgresErrorReading, PostgresReplicationError, PostgresSlruChange,
    PostgresSlruChangeGap, PostgresSlruCounterChange, PostgresSlruCounters, PostgresSlruKind,
    PostgresSubscriptionConflict, PostgresSubtransactionCache, PostgresTransactionMetadata, RetentionCoverage,
    RetentionHorizon, RetentionObservation, RetentionQueryContext, RetentionQueryRelationship, RetentionSnapshot,
    RetentionSourceCoverage, RetentionTransactionContext, TransactionMetadataReport, TransactionMetadataWait,
    postgres_error_history_source, postgres_error_predecessor, transaction_metadata_fits_source,
};
pub(crate) use postgres::{oldest_retention_holders, redact_transaction_metadata};
mod query_history_completion;
mod query_history_read;
pub use query_history_read::{
    CapturedQueryHistoryRead, CapturedQueryHistoryRow, MAX_CAPTURED_QUERY_HISTORY_ROWS, QueryHistoryFragment,
    RecordedQueryHistoryRead,
};
mod query_populations;
mod read_accounting;
mod read_metrics;
mod readable_secondary_recovery;
use readable_secondary_recovery::supports_readable_secondary_recovery;
pub use readable_secondary_recovery::{
    MAX_RECOVERY_PROCESSES, MAX_RECOVERY_RELATION_EDGES, MssqlReadableSecondaryRecoveryPoint, MssqlRecoveryEndpoint,
    MssqlRedoRequest, PostgresReadableSecondaryRecoveryPoint, PostgresRecoveryConflictKind, PostgresRecoveryEndpoint,
    PostgresRecoveryProcess, PostgresRecoveryRelationEdge, ReadableSecondaryRecoveryReport, RecoveryConflictChange,
    RecoveryConflictDeltaGap, RecoveryReaderEvidence, RecoveryReaderRole, postgres_recovery_fits_source,
    postgres_recovery_key, postgres_recovery_source_read,
};
pub(crate) use readable_secondary_recovery::{
    postgres_recovery_matches_answer, postgres_recovery_readers, redact_postgres_recovery,
};
mod recipe_safety;
pub use recipe_safety::{BuiltinRecipeSafety, RecipeExecutionAdmission, declared_read_fingerprint};
mod recipes;
mod replication;
mod replication_snapshot;
mod replication_trends;
mod resources;
mod retained_actual;
mod retained_plans;
mod runtime;
mod runtime_distributions;
mod settings;
mod snapshot_acquisition;
mod source_partition;
mod source_read;
use source_read::same_time;
pub use source_read::{
    CurrentExecutionPrerequisite, CurrentExecutionProfileAnswer, LocalResourceReadScope, MAX_SOURCE_READ_STAGES,
    MAX_TRANSACTION_METADATA_OBSERVATIONS, MYSQL_METADATA_LOCK_CONTEXT_SOURCE, MetadataLockContextAnswer, MssqlAnswer,
    MssqlPrerequisite, MssqlQuestion, MysqlAnswer, MysqlPrerequisite, MysqlQuestion, NativeSourceReadScope,
    OutputGrantRetentionAnswer, OutputGrantRetentionReport, OutputGrantRetentionStatus, PostgresAnswer,
    PostgresPrerequisite, PostgresQuestion, QueryCompilationAnswer, QueryCompilationGap, QueryCompilationSelection,
    ReadableSecondaryRecoveryAnswer, RelationalInputAnswer, RelationalInputGap, RelationalInputSelection,
    SharedResourceReadScope, SourceReadAnswer, SourceReadContextReuse, SourceReadExecutionScope, SourceReadFocus,
    SourceReadPrerequisite, SourceReadQuestion, SourceReadStage, SourceReadStageState, SourceReadStages,
    TemporaryResourceAnswer, TemporaryResourceContribution, TemporaryResourceMechanism, TransactionMetadataAnswer,
    TransactionMetadataContinuation, WorkerStarvationAnswer, reopen_mysql_metadata_lock_answer,
};
mod state;
mod statement_counters;
mod storage;
pub use storage::{StoragePointRef, StoragePopulation, StorageRead};
mod subject;
mod task_space;
mod temporary_work;
mod transactions;
mod tuning;
mod wait_semantics;
mod yugabyte;
use activity::counter;
pub use activity::{
    ActivityBlockingStatus, ActivityCondition, ActivityCounters, ActivityDetailStatus, ActivityEvidence, ActivityKey,
    ActivityObservation, ActivityPolicy, ActivityPopulation, ActivityProgress, ActivityReferenceCoverage,
    ActivityScopeBasis, ActivitySessionContext, ActivitySnapshotDescription, ActivityWait, ActivityWaitClass,
    ActivityWaitOwner, BlockingContextSelection, BlockingObservation, MAX_ACTIVITY_LOCK_RESOURCES,
    MssqlIdleSessionConnection, MssqlSessionContext, MssqlSessionTimeTokens, MysqlSessionContext,
    NativeActivityIdentity, PostgresSessionContext, RequestResourceCounters, SessionLifecycle, SessionNativeContext,
    TransactionWaitOwner, UnknownWaitOwner,
};
pub use activity_frame::{ActivityFrameEvidence, ActivityFrameRow, MAX_ACTIVITY_FRAME_OBSERVATIONS};
pub use admission::{CollectionAdmissionRecord, CollectionAdmissionStatus, ConnectionTestKind, SourceAdmissionRoute};
pub use blocking::{
    ActivityBlockingFocusResult, BlockingClosureDescription, BlockingClosureStatus, BlockingRequestState,
    MAX_BLOCKING_DEPTH, MAX_BLOCKING_LOOKUPS, MAX_BLOCKING_PARTICIPANTS,
};
pub use cached_statements::{
    CachedCounterDistribution, CachedRuntimeMetric, CachedStatementContext, CachedStatementIdentity,
    CachedStatementRuntime,
};
pub use catalog::{
    CatalogExpression, MAX_CATALOG_EXPRESSION_BYTES, MssqlCatalogAvailability, MssqlConstraintIssueFields,
    MssqlIndexPresentation, NativeCatalogCounters, NativeCatalogDefinition, ObjectDefinitionFact,
    ObjectDefinitionRecord,
};
pub use counter_history::{
    CounterIncidentFrame, CounterIncidentInterval, MYSQL_DIGEST_SOURCE, MysqlConnectionRefusalInterval,
    MysqlDigestFrame, MysqlDigestReading, MysqlDigestRegression, MysqlOperationalFrame, MysqlStatusReading,
    counter_history_barrier, counter_history_depth, counter_history_namespace, counter_history_predecessor,
    counter_history_predecessors, counter_history_series_key, counter_history_source,
};
pub use counters::{
    CounterNature, CounterRatioGap, CounterRatioIssue, CounterRatioKind, CounterRatioSupport, CounterUnit,
    MAX_MSSQL_CPU_OBSERVATIONS, MAX_MSSQL_CPU_POOLS, MAX_MSSQL_PROCESSOR_OBSERVATIONS, MAX_MSSQL_SCHEDULERS,
    MAX_NATIVE_COUNTERS, MSSQL_CPU_HISTORY_KIND, MSSQL_CPU_HISTORY_OBJECT, MSSQL_CPU_HISTORY_SOURCE,
    MSSQL_CPU_NODES_SOURCE, MSSQL_CPU_POOL_KIND, MSSQL_CPU_POOL_OBJECT, MSSQL_CPU_POOLS_SOURCE,
    MSSQL_CPU_PROFILE_SOURCE, MSSQL_MEMORY_NODES_SOURCE, MSSQL_NUMA_NODES_SOURCE, MSSQL_PROCESS_CPU_COUNTERS,
    MSSQL_PROCESS_CPU_KIND, MSSQL_PROCESS_CPU_OBJECT, MSSQL_SCHEDULER_FIELDS, MSSQL_SCHEDULER_OBJECT,
    MssqlCpuHistoryPoint, MssqlCpuPoolPoint, MssqlNativeField, MssqlNativeFieldKind, MssqlNativeFieldRoster,
    MssqlNativeFieldValue, MssqlNumaNodeKind, MssqlNumaNodePoint, MssqlProcessCpuPoint, MssqlSchedulerPoint,
    NativeCounterRatio, NativeCounterSample, NativeCounterSet, cpu_history_candidate, cpu_pool_candidate,
    cpu_profile_header_is_valid, cpu_profile_observation_fits, numa_node_candidate, numa_node_header_is_valid,
    scheduler_candidate,
};
pub use culprit_model::identity::{SharedResourceIdentity, SharedResourceKind};
pub use culprit_protocol::SourcePartition;
pub use culprit_protocol::{CollectionSubject, CollectionTarget};
pub use culprit_protocol::{NativeReadContext, ObservationReadContext};
pub use current_request_work::{
    CurrentRequestWorkProfile, CurrentRequestWorkSnapshot, MAX_CURRENT_REQUEST_WORK_PLAN_BYTES,
    MAX_CURRENT_REQUEST_WORK_SQL_BYTES, MssqlCurrentPlanUnavailable, MssqlCurrentRequestPlan, MssqlCurrentRequestWork,
    MssqlCurrentRequestWorkObservation, MysqlCurrentRequestWork, MysqlCurrentRequestWorkObservation, MysqlStageEvent,
    MysqlStageObservation, MysqlStageUnavailable, PostgresCopyCommand, PostgresCopyIo, PostgresCopyProgress,
    PostgresCopyWorkObservation, bind_mysql_request_work, bind_postgres_copy, mssql_request_statement_identity,
    mssql_request_work_fits_source, mssql_request_work_observation, mysql_request_work_fits_source,
    postgres_copy_fits_source,
};
pub(crate) use current_request_work::{
    mssql_request_work_matches_result, mysql_request_work_matches_result, postgres_copy_matches_result,
};
pub(crate) use current_request_work::{request_work_fits_source, request_work_matches_result};
pub(crate) use definitions::plan_for_profile;
pub use definitions::{
    DefinitionCoverage, DefinitionPayload, NativePlanIdentity, NativePlanIdentityExt, NativeQueryIdentity,
    NativeQueryIdentityExt, PayloadUnavailable, PlanDefinition, QueryDefinition, REDACTION_VERSION, ReferenceCoverage,
    StatementOrigin, plan_in, query_store_database_namespace, query_store_query_identity_is_complete,
    query_store_query_incarnation_key,
};
pub use delivery::{DeliveryBacklog, DeliveryEntry, DeliveryPhase, DeliveryProblem, QuarantineCounts};
pub use diagnostic_focus::{
    DiagnosticCompilerRow, DiagnosticCurrentRequestWorkRow, DiagnosticFocusRow, DiagnosticFocusUpdate,
    DiagnosticMemoryRow, DiagnosticPageTaskHolderRow, DiagnosticPageWriterRow, FocusedAnalysis, FocusedAnalysisInput,
    ReferencedObservation, analyze_diagnostic_blocking, analyze_diagnostic_compilation_admission,
    analyze_diagnostic_current_request_work, analyze_diagnostic_focus, analyze_diagnostic_focus_with_intent,
    analyze_diagnostic_memory, analyze_diagnostic_page_task_holders, analyze_diagnostic_page_writers,
};
pub use diagnostic_observation::{
    DiagnosticActivityRow, DiagnosticObservationUpdate, DiagnosticOriginalEvidence, DiagnosticOriginalRow,
    ReplicationHistoryFrame, ReplicationPressureFrame, RetainedDiagnosticRoute, observe_diagnostic_activity,
    observe_diagnostic_original, observe_diagnostic_page_task,
};
pub use diagnostics::{
    ClickHouseOriginalCondition, CompilationAdmissionReport, DIAGNOSTIC_CONTROLLER_VERSION, DIAGNOSTICS_SOURCE,
    DiagnosticAnalysisIssue, DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticCheckpoint,
    DiagnosticCheckpointPart, DiagnosticEpisode, DiagnosticEvidenceRef, DiagnosticInputIneligibility,
    DiagnosticInputQualification, DiagnosticLifecycle, DiagnosticOriginalCondition, DiagnosticPopulation,
    DiagnosticRecoveryProof, DiagnosticReport, DiagnosticRevision, DiagnosticScope, DiagnosticSignal,
    DiagnosticSourceKind, MAX_DIAGNOSTIC_EPISODES, MAX_DIAGNOSTIC_INPUTS, MysqlPurgedGtids, OriginalIncidentDetail,
    OriginalObservationVerdict, PageFocusPrerequisite, PageSelectionPrerequisite, PostgresCleanupPin, ProviderIncident,
    ProviderIncidentSource, ReplicationIncident, ReportActivityEvidence, diagnostic_baseline_can_resolve,
    diagnostic_original_input_qualification, diagnostic_original_observed_until, diagnostic_original_source_kind,
    mysql_purged_gtids_from_observation, original_revision,
};
use diagnostics::{OriginalCaptureClassifier, positive, validate_canonical_record};
pub use discovery::{
    IntervalDiscoveryPage, IntervalDiscoveryRequest, MAX_INTERVAL_DISCOVERY_ROWS, MAX_INTERVAL_DISCOVERY_SECONDS,
};
pub use events::{DeadlockEvent, EventHistoryDescription};
pub use fleet::{
    FleetCollectionEvent, FleetGap, FleetGapPage, FleetGapReason, FleetInventory, FleetSchedule, FleetSummary,
    FleetTarget, FleetWork, MAX_FLEET_TARGETS, MAX_HISTORY_LOOKBACK_SECONDS, MAX_TARGET_SCHEDULES, ScheduledCollection,
};
pub use focus::{
    ActivityCompilationAdmissionFocusResult, ActivityRequestFocus, ActivityRequestMemoryFocusResult,
    ActivityRequestSelector, ActivityWaitFocus, ActivityWaitFocusResult, CompilationAdmissionMembership,
    DiagnosticFocus, DiagnosticFocusPlan, FocusSourceState, MssqlDiagnosticFocus, MssqlFocusedRecipeKind,
    PageWaitFocusPlan, RecordedExecutionFocus, RecordedExecutionLookup, RequestMemoryMembership,
    plan_page_task_holder_focus, plan_page_wait_writer_focus, supports_page_wait_writers,
};
pub(crate) use focused_request::focused_request_coverage_fits_context;
pub use focused_request::{
    FocusedRequestBinding, FocusedRequestMembership, FocusedRequestResult, MAX_FOCUSED_REQUEST_OBSERVATIONS,
    focused_request_original_scope_matches, focused_request_scope_changed,
};
pub use identity::{EXPORT_FORMAT_VERSION, ExportedRecord, REPRESENTATION_VERSION, batch_id, postgres_activity_epoch};
pub use investigation_events::{
    DiagnosticAttemptReceipt, DiagnosticInvestigationEvent, DiagnosticInvestigationOutcome,
};
pub use investigations::{
    DiagnosticExecutionBinding, DiagnosticInvestigationIntent, DiagnosticInvestigationLineage, DiagnosticSharedOwner,
    RecipeCostReceipt, RecipeCostScope, qualification_component_is_valid,
};
pub use io::{FileIoCounters, FileSize, FileSizeLimit};
pub use jobs::{
    MAX_MSSQL_AGENT_JOB_OBSERVATIONS, MAX_MSSQL_AGENT_LABEL_BYTES, MAX_MSSQL_AGENT_SERVICES,
    MAX_MYSQL_SCHEDULED_EVENTS, MAX_TIMESCALE_CONTINUOUS_AGGREGATE_ROWS, MAX_TIMESCALE_JOB_LABEL_BYTES,
    MAX_TIMESCALE_JOB_OBSERVATIONS, MSSQL_AGENT_CONTEXT_SOURCE, MSSQL_AGENT_HISTORY_SOURCE, MSSQL_AGENT_JOBS_SOURCE,
    MSSQL_AGENT_SOURCES, MSSQL_AGENT_STEPS_SOURCE, MYSQL_SCHEDULED_EVENTS_SOURCE, MssqlAgentAccess,
    MssqlAgentAvailability, MssqlAgentCapability, MssqlAgentContext, MssqlAgentContextBound, MssqlAgentHistory,
    MssqlAgentJob, MssqlAgentJobActivity, MssqlAgentJobsMetadata, MssqlAgentJobsSnapshot, MssqlAgentMetadataRecheck,
    MssqlAgentObject, MssqlAgentService, MssqlAgentSession, MssqlAgentStep, MssqlAgentVisibility,
    MysqlEventCatalogLayout, MysqlEventSchedulerSetting, MysqlEventStatus, MysqlEventType, MysqlEventsMetadata,
    MysqlEventsSnapshot, MysqlScheduledEvent, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_HISTORY_HOURS,
    TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE, TimescaleContinuousAggregate, TimescaleInvalidation,
    TimescaleJobLastRun, TimescaleJobPoint, TimescaleJobProcedure, TimescaleJobProcedureOrigin, TimescaleJobRun,
    TimescaleJobRunVisibility, TimescaleJobRunWindow, TimescaleJobState, TimescaleJobStatistics, TimescaleJobTimestamp,
    TimescaleJobViewCapability, TimescaleJobViewKind, TimescaleJobViewState, TimescaleJobsMetadata,
    TimescaleJobsSnapshot, TimescaleMaterialization, TimescaleMaterializationObjective, TimescaleRelationLabel,
    TimescaleReportedJobProcedure, TimescaleReportedJobState, bind_event_acquisition, check_mysql_event_wire_size,
    declared_event_budget, event_fits_source, event_metadata_matches_source, failed_agent_run_steps,
    reopen_mysql_events, timescale_jobs_from_source,
};
pub(crate) use jobs::{
    agent_accepts_row, agent_metadata_matches_snapshot, agent_metadata_matches_source, event_metadata_matches_snapshot,
    timescale_metadata_accepts, timescale_metadata_matches_snapshot, timescale_metadata_matches_source,
};
pub use maintenance_progress::{
    MAX_MAINTENANCE_PROGRESS_PHASE_BYTES, MaintenanceCommand, MaintenanceProgressSnapshot, PostgresAnalyzeProgress,
    PostgresClusterProgress, PostgresIndexBuildProgress, PostgresIndexBuildWait, PostgresIndexWaitPhase,
    PostgresMaintenanceProgressObservation, PostgresMaintenanceWork, PostgresVacuumProgress, YsqlIndexBuildProgress,
    YsqlMaintenanceProgressObservation, bind_postgres_maintenance, bind_yugabyte_maintenance,
};
pub(crate) use maintenance_progress::{
    maintenance_fits_source, maintenance_matches_waiter, postgres_maintenance_matches, yugabyte_maintenance_matches,
};
pub use monitor::{ActivityMonitorEvent, ActivityMonitorOptions, ActivityMonitorSummary, MIN_ACTIVITY_POLL_SECONDS};
pub use monitoring::{
    MonitoringEnrollmentSummary, MonitoringGap, MonitoringGapReason, MonitoringPolicy, MonitoringScheduleSummary,
    SourceProfileAdmission,
};
pub use native_failures::{
    MSSQL_DATABASE_EVENTS_SOURCE, MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE, MssqlExtendedEventKind,
    MssqlExtendedEventObservation, MssqlExtendedEventsSnapshot, MysqlErrorLogObservation, MysqlErrorLogSnapshot,
    PostgresFailureKind, PostgresLogDeadlock, PostgresLogDeadlockProcess, PostgresLogDeadlockResource,
    PostgresLogFailureObservation, PostgresLogFailuresSnapshot, PostgresLogFormat, is_incident_event,
    owns_database_events, permits_unidentified_member,
};
pub use native_identity::{MAX_NATIVE_QUALIFIERS, NativeDefinitionReference, NativeIdentity, StatementReferences};
pub use observation::{
    ActivityCaptureHeader, CollectionDescription, CollectionSelection, DiagnosticCaptureDescription,
    FocusedSnapshotHeader, MAX_QUERY_HISTORY_DIMENSION_VALUES, PagedCaptureHeader, QueryHistoryDescription,
    SampleHistoryDescription, SampleHistoryHeader, SnapshotCaptureHeader, SnapshotSelectionFocus, SourceObservation,
    SourceObservationEnvelope, SourceReadHeader, TelemetryCollection,
};
pub use outbox::{
    CaptureIdentity, CaptureRevision, CapturedRange, OutboxCaptureState, OutboxEntry, OutboxLimits, OutboxRecovery,
    OutboxReplay, OutboxStatus, RecoveredQuarantine, SourceWorkState,
};
pub use payloads::DefinitionReference;
pub use query_populations::{
    QueryExecutionPopulation, QueryHistoryPopulationBinding, QueryHistoryPopulationBindingEntry,
};
pub use read_accounting::{ReadMetricsRecorder, ReadProgress, ReadTaskOutcome};
pub use read_metrics::{
    MAX_READ_TEMPLATE_PREVIEW_BYTES, MAX_READ_TEMPLATE_TEXT_BYTES, MAX_READ_TEMPLATES, MssqlQualificationReadWork,
    MssqlSessionReadInterval, MssqlSessionReadPoint, MssqlSessionReadWork, NativeReadOwnerBinding,
    NativeReadSettlement, NativeReadWorkIssue, NativeReadWorkState, NativeSessionIntervalSummary,
    NativeSessionReadSummary, NativeSessionReadWork, ReadPhaseAccounting, ReadQueryMetrics, ReadStopCount,
    ReadWorkMetrics, ReadWorkSummary,
};
pub use recipes::{
    FocusedRecipeKind, MAX_TELEMETRY_RECIPES, RecipeAdmission, RecipeDescriptor, RecipePurpose, RecipeSelector,
    RecipeSubject, recipe_catalog_is_valid,
};
pub use replication::{
    AvailabilityGroupContext, AvailabilityReplicaContext, AvailabilityReplicaSample, GeoReplicationSample,
    NativeReplicationSample, ReplicationFact, ReplicationObservation, mysql_channel_observation,
};
pub use replication_snapshot::{MAX_REPLICATION_OBSERVATIONS, ReplicationReadContext, ReplicationSnapshot};
use replication_trends::member_reading_in_capture;
pub use replication_trends::{
    REPLICATION_PRESSURE_CAPTURE_COUNT, ReplicationGauge, ReplicationGaugeKey, ReplicationGaugeReading,
    ReplicationGaugeSample, ReplicationHistory, ReplicationHistoryBoundary, ReplicationMemberCondition,
    ReplicationMemberCounters, ReplicationMemberIdentity, ReplicationMemberInterval, ReplicationMemberReading,
    ReplicationPressureConfirmation, ReplicationPressurePoint, ReplicationPressureTrigger, ReplicationReadings,
    replication_scope_complete, replication_trend_context,
};
pub use resources::{
    CapturedManagedInstanceResourceRead, DataIoAccounting, MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_ROWS,
    MAX_MSSQL_MANAGED_INSTANCE_RESOURCE_WINDOW_SECONDS, MSSQL_MANAGED_INSTANCE_RESOURCE_PERIOD_MS,
    MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE, MSSQL_READABLE_RESOURCE_HISTORY_SOURCE,
    MssqlManagedInstanceResourceHistory, MssqlManagedInstanceResourceLayout, MssqlManagedInstanceResourceSample,
    MssqlReadableResourceHistory, MssqlReadableResourceLimitation, MssqlResourceReplicaRole, NativeResourceReplicaRole,
    RecordedManagedInstanceResourceRead, ResourceLimitBasis, ResourceMeasurement, ResourceMetricSample,
    ResourceSampleRecord, ResourceStatistic, ResourceUnit, managed_instance_observation, readable_resource_observation,
};
pub(crate) use resources::{
    managed_instance_history, managed_instance_history_matches, readable_resource_accepts,
    validate_managed_instance_sample,
};
pub use retained_actual::{RetainedActualPlan, RetainedActualPlanRequest, RetainedPlanProvenance};
pub use retained_plans::NativeRetainedPlan;
pub use runtime::{
    MAX_NATIVE_WAIT_DESCRIPTION_UNITS, MAX_STATEMENT_METRICS, MeasurementValue, NativeMeasurementKey,
    PageServerReadAvailability, PageServerReadStatistics, PageServerReadSummary, RuntimeMeasurement, RuntimeMetric,
    RuntimeMetricKey, RuntimeMetricUnit, WaitMeasurement,
};
pub use runtime_distributions::StatementRuntimeDistribution;
pub use settings::{
    CapturedPoolSettingsRead, MSSQL_POOL_SETTING_NAMES, MSSQL_POOL_SETTINGS_NAMESPACE, MSSQL_POOL_SETTINGS_SOURCE,
    MssqlPoolSettingsMembership, MssqlPoolSettingsPoint, NativeSettingsContext, NativeSettingsFormat,
    PostgresConfigurationAdvice, PostgresSettingsAcquisition, PostgresSettingsAcquisitionGap,
    PostgresSettingsAdviceLimit, PostgresSettingsContext, PostgresSettingsRead, RecordedPoolSettingsRead,
    SettingDefaultSource, SettingNature, SettingObservation, mssql_pool_setting_unit, mssql_pool_settings_membership,
    pool_settings_match_snapshot, validate_mssql_pool_settings_read,
};
pub use state::{
    MssqlDataset, MysqlDataset, OperationalSpace, PagedSnapshotDescription, PostgresDataset, RetainedPointFamily,
    SnapshotDataset, SpaceAllocation, SpaceAllocationKind, StateSnapshotDescription, StateSourceCoverage,
    WaitCounterObservation,
};
pub use statement_counters::{
    StatementCounter, StatementCounterSample, StatementCounterSnapshot, StatementDistribution, StatementQueryMetrics,
};
pub use subject::{CollectionResource, MAX_DISCOVERED_RESOURCES, MAX_RESOURCE_COLLECTIONS, ResourceDiscoveryRequest};
pub use task_space::{
    MAX_TASK_SPACE_OBSERVATIONS, TaskRequestCheck, TaskRequestContext, TaskRequestState, TaskSpaceIdentity,
    TaskSpaceObservation, TaskSpaceSnapshot,
};
pub use temporary_work::{runtime_temporary_space, statement_temporary_work};
pub use transactions::CLEANUP_ATTENTION_AGE_SECONDS;
pub use tuning::{TuningFact, TuningObservation};
pub use wait_semantics::{
    LogRateGovernanceReason, MAX_NATIVE_WAIT_CATEGORIES, MAX_NATIVE_WAIT_CATEGORY_BYTES, MAX_NATIVE_WAIT_NAME_BYTES,
    NativeWaitMeaning, QueryWaitSemantics, WaitCaptureCoverage, WaitCaptureState, WaitClass, WaitDisposition,
    WaitMechanism,
};
pub use yugabyte::{
    YB_SERVERS_METRICS_SOURCE, YB_TERMINATED_QUERIES_SOURCE, YSQL_ASH_SOURCE, YSQL_OPERATIONAL_SOURCE_PREFIX,
    YsqlStorageOperation, YsqlStorageRequest, YsqlStorageWaitEvidence, YsqlTerminationObservation,
    ysql_operational_node, ysql_operational_source,
};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
pub struct CollectionRequest {
    pub subject: CollectionSubject,
    pub selection: CollectionSelection,
    pub budget: CollectionBudget,
}

impl CollectionRequest {
    pub fn focus(&self) -> Option<&ActivityRequestFocus> {
        self.selection.focus()
    }
    pub fn collection(&self) -> TelemetryCollection {
        self.selection.collection()
    }
    pub fn bounds(&self) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
        let (from, until) = match &self.selection {
            CollectionSelection::QueryHistory { from, until }
            | CollectionSelection::ResourceHistory { from, until }
            | CollectionSelection::DeadlockHistory { from, until } => (from, until),
            _ => return Err(Error::invalid(t!("collection.invalid_interval"))),
        };
        history_bounds(from, until)
    }

    pub fn validate(&self) -> Result<()> {
        self.subject.validate()?;
        self.budget.validate()?;
        if matches!(self.subject, CollectionSubject::ConfiguredConnection { .. })
            != matches!(self.selection, CollectionSelection::CollectorConnection { .. })
        {
            return Err(crate::locate_error!(
                CollectionStop::InvalidPage.error(),
                "telemetry.request.subject_selection"
            ));
        }
        match &self.selection {
            CollectionSelection::CollectorConnection { attempt } => {
                if !attempt.is_valid() {
                    return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
                }
            }
            CollectionSelection::SourceRead { focus, execution } => {
                if self.subject != execution.subject()
                    || !focus.is_valid()
                    || !execution.accepts_question(focus.question)
                    || !execution.matches_target(&focus.target)
                {
                    return Err(crate::locate_error!(
                        CollectionStop::InvalidPage.error(),
                        "telemetry.request.source_read_binding"
                    ));
                }
            }
            CollectionSelection::Activity { focus: None } => {}
            CollectionSelection::Activity { focus: Some(focus) } => {
                self.subject.require_database()?;
                if !focus.is_blocking_focus() {
                    return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
                }
            }
            CollectionSelection::Snapshot { dataset, source, focus, target, partition } => {
                match (dataset, source, focus, target, partition) {
                    (dataset, None, None, None, None) => match dataset {
                        SnapshotDataset::Mssql(dataset) => dataset.validate_plain_subject(&self.subject)?,
                        SnapshotDataset::Mysql(dataset) => dataset.validate_plain_subject(&self.subject)?,
                        SnapshotDataset::Jobs => {
                            if matches!(&self.subject, CollectionSubject::Shared { resource } if resource.kind != SharedResourceKind::Instance)
                            {
                                return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
                            }
                        }
                        SnapshotDataset::MaintenanceProgress | SnapshotDataset::CurrentRequestWork => {
                            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
                        }
                        _ => {}
                    },
                    (dataset, Some(source), None, None, None) => {
                        if !valid_key(source)
                            || !mssql::is_valid_source_snapshot_selection(&self.subject, *dataset, source)
                        {
                            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
                        }
                    }
                    (
                        SnapshotDataset::MaintenanceProgress,
                        None,
                        Some(SnapshotSelectionFocus::Request(focus)),
                        None,
                        None,
                    ) => {
                        self.subject.require_database()?;
                        if !focus.is_valid() {
                            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
                        }
                    }
                    (
                        SnapshotDataset::CurrentRequestWork,
                        None,
                        Some(SnapshotSelectionFocus::Request(focus)),
                        None,
                        None,
                    ) => {
                        self.subject.require_database()?;
                        if !focus.is_current_request_work_focus() {
                            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
                        }
                    }
                    (dataset @ SnapshotDataset::Mssql(_), None, Some(focus), None, partition) => {
                        dataset.validate_focused_request(self, focus, partition.as_ref())?;
                    }
                    (dataset, None, None, Some(target), None) => {
                        if !target.is_valid_snapshot_selection(&self.subject, *dataset) {
                            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
                        }
                    }
                    _ => {
                        return Err(crate::locate_error!(
                            CollectionStop::InvalidPage.error(),
                            "telemetry.request.snapshot_selection_shape"
                        ));
                    }
                }
            }
            CollectionSelection::Diagnostics { parent, controller_version, step_id } => {
                if !parent.is_valid() || *controller_version == 0 || !valid_digest(step_id) {
                    return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
                }
            }
            CollectionSelection::DerivedDiagnosis { analysis_id } => {
                if !valid_digest(analysis_id) {
                    return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
                }
            }
            CollectionSelection::QueryHistory { .. }
            | CollectionSelection::ResourceHistory { .. }
            | CollectionSelection::DeadlockHistory { .. } => {
                self.bounds()?;
            }
        }
        Ok(())
    }

    fn validate_shared_participant(&self, focus: &ActivityRequestFocus, partition: &SourcePartition) -> Result<()> {
        let CollectionSubject::Shared { resource } = &self.subject else {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        };
        if !focus.is_valid_for(&self.subject)
            || !partition.is_valid_for(&CollectionTarget::Shared(resource.clone()))
            || !matches!(partition, SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) }
                if member == resource)
        {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(())
    }
}

fn history_bounds(from: &str, until: &str) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
    culprit_protocol::collector_fleet::bounded_history_bounds(from, until, MAX_HISTORY_WINDOW_SECONDS, || {
        Error::invalid(t!("collection.invalid_interval"))
    })
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "stream", content = "data", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum TelemetryRecord {
    QueryRuntime(RuntimeMeasurement),
    QueryWaits(WaitMeasurement),
    #[serde(rename = "query-definitions")]
    QueryDefinition(QueryDefinition),
    #[serde(rename = "plan-definitions")]
    PlanDefinition(PlanDefinition),
    #[serde(rename = "resource-samples")]
    ResourceSample(ResourceSampleRecord),
    #[serde(rename = "activity-observations")]
    Activity(Box<ActivityObservation>),
    #[serde(rename = "diagnostic-checkpoints")]
    DiagnosticCheckpoint(DiagnosticCheckpointPart),
    #[serde(rename = "deadlock-events")]
    Deadlock(DeadlockEvent),
    #[serde(rename = "operational-samples")]
    Operational(crate::Observation),
    #[serde(rename = "wait-counter-samples")]
    WaitCounter(WaitCounterObservation),
    #[serde(rename = "replication-samples")]
    Replication(ReplicationObservation),
    #[serde(rename = "setting-observations")]
    Setting(SettingObservation),
    #[serde(rename = "tuning-observations")]
    Tuning(TuningObservation),
    #[serde(rename = "object-definitions")]
    ObjectDefinition(ObjectDefinitionRecord),
    #[serde(rename = "derived-incidents")]
    DerivedIncident(Box<DerivedIncident>),
    #[serde(rename = "derived-findings")]
    DerivedFinding(Box<DerivedFinding>),
    #[serde(rename = "derived-changes")]
    DerivedChange(Box<DerivedChange>),
    #[serde(rename = "collector-connections")]
    CollectorConnection(Box<CollectorConnectionObservation>),
}

impl From<ActivityObservation> for TelemetryRecord {
    fn from(observation: ActivityObservation) -> Self {
        Self::Activity(Box::new(observation))
    }
}

impl From<ResourceMeasurement> for TelemetryRecord {
    fn from(measurement: ResourceMeasurement) -> Self {
        Self::ResourceSample(ResourceSampleRecord::Portable(measurement))
    }
}

impl From<MssqlManagedInstanceResourceSample> for TelemetryRecord {
    fn from(sample: MssqlManagedInstanceResourceSample) -> Self {
        Self::ResourceSample(ResourceSampleRecord::ManagedInstance(Box::new(sample)))
    }
}

fn invalid_page() -> Error {
    CollectionStop::InvalidPage.error()
}

fn require_rule(valid: bool, refusal: impl FnOnce() -> Error) -> Result<()> {
    valid.then_some(()).ok_or_else(refusal)
}

impl TelemetryRecord {
    pub fn operational(&self) -> Option<&crate::Observation> {
        match self {
            Self::Operational(row) => Some(row),
            _ => None,
        }
    }

    pub fn activity_observation(&self) -> Option<&ActivityObservation> {
        match self {
            Self::Activity(row) => Some(row),
            _ => None,
        }
    }

    pub fn native_identity(&self) -> NativeRecordIdentity {
        match self {
            Self::CollectorConnection(row) => {
                NativeRecordIdentity::CollectorConnection { attempt: row.original.capture.observation_id.clone() }
            }
            Self::DerivedIncident(row) => {
                NativeRecordIdentity::DerivedIncident { analysis_id: row.analysis_id.clone(), key: row.key() }
            }
            Self::DerivedFinding(row) => {
                NativeRecordIdentity::DerivedFinding { analysis_id: row.analysis_id.clone(), key: row.key() }
            }
            Self::DerivedChange(row) => {
                NativeRecordIdentity::DerivedChange { analysis_id: row.analysis_id.clone(), key: row.key() }
            }
            Self::QueryRuntime(record) => NativeRecordIdentity::Runtime(record.key.native.clone()),
            Self::QueryWaits(record) => {
                NativeRecordIdentity::Waits { key: record.key.native.clone(), category: record.category.clone() }
            }
            Self::QueryDefinition(record) => NativeRecordIdentity::QueryDefinition(record.id.clone()),
            Self::PlanDefinition(record) => NativeRecordIdentity::PlanDefinition(record.id.clone()),
            Self::ResourceSample(row) => NativeRecordIdentity::ResourceSample {
                at: row.at().into(),
                replica_id: row.replica_id().map(str::to_owned),
            },
            Self::Activity(row) => NativeRecordIdentity::Activity(row.key.clone()),
            Self::DiagnosticCheckpoint(row) => NativeRecordIdentity::DiagnosticCheckpoint(row.id.clone()),
            Self::Deadlock(row) => {
                NativeRecordIdentity::Deadlock { position: row.position.clone(), ordinal: row.graph_ordinal }
            }
            Self::Operational(row) => {
                NativeRecordIdentity::Operational { source: row.source.to_string(), key: row.key.clone() }
            }
            Self::WaitCounter(row) => {
                NativeRecordIdentity::WaitCounter { source: row.source.clone(), wait_type: row.wait_type.clone() }
            }
            Self::Replication(row) => {
                NativeRecordIdentity::Replication { source: row.source.clone(), key: row.fact.key() }
            }
            Self::Tuning(row) => NativeRecordIdentity::Tuning { source: row.source.clone(), key: row.fact.key() },
            Self::ObjectDefinition(row) => {
                NativeRecordIdentity::ObjectDefinition { source: row.source.clone(), key: row.key.clone() }
            }
            Self::Setting(row) => NativeRecordIdentity::Setting {
                source: row.source.clone(),
                namespace: row.namespace.clone(),
                name: row.name.clone(),
            },
        }
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::QueryRuntime(row) => row.is_valid(),
            Self::QueryWaits(row) => row.is_valid(),
            Self::QueryDefinition(row) => row.is_valid(),
            Self::PlanDefinition(row) => row.is_valid(),
            Self::ResourceSample(row) => row.is_valid(),
            Self::Activity(row) => row.is_valid(),
            Self::DiagnosticCheckpoint(row) => row.is_valid(),
            Self::Deadlock(row) => row.is_valid(),
            Self::Operational(row) => row.is_valid(),
            Self::WaitCounter(row) => row.is_valid(),
            Self::Replication(row) => row.is_valid(),
            Self::Setting(row) => row.is_valid(),
            Self::Tuning(row) => row.is_valid(),
            Self::ObjectDefinition(row) => row.is_valid(),
            Self::DerivedIncident(row) => row.is_valid(),
            Self::DerivedFinding(row) => row.is_valid(),
            Self::DerivedChange(row) => row.is_valid(),
            Self::CollectorConnection(row) => row.is_valid(),
        }
    }

    pub fn stream(&self) -> TelemetryStream {
        match self {
            Self::QueryRuntime(_) => TelemetryStream::QueryRuntime,
            Self::QueryWaits(_) => TelemetryStream::QueryWaits,
            Self::QueryDefinition(_) => TelemetryStream::QueryDefinitions,
            Self::PlanDefinition(_) => TelemetryStream::PlanDefinitions,
            Self::ResourceSample(_) => TelemetryStream::ResourceSamples,
            Self::Activity(_) => TelemetryStream::ActivityObservations,
            Self::DiagnosticCheckpoint(_) => TelemetryStream::DiagnosticCheckpoints,
            Self::Deadlock(_) => TelemetryStream::DeadlockEvents,
            Self::Operational(row) => row.stream(),
            Self::WaitCounter(_) => TelemetryStream::WaitCounterSamples,
            Self::Replication(_) => TelemetryStream::ReplicationSamples,
            Self::Setting(_) => TelemetryStream::SettingObservations,
            Self::Tuning(_) => TelemetryStream::TuningObservations,
            Self::ObjectDefinition(_) => TelemetryStream::ObjectDefinitions,
            Self::DerivedIncident(_) => TelemetryStream::DerivedIncidents,
            Self::DerivedFinding(_) => TelemetryStream::DerivedFindings,
            Self::DerivedChange(_) => TelemetryStream::DerivedChanges,
            Self::CollectorConnection(_) => TelemetryStream::CollectorConnections,
        }
    }

    pub fn measurement_key(&self) -> Option<&NativeMeasurementKey> {
        match self {
            Self::QueryRuntime(record) => Some(&record.key),
            Self::QueryWaits(record) => Some(&record.key),
            _ => None,
        }
    }
}

pub type CollectionRead = CollectionReadFields<TelemetryRecord, String>;

fn unscoped_operational_row_fits(row: &crate::Observation, source: &CollectionDescription) -> Result<bool> {
    use crate::ObservationBody;
    Ok(match &row.body {
        ObservationBody::CounterSet(sample) => mssql::counter_set_fits_source(sample, row, source)?,
        ObservationBody::OperationalSpace(point) => point.fits_source(source),
        ObservationBody::StatementCounters(point) => point.fits_source_scope(source),
        ObservationBody::DiagnosticRevision(_) | ObservationBody::DeclaredSample(_) => false,
        ObservationBody::Engine(fact) => fact.fits_unscoped_operational_source(source),
        _ => true,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotCompletionHeader {
    /// Ordinary bounded data retains its actual read owner separately from the data namespace.
    Acquisition {
        execution: Box<NativeReadContext>,
        settings_context: Option<NativeSettingsContext>,
    },
    /// A local catalog closes through the same snapshot worker with its final native acquisition owner.
    LocalResource {
        execution: Box<NativeReadContext>,
    },
    SourceRead {
        execution: Box<NativeReadContext>,
    },
}

/// A completed native read verifies its advertised observation or closes its source-specific header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceCompletion {
    Verified,
    Changed,
    QueryHistory(Box<QueryHistoryDescription>),
    Snapshot { snapshot: StateSnapshotDescription, header: Option<SnapshotCompletionHeader> },
}
impl SourceCompletion {
    pub fn plain_snapshot(snapshot: StateSnapshotDescription) -> Self {
        Self::Snapshot { snapshot, header: None }
    }

    pub fn snapshot_acquisition(
        snapshot: StateSnapshotDescription,
        execution: impl Into<Box<NativeReadContext>>,
        settings_context: Option<NativeSettingsContext>,
    ) -> Self {
        Self::Snapshot {
            snapshot,
            header: Some(SnapshotCompletionHeader::Acquisition { execution: execution.into(), settings_context }),
        }
    }

    pub fn local_resource(snapshot: StateSnapshotDescription, execution: impl Into<Box<NativeReadContext>>) -> Self {
        Self::Snapshot {
            snapshot,
            header: Some(SnapshotCompletionHeader::LocalResource { execution: execution.into() }),
        }
    }

    pub fn source_read(snapshot: StateSnapshotDescription, execution: impl Into<Box<NativeReadContext>>) -> Self {
        Self::Snapshot { snapshot, header: Some(SnapshotCompletionHeader::SourceRead { execution: execution.into() }) }
    }

    pub fn verified_if(unchanged: bool) -> Self {
        if unchanged { Self::Verified } else { Self::Changed }
    }
    pub fn is_verified(&self) -> bool {
        !matches!(self, Self::Changed)
    }
}

/// A collector owns one source session. A dropped caller must cancel/disconnect native work; never return an
/// uncertain session to a pool. Paged snapshots may deliver provisional batches from one owned statement; `finish`
/// must drain its completion and late errors before final coverage can authorize publication.
/// `describe` reports the source-native observation and retention evidence for the selected logical collection.
/// Sources do not schedule other databases, persist cursors or publish to destinations; the controller owns those steps.
#[async_trait]
pub trait TelemetrySource: Send {
    async fn describe(&mut self) -> Result<CollectionDescription>;
    fn query_count(&self) -> u32;
    /// None when the provider cannot measure its native read tasks.
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        None
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead>;
    /// Recheck native ownership/identity and finish coverage. Acquired history owners and paged snapshots
    /// require their typed completion; a plain Verified result cannot bypass those final checks.
    async fn finish(&mut self) -> Result<SourceCompletion>;
    /// Finish cancellation/disconnect handling before a controller exits its runtime.
    async fn close(&mut self) -> SourceShutdown;
}

#[cfg(test)]
mod tests {
    use super::{
        ActivityCensusRead, ActivityObservation, ActivityRecords, ActivityRequestFocus, BuiltinCaptureFiles,
        CLICKHOUSE_INCIDENT_SOURCES, CLICKHOUSE_MAX_PLAN_NODES, CLICKHOUSE_NODE_SOURCE, CLICKHOUSE_OPERATIONAL_SOURCE,
        CLICKHOUSE_PART_CONTEXT_US, CLICKHOUSE_PRESSURE_WINDOW_MINUTES, CLICKHOUSE_PROFILE_EVENTS,
        CLICKHOUSE_REGRESSION_DELTA_MS, CLICKHOUSE_REGRESSION_FACTOR, CLICKHOUSE_REGRESSION_MIN_RUNS,
        CLICKHOUSE_SLOW_VIEW_MS, CLICKHOUSE_WORKER_POOL_MINUTES, CapturedOperationalRead, CapturedPosition,
        CapturedRead, CapturedReadBinding, CapturedReadFields, CapturedReadRef, CapturedRecordReference,
        CapturedSnapshotOrigin, CapturedSnapshotPosition, CapturedStreamRows, ClickHouseActivityMinute,
        ClickHouseAsyncInsert, ClickHouseDiskSpace, ClickHouseDistributedQueue, ClickHouseDistributedRegression,
        ClickHouseExecution, ClickHouseExecutionPressure, ClickHouseFailure, ClickHouseIncident,
        ClickHouseInsertFailures, ClickHouseInvestigation, ClickHouseInvestigationSelection, ClickHouseMerge,
        ClickHouseMutation, ClickHouseNodeMinute, ClickHouseNodePressure, ClickHouseObservation,
        ClickHouseOperatorShape, ClickHousePartEvent, ClickHousePartRetention, ClickHouseParts, ClickHousePartsMinute,
        ClickHousePlanComparison, ClickHousePopulation, ClickHousePostponement, ClickHousePressureEvent,
        ClickHousePressureMetric, ClickHouseQueryFamily, ClickHouseQueryResources, ClickHouseQuerySample,
        ClickHouseReplica, ClickHouseReplicationTask, ClickHouseRequestIdentity, ClickHouseViewEvent,
        ClickHouseWorkerExecution, ClickHouseWorkerPoolMinute, ClickHouseWorkerPoolWindow, CollectedFile,
        CollectionBudget, CollectionDescription, CollectionDescriptionFields, CollectionRead, CollectionReadFields,
        CollectionRequest, CollectionRequestFields, CollectionSelection, CollectionStatus, CollectionStop,
        CollectionSubject, CollectionTarget, CollectorConnectionObservation, DatabaseIdentity, DatasetFields, DateTime,
        DeadlockEvent, DefinitionContentKind, DerivedChange, DerivedFinding, DerivedIncident, Deserialize,
        DiagnosticCheckpointPart, DiagnosticInvestigationIntent, DiagnosticInvestigationLineage, EngineTypes, Error,
        ErrorCode, FileFeedPosition, FileFeedRange, MAX_CURSOR_BYTES, MAX_HISTORY_WINDOW_SECONDS,
        MAX_RECORDED_OPERATIONAL_READS, MEMORY_CLERK_NATIVE_OBJECT, MIN_PRESSURE_EXECUTION_MS, MeasurementValue,
        MssqlDefinitionFact, MssqlFocusFact, MssqlManagedInstanceResourceSample, NativeDefinitionReference,
        NativeIdentity, NativeMeasurementKey, NativeRange, NativeReadContext, NativeRecordIdentity,
        NativeSettingsContext, OBSERVATION_SOURCES, ObjectDefinitionRecord, Observation, ObservationBody,
        ObservationFrame, ObservationReadContext, ObservationReferences, ObservationWindow, PlanDefinition,
        QueryDefinition, QueryHistoryDescription, ReadConnectionAttemptRecorder, ReadConnectionPhaseGuard,
        ReadConnectionRecorder, ReadWorkMetrics, RecordedOperationalRead, ReplicationObservation, ResourceMeasurement,
        ResourceSampleRecord, Result, RuntimeMeasurement, RuntimeMetricUnit, Sample, SelectionFields, Serialize,
        SettingObservation, SettledSession, SharedResourceIdentity, SharedResourceKind, SnapshotCompletionHeader,
        SnapshotDataset, SnapshotSelectionFocus, SourceCompletion, SourceCompletionFields, SourceContinuity, SourceId,
        SourcePartition, SourceShutdown, StateSnapshotDescription, StatementReferences, StoragePointRef,
        StoragePopulation, StorageRead, TS, TelemetryCollection, TelemetryInterval, TelemetryRange, TelemetryRecord,
        TelemetrySemantics, TelemetryStream, TuningObservation, Utc, WaitCounterObservation, WaitMeasurement, activity,
        activity_census, activity_frame, admission, append_recorded_operational_read, async_trait, blocking,
        cached_statements, capture_files, captured_operational_read, captured_reference, captured_snapshot, catalog,
        clickhouse_profile_events, collection_activity, collection_references, compiler_admission, confirm_shutdown,
        connection_control, counter_history, counter_set_fits_source, counters, current_request_work, definitions,
        delivery, diagnostic_focus, diagnostic_observation, diagnostics, discovery, events, fleet, focus,
        focused_request, history_bounds, identity, identity_key, investigation_events, investigations, io,
        is_valid_source_snapshot_selection, jobs, maintenance_progress, memory_clerk_candidate,
        memory_clerk_source_is_valid, memory_clerks, monitor, monitoring, mssql, mysql, native_failures,
        native_identity, native_range, observation, outbox, parallel_workers, payloads, performance_counters, postgres,
        primitives, protocol, query_history_read, query_populations, read_accounting, read_connection_accounting,
        read_connections, read_metrics, readable_secondary_recovery, recipe_safety, recipes, replication,
        replication_snapshot, replication_trends, request_work_fits_source, request_work_matches_result, resources,
        retained_actual, retained_plans, runtime, runtime_distributions, same_time, settings, source_read, state,
        statement_counters, storage, storage_name, storage_time, subject, t, task_space, temporary_work,
        transaction_metadata, transactions, tuning, valid_clickhouse_endpoint, valid_digest, wait_semantics,
        worker_starvation, yugabyte,
    };

    #[test]
    fn budgets_and_time_bounds_fail_before_any_source_work() {
        let mut request = CollectionRequest {
            subject: crate::telemetry::CollectionSubject::Database,
            selection: crate::telemetry::CollectionSelection::QueryHistory {
                from: "2026-11-09T06:00:00Z".into(),
                until: "2026-11-09T07:00:00Z".into(),
            },
            budget: CollectionBudget::default(),
        };
        assert!(request.validate().is_ok());
        request.budget.page_rows = 0;
        assert!(request.validate().is_err());
        request.budget = CollectionBudget::default();
        request.selection = CollectionSelection::QueryHistory {
            from: "2026-11-09T06:00:00Z".into(),
            until: "2026-11-09T06:00:00Z".into(),
        };
        assert!(request.validate().is_err());
        request.selection = CollectionSelection::QueryHistory {
            from: "2026-11-09T06:00:00Z".into(),
            until: "2026-11-11T07:00:00Z".into(),
        };
        assert!(request.validate().is_err());
    }
    #[test]
    fn wait_categories_are_part_of_native_record_identity() {
        let key = NativeMeasurementKey {
            cohort: None,
            native: crate::telemetry::NativeIdentity::new("1")
                .qualified("plan_id", "2")
                .qualified("replica_group_id", "3")
                .qualified("execution_type", (0).to_string()),
            references: crate::telemetry::StatementReferences {
                query: Some(crate::telemetry::NativeDefinitionReference {
                    native: crate::telemetry::NativeIdentity::new("q"),
                    definition_id: Some("b".repeat(64)),
                }),
                plan: Some(crate::telemetry::NativeDefinitionReference {
                    native: crate::telemetry::NativeIdentity::new("2"),
                    definition_id: None,
                }),
            },
        };
        let mut wait = WaitMeasurement {
            key,
            category: "1".into(),
            unit: crate::telemetry::RuntimeMetricUnit::Milliseconds,
            total: crate::telemetry::MeasurementValue::Integer("9007199254740993".into()),
            average: Some(1.0),
            minimum: Some(crate::telemetry::MeasurementValue::Integer("1".into())),
            maximum: Some(crate::telemetry::MeasurementValue::Integer("2".into())),
            last: None,
            standard_deviation: None,
            category_description: None,
            outcome_description: None,
        };
        let first = TelemetryRecord::QueryWaits(wait.clone());
        wait.category = "2".into();
        let second = TelemetryRecord::QueryWaits(wait);
        assert!(first.is_valid() && second.is_valid());
        assert_ne!(first.native_identity(), second.native_identity());
        assert_eq!(serde_json::to_value(first).unwrap()["data"]["total"]["value"], "9007199254740993");
    }
}

#[cfg(test)]
mod contracts_tests;

mod connection_control;
mod read_connections;
pub use connection_control::{
    COLLECTOR_CONNECTION_SOURCE, CollectorCaptureOutcome, CollectorConnectionDescription,
    CollectorConnectionNativeLink, CollectorConnectionObservation, CollectorConnectionOriginalEvidence,
    CollectorConnectionOutcome, MAX_CONNECTION_CONTROL_BYTES,
};
pub use read_connections::{
    MAX_READ_CONNECTION_ATTEMPTS, MAX_READ_CONNECTION_PHASES, ReadConnectionAttempt, ReadConnectionOutcome,
    ReadConnectionPhase, ReadConnectionStage, ReadConnectionUse, ReadConnectionWork,
};
mod read_connection_accounting;
pub use read_connection_accounting::{ReadConnectionAttemptRecorder, ReadConnectionPhaseGuard, ReadConnectionRecorder};
