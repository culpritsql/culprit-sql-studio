extern crate self as culprit_core;

pub mod actual;
pub mod changes;
pub mod cloud;
pub mod collector_diagnostics;
pub mod collector_fleet;
mod collector_outbox;
pub mod connection;
pub mod connection_security;
pub mod deadlock;
pub mod dialect;
pub mod engines;
pub mod finding;
#[cfg(test)]
mod io_accounting;
#[cfg(test)]
mod label_tests;
pub mod limits;
pub mod measurement;
pub mod model;
pub mod native_log_analysis;
pub mod plan;
#[cfg(test)]
mod plan_facts;
pub mod plan_format;
pub mod platform;
pub mod provenance;
pub mod read_adapter;
pub mod redact;
#[doc(hidden)]
pub mod retained_synthesis;
pub mod signals;
#[cfg(test)]
mod sql;
pub mod synthesis_report;
pub mod telemetry;
pub mod warehouse_projection;

pub use actual::QueryProgress;
pub use changes::Changes;
pub use connection_security::ConnectionSecuritySpecExt;
pub use connection_security::route::describe_connection_security;
pub use connection_security::{ConnectionSecurity, ConnectionSecurityInfo};
pub use dialect::snapshot_table_ddls_for;
pub use engines::ResolvedConnection;
pub use engines::{NativeEngineSpec, native_spec};
pub use engines::{ResolvedReport, ResolvedSnapshot};
pub use finding::{Finding, Report, canonical_index_key, snapshot_index_usage};
pub use model::{
    IndexNative, IndexStat, LiveState, MssqlIndexExt, MssqlTableExt, PlanAttachment, PlanHistory, PlanVariant,
    QueryCostsNative, QueryNative, QueryStat, REPLICA_SETTING, ResourceSample, SNAPSHOT_FORMAT, SessionActionRequest,
    SessionActionRoute, Snapshot, SnapshotAcquisition, SnapshotDeclaration, SnapshotDraft, SnapshotNative, TableNative,
    TableStat, WaitStat, Workload, WorkloadNative, WorkloadPlanSlot,
};
pub use native_log_analysis::{ImportedNativeEvents, NativeLogAnalysis};
pub use native_log_analysis::{NativeLogArtifact, NativeLogFormat};
pub use plan::PlanSample;
pub use plan_format::PlanFormat;
pub use provenance::ReportEvidence;
pub use signals::{
    ContentionBaseline, CountBaseline, EscalationBaseline, IndexContention, IndexEscalationCounts, IndexLockCounts,
    QueryCosts, SizeBaseline, TableStorage, escalations_by_table,
};

pub mod advice;
pub mod analysis;
pub mod blocking;
pub mod catalog_projection;
pub mod check;
pub mod collected_analysis;
pub mod collected_resource_analysis;
mod collected_window;
mod commit_pipeline;
pub mod compilation;
pub mod connection_outcomes;
pub mod coverage;
pub mod dashboard;
pub mod derived_diagnosis;
mod diagnostic_ancestry;
pub mod digest;
pub mod drift;
pub mod events;
pub mod evidence;
pub mod facts;
pub mod finding_facts;
mod incident_read;
pub mod local_capture_analysis;
pub mod maintenance;
pub mod memory_participants;
pub mod observation;
pub mod operations;
pub mod provider;
mod provider_observation;
mod published_resources;
pub mod query_temporary_work;
mod recipe_qualification;
pub mod reports;
pub use reports::sections::{NativeDetail, ReportSection, SectionSet, SharedDetail};
pub mod runtime_population;
mod source_acquisition;
pub mod verification;
pub mod waits;
mod warehouse_artifact;
mod warehouse_connection;
mod warehouse_fleet;
mod warehouse_window;

pub use crate::advice::{
    AdviceQuery, AutomaticTuningOption, CandidateSource, CleanupKind, ForcedPlan, IndexAdvice, IndexCandidate,
    IndexCleanup, MergedRequest, PlanCacheUse, QueryHint, QueryStoreScope, RecommendedIndex, TableAdvice,
    TableAdviceKind, TuningAdvice, TuningRecommendation,
};
pub use crate::blocking::{BlockNode, Blocking, BlockingChain, LockWait};
pub use crate::check::{Check, CheckEngines, Diagnosis};
pub use crate::collected_window::{
    CollectedComparisonGap, CollectedQueryWindowAnalysis, CollectedWindowComparison, CollectedWindowGap,
    CollectedWindowInput, CollectedWindowSection, CollectedWindowSupersession, MAX_COLLECTED_WINDOW_INPUT_BYTES,
    MAX_COLLECTED_WINDOW_ROWS,
};
pub use crate::commit_pipeline::{
    CommitPipelineContextBinding, CommitPipelineCounter, CommitPipelineCounterKind, CommitPipelineCoverage,
    CommitPipelineFact, CommitPipelineIncrease, CommitPipelineInterval, CommitPipelineIntervalGap,
    CommitPipelineIntervalIssue, CommitPipelineIntervalMechanism, CommitPipelineIntervalScope,
    CommitPipelineIntervalValue, CommitPipelineOriginal, CommitPipelineProducerActor, CommitPipelineReport,
    CommitPipelineStage, MAX_COMMIT_PIPELINE_FACTS,
};
pub use crate::connection_outcomes::ConnectionOutcomeSnapshot;
pub use crate::coverage::source_id;
pub use crate::dashboard::{Dashboard, DashboardLive, ItemKind, Tile, TileItem, TileKey, TileMetric, TileStatus};
pub use crate::derived_diagnosis::{
    DerivedCaller, DerivedChange, DerivedDiagnosis, DerivedFinding, DerivedIncident, DerivedIncidentMessages,
    DerivedIncidentQuery, DerivedQueryIdentity,
};
pub use crate::digest::{
    Digest, DigestChanges, DigestCounts, DigestDay, DigestDeadlockPattern, DigestDeadlocks, DigestDetail,
    DigestFinding, DigestIndexAdvice, DigestIndexCreate, DigestIndexDrop, DigestMetric, DigestQuery, DigestTopQuery,
};
pub use crate::drift::{Drift, DriftItem, DriftKind, DriftPresence, DriftSide, server_label};
pub use crate::events::ChangeEvent;
pub use crate::facts::EngineFact;
pub use crate::finding_facts::{FindingFacts, PlanBaseline, StatementGrantReference};
pub use crate::incident_read::{IncidentAnalysisContext, IncidentEvidenceRelationship, IncidentReadReport};
pub use crate::local_capture_analysis::{LocalCaptureAnalysisKind, LocalCaptureReadPlan, LocalSnapshotReport};
pub use crate::maintenance::{
    MAX_MAINTENANCE_ENTRIES, MAX_MAINTENANCE_OBSERVATIONS, MAX_MAINTENANCE_REFERENCES_PER_ENTRY,
    MaintenanceClassification, MaintenanceClassificationIssue, MaintenanceDirection, MaintenanceParticipation,
    MaintenanceReference, MaintenanceRelationIssue, MaintenanceReport, classify_maintenance_for_grammar,
};
pub use crate::memory_participants::{
    MemoryGrantAdmission, MemoryParticipantExplanation, MemoryParticipantMechanism, MemoryParticipantReference,
    MemoryParticipantsReport,
};
pub use crate::observation::{Observation, ObservationBody};
pub use crate::operations::{
    MemoryLimit, NodeResource, NodeResources, ProcessMemory, QueryTermination, TerminationHistory, TerminationReason,
};
pub use crate::provider::{Provider, ServerStatement, SnapshotOptIn, TelemetryProvider, TelemetryRequest};
pub use crate::provider_observation::{
    MAX_PROVIDER_ACQUISITION_BYTES, MAX_PROVIDER_READERS, ProviderAcquisitionSummary, ProviderAttempt, ProviderCall,
    ProviderFactoryObservation, ProviderFactoryOutcome, ProviderFactorySpan, ProviderOperationObservation,
    ProviderReadContext, ProviderReadCoverage, ProviderReadDisposition, ProviderReadFailure, ProviderReadGap,
    ProviderReadKind, ProviderReadObservation, ProviderReaderDisposition, ProviderReaderObservation,
    ProviderReaderObserver, ProviderReaderSummary, ProviderSetupAccounting,
};
pub use crate::published_resources::{PublishedDatabaseResource, PublishedResources};
pub use crate::query_temporary_work::{StatementTemporaryWork, TemporaryWorkExplanation};
pub use crate::recipe_qualification::{
    RecipeQualificationAssessment, RecipeQualificationState, RecipeQualificationSummary,
};
pub use crate::reports::blocking_report::{BlockingReport, MetadataQueueReport, OutputBlockingReport};
pub use crate::reports::cached_plan_report::{
    CachedPlanEntry, CachedPlanIdentity, CachedPlanLimit, CachedPlanLimitation, CachedPlanPayload, CachedPlanReport,
    CollectedCachedPlanAnalysis,
};
pub use crate::reports::compilation_report::{
    CompilationChange, CompilationComparisonIssue, CompilationComparisonReport, CompilationExplanation,
    CompilationReport,
};
pub use crate::reports::compiler_admission_report::{
    CompilerAdmissionReport, CompilerGatewayExplanation, CompilerWaiterExplanation,
};
pub use crate::reports::completed_spill_report::{
    CompletedSpillEntry, CompletedSpillReference, CompletedSpillReport, CompletedSpillState,
    CompletedSpillStatementBinding,
};
pub use crate::reports::counter_ratio_report::{CounterRatioEntry, CounterRatioReport};
pub use crate::reports::index_configuration_report::{
    IndexConfigurationEntry, IndexConfigurationField, IndexConfigurationReport, PartitionConfigurationEntry,
};
pub use crate::reports::indexed_views_report::{IndexedViewIndexEntry, IndexedViewsReport};
pub use crate::reports::instance_resource_report::{
    InstanceResourceField, InstanceResourceGroup, InstanceResourceReport, NumaNodeEntry, NumaNodeField,
    NumaNodeFieldAvailability, NumaNodePopulationReport, NumaNodeReport, ProcessCpuIntervalReport,
    ProcessCpuPopulationReport, ProcessCpuReport, SchedulerEntry, SchedulerField, SchedulerFieldAvailability,
    SchedulerReport, SchedulerUnqualifiedValue,
};
pub use crate::reports::jobs_report::{
    JobEntry, JobEntryKind, JobExecution, JobExecutionDiagnostics, JobExecutionEvent, JobExecutionIdentity,
    JobExecutionProjection, JobExecutionReference, JobExecutionTime, JobsReport,
};
pub use crate::reports::maintenance_blocking_report::MaintenanceBlockingReport;
pub use crate::reports::maintenance_progress_report::{MaintenanceProgressEntry, MaintenanceProgressReport};
pub use crate::reports::memory_clerk_report::{MemoryClerkEntry, MemoryClerkField, MemoryClerkReport};
pub use crate::reports::page_wait_report::{
    PageTaskHolderBound, PageTaskHolderExplanation, PageTaskHolderReport, PageWaitActivityEvidence,
    PageWaitActivityReference, PageWaitBlockingBasis, PageWaitBlockingContext, PageWaitBlockingIssue,
    PageWaitBlockingParticipation, PageWaitExplanation, PageWaitRecordedIncident, PageWaitRecordedRequest,
    PageWaitReport, PageWaitTaskReference, PageWaitWriterExplanation, PageWaitWriterReport,
    page_wait_blocking_participation,
};
pub use crate::reports::performance_counter_report::{
    PerformanceCounterAvailability, PerformanceCounterEntry, PerformanceCounterPopulation, PerformanceCounterReport,
};
pub use crate::reports::pool_settings_report::{PoolSettingField, PoolSettingsReport};
pub use crate::reports::provider_acquisition_report::{
    ObservedProbeAttempt, ObservedScanAttempt, ProviderAcquisitionReport, RecordedProviderAcquisition,
};
pub use crate::reports::replication_report::ReplicationReport;
pub use crate::reports::retained_failure_report::RetainedFailureReport;
pub use crate::reports::source_overhead_report::{
    CollectedSourceOverheadAnalysis, SourceOverheadCaptureSummary, SourceOverheadEvidence, SourceOverheadReport,
};
pub use crate::reports::statement_grant_report::{StatementGrantExplanation, StatementGrantRead, StatementGrantReport};
pub use crate::reports::statement_work_report::{StatementOutcomeCounts, StatementWorkEntry, StatementWorkReport};
pub use crate::reports::storage_report::{StorageEntry, StorageReport};
pub use crate::reports::task_space_report::{
    TaskAllocationActivity, TaskSpaceCurrentRequest, TaskSpaceExplanation, TaskSpaceReport,
};
pub use crate::reports::tempdb_metadata_memory_report::{TempdbMetadataMemoryEntry, TempdbMetadataMemoryReport};
pub use crate::reports::tuning_report::{TuningExplanation, TuningReport};
pub use crate::reports::{
    blocking_report, cached_plan_report, compilation_report, compiler_admission_report, completed_spill_report,
    counter_ratio_report, jobs_report, maintenance_blocking_report, maintenance_progress_report,
    page_server_read_report, page_wait_report, query_runtime_report, query_store_statement_report, query_wait_report,
    replication_report, retained_failure_report, source_overhead_report, statement_grant_report, statement_work_report,
    task_space_report, tuning_report,
};
pub use crate::runtime_population::{PopulationAcquisition, PopulationSnapshots};
pub use crate::source_acquisition::{
    CapturedSourceAcquisition, HistoricalSourceOverhead, MAX_RECORDED_SOURCE_ACQUISITIONS, RecordedSourceAcquisition,
    SourceAcquisitionSeal, append_source_acquisition, source_acquisition_positions,
};
pub use crate::verification::{Verification, VerifiedFinding, VerifyStatus, compare_reports};
pub use crate::waits::{Pressure, WaitSample};
pub use crate::warehouse_artifact::{WarehouseArtifactRecord, WarehouseArtifactReport, WarehouseDefinitionArtifact};
pub use crate::warehouse_connection::{
    SaveWarehouseConnection, WarehouseAnalysisLimitations, WarehouseAwsProfile, WarehouseAzureProfile,
    WarehouseConnectionInfo, WarehouseConnectionRef, WarehouseConnectionSettings, WarehouseEndpoint,
    WarehouseIncidentView, WarehouseRecovery,
};
pub use crate::warehouse_window::{
    WarehouseWindowReport, WindowActivityPoint, WindowClickHouseCapture, WindowJobsPoint, WindowMemoryClerkPoint,
    WindowMemoryGrantKind, WindowMemoryGrantPoint, WindowOriginal, WindowPublishedAnalysis, WindowPublishedChange,
    WindowPublishedFinding, WindowReplicationPoint, WindowResourceCapture, WindowSchemaCatalog, WindowSpillPoint,
    WindowStoragePoint, WindowTelemetry, WindowWaitDelta, WindowWaitInterval, WindowWorkload,
    prepare_window_report_for_reader, window_native_clock,
};
pub use culprit_mssql::backup_history::{BackupHistoryEntry, BackupHistoryReport};
pub use culprit_mssql::catalog::tables::{TableFullTextEntry, TableFullTextReport};
pub use culprit_mssql::catalog::tables::{TableTemporalEntry, TableTemporalField, TableTemporalReport};
pub use culprit_mssql::columnstore_rowgroups::{ColumnstoreRowgroupEntry, ColumnstoreRowgroupReport};
pub use culprit_mssql::configured_log_rates::{
    ConfiguredLogRateEntry, ConfiguredLogRateReport, ConfiguredLogRateScope,
};
pub use culprit_mssql::plan_cache::memory::{
    CacheEntryContextDifference, CacheEntryMemoryExplanation, CacheEntryMemoryReport, CacheEntryPopulationComparison,
    CacheEntryRetainedChange,
};
pub use culprit_mssql::resources::hyperscale_log_components::{
    HyperscaleLogComponentEntry, HyperscaleLogComponentReport,
};
pub use culprit_mssql::resources::managed_instance::report::{
    ManagedInstanceResourceField, ManagedInstanceResourceInterval, ManagedInstanceResourceReport,
};
pub use culprit_mysql_knowledge::replication_reports::galera::{GaleraOrigin, GaleraReport};
pub use culprit_mysql_knowledge::replication_reports::group_replication::{
    GroupReplicationOrigin, GroupReplicationReport,
};

#[cfg(test)]
mod test_support;
