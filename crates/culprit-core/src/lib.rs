pub mod local_capture_analysis;
pub use local_capture_analysis::{LocalCaptureAnalysisKind, LocalCaptureReadPlan, LocalSnapshotReport};
pub mod reports;
pub use reports::{
    blocking_report, cache_entry_memory_report, cached_plan_report, cleanup_report, compilation_report,
    compiler_admission_report, completed_spill_report, connection_outcome_report, counter_ratio_report,
    current_request_work_report, incident_history_report, jobs_report, maintenance_blocking_report,
    maintenance_progress_report, page_server_read_report, page_wait_report, query_runtime_report,
    query_store_statement_report, query_wait_report, replication_report, retained_failure_report,
    runtime_distribution_report, source_overhead_report, statement_grant_report, statement_work_report,
    task_space_report, tuning_report, wait_counter_report,
};
pub mod derived_diagnosis;
pub use derived_diagnosis::*;
pub mod actual;
pub mod advice;
pub mod blocking;
pub mod catalog_projection;
pub use reports::backup_history_report::{BackupHistoryEntry, BackupHistoryReport};
pub use reports::columnstore_rowgroup_report::{ColumnstoreRowgroupEntry, ColumnstoreRowgroupReport};
pub use reports::full_text_population_report::{
    FullTextPopulationEntry, FullTextPopulationOrigin, FullTextPopulationReport,
};
pub use reports::table_memory_report::{TableMemoryOrigin, TableMemoryReport};
pub mod changes;
pub mod check;
pub mod cloud;
pub mod collected_analysis;
mod collected_window;
pub use collected_window::*;
pub use reports::cdc_report::CdcReport;
mod warehouse_fleet;
pub use warehouse_fleet::*;
mod warehouse_window;
pub use reports::change_capture_report::{
    ChangeCaptureEntry, ChangeCaptureEntryKind, ChangeCaptureField, ChangeCaptureReports,
};
pub use reports::change_feed_report::ChangeFeedReport;
pub use warehouse_window::*;
pub mod collected_resource_analysis;
pub mod compilation;
pub use reports::counter_ratio_report::{CounterRatioEntry, CounterRatioReport};
pub use reports::database_properties_report::{DatabasePropertiesReport, DatabasePropertyField};
pub use reports::instance_resource_report::{
    InstanceResourceField, InstanceResourceGroup, InstanceResourceReport, ProcessCpuIntervalReport,
    ProcessCpuPopulationReport, ProcessCpuReport, SchedulerEntry, SchedulerField, SchedulerFieldAvailability,
    SchedulerReport, SchedulerUnqualifiedValue,
};
pub use reports::memory_clerk_report::{MemoryClerkEntry, MemoryClerkField, MemoryClerkReport};
pub use reports::performance_counter_report::{
    PerformanceCounterAvailability, PerformanceCounterEntry, PerformanceCounterPopulation, PerformanceCounterReport,
};
pub use reports::pool_settings_report::{PoolSettingField, PoolSettingsReport};
pub use reports::suspect_page_history_report::SuspectPageHistoryReport;
pub use reports::table_full_text_report::{TableFullTextEntry, TableFullTextReport};
pub use reports::table_temporal_report::{TableTemporalEntry, TableTemporalField, TableTemporalReport};
pub use reports::tempdb_metadata_memory_report::{TempdbMetadataMemoryEntry, TempdbMetadataMemoryReport};
pub use reports::wait_counter_report::{WaitCounterEntry, WaitCounterIssue, WaitCounterReport};
pub mod connection;
pub mod connection_outcomes;
pub mod connection_security;
pub mod counter_rates;
pub mod coverage;
pub mod dashboard;
pub mod deadlock;
pub mod dialect;
pub mod digest;
pub mod drift;
pub mod engines;
pub mod error;
pub mod events;
pub mod export;
pub mod finding;
pub mod finding_facts;
pub mod fingerprint;
pub mod format;
pub mod i18n;
pub use i18n::LocalizedText;
pub mod index_filter;
pub mod insights;
pub mod io_accounting;
#[cfg(test)]
mod label_tests;
pub mod limits;
pub mod maintenance;
pub mod measurement;
pub mod memory_participants;
pub mod model;
pub mod native_log_analysis;
pub mod operations;
pub use reports::session_census_report::{
    RecentClientPopulationCoverage, SessionCensusClientGroup, SessionCensusClientGroups, SessionCensusEntry,
    SessionCensusField, SessionCensusRecentClients, SessionCensusReport, SessionClientDatabase, SessionClientGroupKey,
};
pub use reports::storage_report::{StorageEntry, StorageField, StorageFileSummary, StorageReport};
pub mod plan;
pub mod plan_compare;
pub mod plan_diff;
pub mod plan_facts;
#[cfg(test)]
mod plan_facts_tests;
pub mod plan_format;
pub mod plan_view;
pub mod platform;
pub mod posture;
pub use posture::{POSTURE_SOURCE, PostureSnapshot};
pub mod provenance;
pub mod provider;
pub use reports::provider_acquisition_report::*;
mod provider_observation;
pub use provider_observation::*;
pub mod query_temporary_work;
pub mod redact;
pub mod refinement;
pub mod runtime_distribution;
pub mod runtime_population;
pub mod serialization;
pub mod signals;
mod source_acquisition;
pub use reports::incident_history_report::*;
pub use source_acquisition::*;
pub mod sql;
pub mod telemetry;
pub mod verification;
pub mod wait_resources;
pub mod waits;
pub mod window;
pub mod xml;

pub use actual::page_server_io::{PlanPageServerIo, PlanPageServerIoIssue, PlanPageServerMetric};
pub use actual::{
    ActualSummary, NodeProgress, NodeRuntime, NodeState, QueryProgress, SessionProgressContext, actual_summary,
    self_times,
};
pub use advice::*;
pub use blocking::{BlockNode, Blocking, BlockingChain, HeadKind, LockWait};
pub use changes::{ChangeRequest, ChangeStatus, Changes, Period, PeriodStats, PlanSwitch, QueryChange};
pub use check::{Check, CheckAssessment, CheckEvidence, CheckStatus, Diagnosis};
pub use cloud::{
    CloudLimitKind, CloudPoint, CloudProvider, CloudSeries, CloudSignals, CloudUnit, ThrottleEpisode, ThrottleKind,
};
pub use compilation::CompilationMemory;
pub use connection::{
    AuthKind, ConnectionAttempt, ConnectionEndpoint, ConnectionSpec, ConnectionTransport, SshConfig,
    aws_iam_host_allowed, aws_region_valid, entra_host_allowed, expand_home, is_local_host, transport_error,
};
pub use connection_outcomes::*;
pub use connection_security::{
    ConnectionSecurity, ConnectionSecurityInfo, ConnectionSecurityMode, ConnectionSecuritySpec,
    apply_connection_security, connection_security,
};
pub use coverage::{Coverage, Source, SourceOutcome, SourceState, same_source, source_id};
pub use dashboard::{Dashboard, DashboardLive, ItemKind, Tile, TileItem, TileKey, TileMetric, TileStatus};
pub use deadlock::{
    Deadlock, DeadlockFix, DeadlockFixKind, DeadlockPattern, DeadlockProcess, DeadlockReport, DeadlockResource,
    LockHolder,
};
pub use dialect::{Dialect, NewIndex, Online, TableDdl, TableDdlItem, quote_strict, snapshot_table_ddls, table_ddl};
pub use digest::{
    Digest, DigestChanges, DigestCounts, DigestDay, DigestDeadlockPattern, DigestDeadlocks, DigestDetail,
    DigestFinding, DigestIndexAdvice, DigestIndexCreate, DigestIndexDrop, DigestMetric, DigestQuery, DigestTopQuery,
};
pub use drift::{Drift, DriftItem, DriftKind, DriftPresence, DriftSide, server_label};
pub use engines::{
    CleanupEvidence, DatabaseProduct, EngineSpec, PlanningStep, ProductFacts, ProductSpec, ReadUnit, SettingChange,
    SqlSyntax, WriteLog, WriteRows, ysql_session_target,
};
pub use error::{Error, ErrorCode, ErrorDetail, Result};
pub use events::{ChangeEvent, EventAction, EventKind, EventLink, EventSource};
pub use finding::*;
pub use finding_facts::*;
pub use io_accounting::{FileIoContext, IoAccounting};
pub use maintenance::*;
pub use measurement::*;
pub use memory_participants::{
    MemoryGrantAdmission, MemoryParticipantExplanation, MemoryParticipantMechanism, MemoryParticipantReference,
    MemoryParticipantsReport,
};
pub use model::*;
pub use native_log_analysis::{
    ExtendedEventsBatch, ExtendedEventsFormat, ImportedEventDeadlock, ImportedEventLocation, ImportedNativeEvents,
    NativeLogAnalysis, NativeLogArtifact, NativeLogFormat, NativeLogIssue, NativeLogLimits, NativeLogProblem,
};
pub use operations::{
    MemoryLimit, NodeResource, NodeResources, ProcessMemory, QueryTermination, TerminationHistory, TerminationReason,
};
pub use plan::*;
pub use plan_compare::{CompareContext, Scenario, ScenarioKind};
pub use plan_diff::{
    ChangeKind, HypotheticalIndexVerification, NodeMatch, PlanChange, PlanDiff, PlanRegion, plan_cost_basis, plan_diff,
    plan_diff_in, plan_diff_named, verify_hypothetical_index,
};
pub use plan_facts::{
    PlanAutomaticIndex, PlanChangedColumn, PlanConversion, PlanConversionIssue, PlanExecutionMode, PlanFacts,
    PlanIndexColumns, PlanMemoryGrantFeedback, PlanMemoryGrantFeedbackIssue, PlanMemoryGrantFeedbackState,
    PlanNodeFacts, PlanParentRelationship, PlanSampleSource,
};
pub use plan_format::PlanFormat;
pub use plan_view::{PlanInsightShare, PlanOperatorView, PlanPageServerIoView, PlanView};
pub use platform::Platform;
pub use provenance::{
    AnalysisExtension, AnalysisOrigin, AnalysisProvenance, AnalysisStage, BaselinePurpose, BaselineReference,
    CollectionProvenance, ComponentVersion, PipelineProvenance, ReportEvidence, ScanReference,
};
pub use provider::{ExplainMode, Provider, RecordedStatement, ServerStatement, SnapshotOptions, TelemetryProvider};
pub use query_temporary_work::{StatementTemporaryWork, TemporaryWorkExplanation};
pub use refinement::{FixWithholdingBasis, HistoryBasis, PresentationAspect, RefinementDecision, RefinementOutcome};
pub use reports::blocking_report::{
    BlockingReport, MetadataQueueExplanation, MetadataQueueReport, OutputBlockingExplanation, OutputBlockingReport,
};
pub use reports::cache_entry_memory_report::{
    CacheEntryContextDifference, CacheEntryMemoryExplanation, CacheEntryMemoryReport, CacheEntryPopulationComparison,
    CacheEntryRetainedChange,
};
pub use reports::cached_plan_report::{
    CachedPlanEntry, CachedPlanIdentity, CachedPlanLimit, CachedPlanLimitation, CachedPlanPayload, CachedPlanReport,
    CollectedCachedPlanAnalysis,
};
pub use reports::cleanup_report::{
    CleanupBoundary, CleanupExplanation, CleanupMechanism, CleanupReference, CleanupReport,
};
pub use reports::compilation_report::{
    CompilationChange, CompilationComparisonIssue, CompilationComparisonReport, CompilationExplanation,
    CompilationReport,
};
pub use reports::compiler_admission_report::{
    CompilerAdmissionReport, CompilerGatewayExplanation, CompilerWaiterExplanation,
};
pub use reports::completed_spill_report::{
    CompletedSpillEntry, CompletedSpillReference, CompletedSpillReport, CompletedSpillState,
    CompletedSpillStatementBinding,
};
pub use reports::configured_log_rate_report::*;
pub use reports::connection_outcome_report::*;
pub use reports::current_request_work_report::{CurrentRequestWorkEntry, CurrentRequestWorkReport};
pub use reports::hyperscale_log_component_report::*;
pub use reports::jobs_report::*;
pub use reports::maintenance_blocking_report::MaintenanceBlockingReport;
pub use reports::maintenance_progress_report::{MaintenanceProgressEntry, MaintenanceProgressReport};
pub use reports::page_wait_report::{
    PageTaskHolderBound, PageTaskHolderExplanation, PageTaskHolderReport, PageWaitActivityEvidence,
    PageWaitActivityReference, PageWaitBlockingBasis, PageWaitBlockingContext, PageWaitBlockingIssue,
    PageWaitBlockingParticipation, PageWaitExplanation, PageWaitRecordedIncident, PageWaitRecordedRequest,
    PageWaitReport, PageWaitTaskReference, PageWaitWriterExplanation, PageWaitWriterReport,
    page_wait_blocking_participation,
};
pub use reports::replication_report::*;
pub use reports::retained_failure_report::{RetainedFailureExplanation, RetainedFailureReport};
pub use reports::runtime_distribution_report::*;
pub use reports::source_overhead_report::{
    CollectedSourceOverheadAnalysis, SourceConnectionExplanation, SourceNativeIntervalExplanation,
    SourceOverheadCaptureSummary, SourceOverheadEvidence, SourceOverheadReport,
};
pub use reports::statement_grant_report::{StatementGrantExplanation, StatementGrantRead, StatementGrantReport};
pub use reports::statement_work_report::{StatementOutcomeCounts, StatementWorkEntry, StatementWorkReport};
pub use reports::task_space_report::*;
pub use reports::tuning_report::{TuningExplanation, TuningReport};
pub use runtime_distribution::*;
pub use runtime_population::*;
pub use signals::{
    ColumnHistogram, ConstraintIssue, ConstraintKind, ContentionBaseline, CountBaseline, EscalationBaseline, FileIo,
    FileKind, FileScope, FileWriteOperation, IndexContention, IndexEscalationCounts, IndexLockCounts, QueryCosts,
    Replica, ReplicaCondition, ReplicaRole, SizeBaseline, TableStorage, escalations_by_table,
};
pub use sql::{ColumnSort, SortDirection, TablePreview, TablePreviewOptions};
pub use telemetry::{FileSize, FileSizeLimit};
pub use verification::{Verification, VerifiedFinding, VerifyStatus, compare_reports};
pub use wait_resources::{ObservedWaitResource, WaitResourceKind};
pub use waits::{
    ActivityCategory, ActivityEvent, ActivityHistory, ActivityPeriod, ActivityQuery, ActivityReport, CleanupHolder,
    OpenTransaction, Pressure, QueryWaitCoverage, Signal, SignalScope, SignalStatus, SignalUnit, TransactionActivity,
    WaitCategory, WaitQuery, WaitSample, WaitScope, WaitsReport, signal_id,
};
pub use window::{MAX_WINDOW_MINUTES, MINUTES_PER_DAY, parse_window, window_label};

mod recipe_qualification;
pub use recipe_qualification::*;

pub use reports::group_replication_report::{GroupReplicationOrigin, GroupReplicationReport};

pub use reports::galera_report::{GaleraOrigin, GaleraReport};

pub use reports::managed_instance_resource_report::{
    ManagedInstanceResourceField, ManagedInstanceResourceInterval, ManagedInstanceResourceReport,
};

pub use reports::index_configuration_report::{
    IndexConfigurationEntry, IndexConfigurationField, IndexConfigurationReport, PartitionConfigurationEntry,
};
pub use reports::instance_resource_report::{
    NumaNodeEntry, NumaNodeField, NumaNodeFieldAvailability, NumaNodePopulationReport, NumaNodeReport,
};

pub use reports::indexed_views_report::{IndexedViewIndexEntry, IndexedViewsReport};

mod published_resources;
pub use published_resources::*;
mod incident_read;
pub use incident_read::*;

mod diagnostic_ancestry;
pub use diagnostic_ancestry::*;

mod warehouse_connection;
pub use warehouse_connection::*;

mod commit_pipeline;
pub use commit_pipeline::*;

mod warehouse_artifact;
pub use warehouse_artifact::*;
