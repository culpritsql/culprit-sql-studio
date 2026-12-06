extern crate self as culprit_core;

pub use culprit_model::engine_owners::MAX_OWNER_DEPTH;
pub use culprit_model::{EngineOwners, OwnerVisitor, OwnerWalkError, OwnerWalkResult};

pub mod actual;
pub mod changes;
pub mod cloud;
pub use culprit_model::Secret;
pub use culprit_model::{CheckId, Counter, FindingId, MetricKey};
pub mod collector_diagnostics;
pub mod connection;
pub mod connection_security;
pub mod deadlock;
pub mod dialect;
pub mod engines;
pub use culprit_model::{Engine, EngineId, ResolvedEngine};
pub use engines::ids as engine_ids;
pub mod export;
pub mod finding;
pub mod fingerprint;
pub use culprit_model::{LocalizedText, catalog_key, error, format, i18n, key, locate_error, message, t};
pub mod collector_fleet;
mod collector_outbox;
pub mod io_accounting;
#[cfg(test)]
mod label_tests;
pub mod limits;
pub mod measurement;
pub mod model;
pub mod native_log_analysis;
pub mod plan;
pub mod plan_facts;
pub mod plan_format;
pub mod plan_view;
pub mod platform;
pub mod provenance;
pub mod read_adapter;
pub mod redact;
#[doc(hidden)]
pub mod retained_synthesis;
pub mod serialization;
pub mod signals;
pub mod sql;
pub mod synthesis_report;
pub mod telemetry;
pub mod wait_resources;
pub mod warehouse_projection;
pub mod window;

pub use actual::page_server_io::{PlanPageServerIo, PlanPageServerIoIssue, PlanPageServerMetric};
pub use actual::{ActualSummary, NodeProgress, NodeRuntime, NodeState, self_times};
pub use actual::{QueryProgress, SessionProgressContext};
pub use changes::Period;
pub use changes::{ChangeRequest, ChangeStatus, Changes, PeriodStats, PlanSwitch, QueryChange};
pub use cloud::CloudProvider;
pub use cloud::{CloudLimitKind, CloudPoint, CloudSeries, CloudSignals, CloudUnit, ThrottleEpisode, ThrottleKind};
pub use connection::{
    AuthKind, ConnectionAttempt, ConnectionEndpoint, ConnectionSpec, ConnectionTransport, SshConfig,
    aws_iam_host_allowed, aws_region_valid, expand_home, is_local_host, transport_error,
};
pub use connection_security::ConnectionSecuritySpecExt;
pub use connection_security::route::describe_connection_security;
pub use connection_security::{
    ConnectionSecurity, ConnectionSecurityInfo, ConnectionSecurityMode, ConnectionSecuritySpec,
};
pub use culprit_model::UtcInstant;
pub use deadlock::{
    Deadlock, DeadlockFix, DeadlockFixKind, DeadlockPattern, DeadlockProcess, DeadlockReport, DeadlockResource,
    LockHolder,
};
pub use dialect::snapshot_table_ddls_for;
pub use dialect::{Dialect, NewIndex, Online, TableDdl, TableDdlItem};
pub use engines::{
    CleanupEvidence, DatabaseProduct, PlanningStep, ProductFacts, Profile, ReadUnit, SettingChange, SqlSyntax,
    WriteLog, WriteRows, ysql_session_target,
};
pub use engines::{
    EngineAccess, EngineRefusal, PlanPolicy, ResolveResult, ResolvedConnection, ResolvedServer, Roster,
    RosterBuildError,
};
pub use engines::{NativeEngineSpec, native_spec};
pub use engines::{ResolvedReport, ResolvedSnapshot};
pub use error::{Error, ErrorCode, ErrorDetail, Result};
pub use finding::{
    Actionability, Category, CategoryCount, CheckInfo, Confidence, Finding, Fix, ForeignKeyIndex, Impact, IndexNote,
    LockedCheck, Metric, OperationalReports, PlanIndexUse, QueryRef, Report, RunsSaid, Severity, SeverityCount,
    Subject, SubjectKind, Summary, Unit, VerificationBasis, canonical_index_key, snapshot_index_usage,
};
pub use io_accounting::{FileIoContext, IoAccounting};
pub use measurement::{
    Comparison, ComparisonReason, CounterTransition, DatabaseIdentity, DatabaseLocation, MeasurementContext,
    MeasurementContextExt, MeasurementPeriod, MeasurementScope, MeasurementSource, ResetMarker,
};
use model::portable_temporary;
pub use model::{
    Ability, Cadence, Capability, CapabilityAction, CollectorNote, ColumnInfo, CounterScope, CounterSet,
    EngineAbilities, Environment, ForeignKey, IndexFilterFacts, IndexNative, IndexStat, IndexState, LiveState,
    MissingCapability, MissingIndex, MssqlIndexExt, MssqlTableExt, PER_DAY_MIN_HOURS, PlanAttachment, PlanHistory,
    PlanHistoryKind, PlanVariant, PostgresScanBindings, Properties, QueryCostsNative, QueryNative, QueryStat,
    QueryTrend, QueryVariantFamily, RATE_MIN_HOURS, REPLICA_SETTING, ResourceSample, ResultSet, SNAPSHOT_FORMAT,
    ScanSpan, ServerInfo, Session, SessionAction, SessionActionOutcome, SessionActionRequest, SessionActionRoute,
    SessionActionTarget, SessionResourceUsage, SessionStatementContext, Setting, Snapshot, SnapshotAcquisition,
    SnapshotBase, SnapshotBaseFields, SnapshotDeclaration, SnapshotDraft, SnapshotNative, SpanLength, Spread,
    StatementActivity, StatementCost, StatisticsInfo, TableNative, TableStat, Timeline, TimelineSource, WaitStat,
    Workload, WorkloadKind, WorkloadNative, WorkloadPlanSlot, last_span, last_span_message, log_span, log_span_message,
    session_number, since_reset_span, since_reset_span_message, span_length, span_when, span_words, span_words_message,
    strip_direction, version_at_least, wire_name,
};
pub use native_log_analysis::{
    ExtendedEventsBatch, ExtendedEventsFormat, ImportedEventDeadlock, ImportedEventLocation, NativeLogArtifact,
    NativeLogFormat, NativeLogIssue, NativeLogLimits, NativeLogProblem,
};
pub use native_log_analysis::{ImportedNativeEvents, NativeLogAnalysis};
pub use plan::{
    AnyNativePlan, BuiltinPlanExt, ClickHousePlanFacts, GUESSED_SELECTIVITY, Guess, INDEX_KEEPS_AT_MOST, INDEX_KIND,
    InsightArea, MATERIAL_MS, MAX_PLAN_DEPTH, MEASURED_KEPT, MISESTIMATE_FACTOR, MISESTIMATE_MIN_ROWS, MssqlPlanFacts,
    NOT_READ_IN_FULL, NodeKind, PARALLEL_THREADS, PLAN_WIRE_VERSION, Plan, PlanBitmapOperation, PlanIndexHint,
    PlanInsight, PlanInsights, PlanJoinKind, PlanKind, PlanNode, PlanNodeNames, PlanRelationKind, PlanRelationName,
    PlanRuleId, PlanSample, PlanWarning, PortablePlan, PortablePlanRule, SCAN_ROWS, SqlIdent, UDF_IN_SEEK_ONLY,
    YugabytePlanFacts, condition_count, does_real_work_for, mysql_guessed_filtered, too_deep,
};
pub use plan_facts::{
    PlanAutomaticIndex, PlanChangedColumn, PlanConversion, PlanConversionIssue, PlanExecutionMode, PlanFacts,
    PlanIndexColumns, PlanMemoryGrantFeedback, PlanMemoryGrantFeedbackIssue, PlanMemoryGrantFeedbackState,
    PlanNodeFacts, PlanParentRelationship, PlanSampleSource,
};
pub use plan_format::PlanFormat;
pub use plan_view::{PlanInsightShare, PlanOperatorView, PlanPageServerIoView, PlanView};
pub use platform::Platform;
pub use provenance::ReportEvidence;
pub use provenance::{
    AnalysisExtension, AnalysisOrigin, AnalysisProvenance, AnalysisStage, BaselinePurpose, BaselineReference,
    CollectionProvenance, ComponentVersion, PipelineProvenance, ScanReference,
};
pub use signals::{
    ColumnHistogram, ConstraintIssue, ConstraintKind, ContentionBaseline, CountBaseline, EscalationBaseline, FileIo,
    FileKind, FileScope, FileWriteOperation, IndexContention, IndexEscalationCounts, IndexLockCounts, QueryCosts,
    Replica, ReplicaCondition, ReplicaRole, SizeBaseline, TableStorage, escalations_by_table,
};
pub use sql::{ColumnSort, SortDirection, TablePreview, TablePreviewOptions};
pub use telemetry::{FileSize, FileSizeLimit};
pub use wait_resources::{ObservedWaitResource, WaitResourceKind};
pub use window::{MAX_WINDOW_MINUTES, MINUTES_PER_DAY, parse_window, window_label};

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
pub mod counter_rates;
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
pub mod posture;
pub mod provider;
mod provider_observation;
mod published_resources;
pub mod query_temporary_work;
mod recipe_qualification;
pub mod refinement;
pub mod reports;
pub mod runtime_distribution;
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
    IndexCleanup, MergedRequest, PlanCacheUse, QueryFamily, QueryHint, QueryStoreScope, RecommendedIndex, TableAdvice,
    TableAdviceKind, TuningAdvice, TuningRecommendation,
};
pub use crate::blocking::{BlockNode, Blocking, BlockingChain, HeadKind, LockWait};
pub use crate::check::{Check, CheckAssessment, CheckEngines, CheckEvidence, CheckPlans, CheckStatus, Diagnosis};
pub use crate::collected_window::{
    CollectedComparisonGap, CollectedQueryWindowAnalysis, CollectedWindowComparison, CollectedWindowGap,
    CollectedWindowInput, CollectedWindowSection, CollectedWindowSupersession, MAX_COLLECTED_WINDOW_INPUT_BYTES,
    MAX_COLLECTED_WINDOW_INPUTS, MAX_COLLECTED_WINDOW_ROWS,
};
pub use crate::commit_pipeline::{
    CommitPipelineContextBinding, CommitPipelineCounter, CommitPipelineCounterKind, CommitPipelineCoverage,
    CommitPipelineFact, CommitPipelineIncrease, CommitPipelineInterval, CommitPipelineIntervalGap,
    CommitPipelineIntervalIssue, CommitPipelineIntervalMechanism, CommitPipelineIntervalScope,
    CommitPipelineIntervalValue, CommitPipelineOriginal, CommitPipelineProducerActor, CommitPipelineReport,
    CommitPipelineStage, MAX_COMMIT_PIPELINE_FACTS,
};
pub use crate::compilation::CompilationMemory;
pub use crate::connection_outcomes::{
    ConnectionOutcomeAvailability, ConnectionOutcomeMetricKind, ConnectionOutcomeMetricSpec,
    ConnectionOutcomeObservation, ConnectionOutcomeProfile, ConnectionOutcomeRate, ConnectionOutcomeSnapshot,
    MAX_CONNECTION_OUTCOME_ROWS,
};
pub use crate::coverage::{Coverage, Source, SourceOutcome, SourceState, same_source, source_id};
pub use crate::dashboard::{Dashboard, DashboardLive, ItemKind, Tile, TileItem, TileKey, TileMetric, TileStatus};
#[cfg(test)]
use crate::derived_diagnosis::tests;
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
pub use crate::diagnostic_ancestry::{
    DiagnosticAncestryReference, DiagnosticAncestryRole, DiagnosticAncestryTarget, MAX_DIAGNOSTIC_ANCESTRY_LINKS,
};
pub use crate::digest::{
    Digest, DigestChanges, DigestCounts, DigestDay, DigestDeadlockPattern, DigestDeadlocks, DigestDetail,
    DigestFinding, DigestIndexAdvice, DigestIndexCreate, DigestIndexDrop, DigestMetric, DigestQuery, DigestTopQuery,
};
pub use crate::drift::{Drift, DriftItem, DriftKind, DriftPresence, DriftSide, server_label};
pub use crate::events::{ChangeEvent, EventAction, EventKind, EventLink, EventSource};
pub use crate::facts::EngineFact;
pub use crate::finding_facts::{
    AdviceDisposition, AdviceFacts, ApplicationAdvice, CatalogObjectRef, DashboardSignalSlot, ElapsedTimeExplanation,
    FindingBloat, FindingCause, FindingFacts, FindingLargeRows, FindingLockWait, FindingLogWrite, FindingPlanChange,
    FindingPlanRecommendation, FindingRole, FindingRuntimeVariation, FixActionKind, IndexAdviceRole, NothingToCheck,
    PLAN_VARIANT_MIN_RUNS, PlanBaseline, StatementEvidence, StatementGrantReference, StatementQuote,
    WorkloadDependency,
};
pub use crate::incident_read::{
    IncidentAnalysisContext, IncidentEvidenceAvailability, IncidentEvidenceRelationship, IncidentReadGap,
    IncidentReadReport,
};
pub use crate::local_capture_analysis::{LocalCaptureAnalysisKind, LocalCaptureReadPlan, LocalSnapshotReport};
pub use crate::maintenance::{
    MAX_MAINTENANCE_ENTRIES, MAX_MAINTENANCE_OBSERVATIONS, MAX_MAINTENANCE_REFERENCES_PER_ENTRY,
    MAX_MAINTENANCE_STATEMENT_BYTES, MaintenanceClassification, MaintenanceClassificationIssue, MaintenanceDirection,
    MaintenanceKind, MaintenanceParticipation, MaintenanceReference, MaintenanceRelationIssue, MaintenanceReport,
    classify_maintenance_for_grammar,
};
pub use crate::memory_participants::{
    MemoryGrantAdmission, MemoryParticipantExplanation, MemoryParticipantMechanism, MemoryParticipantReference,
    MemoryParticipantsReport,
};
pub use crate::observation::{Observation, ObservationBody, ObservationWindow, SourceId};
pub use crate::operations::{
    MemoryLimit, NodeResource, NodeResources, ProcessMemory, QueryTermination, TerminationHistory, TerminationReason,
};
pub use crate::posture::{POSTURE_SOURCE, PostureSnapshot};
pub use crate::provider::{
    ExplainMode, Provider, RecordedStatement, ServerStatement, SnapshotOptIn, SnapshotOptions, TelemetryProvider,
};
pub use crate::provider_observation::{
    MAX_PROVIDER_ACQUISITION_BYTES, MAX_PROVIDER_READERS, ProviderAcquisitionSummary, ProviderAttempt, ProviderCall,
    ProviderFactoryObservation, ProviderFactoryOutcome, ProviderFactorySpan, ProviderOperationObservation,
    ProviderReadContext, ProviderReadCoverage, ProviderReadDisposition, ProviderReadFailure, ProviderReadGap,
    ProviderReadKind, ProviderReadObservation, ProviderReaderDisposition, ProviderReaderObservation,
    ProviderReaderObserver, ProviderReaderSummary, ProviderSetupAccounting,
};
pub use crate::published_resources::{
    MAX_PUBLISHED_RESOURCE_PAGE_ROWS, PublishedDatabaseResource, PublishedResourceCoverage, PublishedResourceCursor,
    PublishedResourceGap, PublishedResourcePosition, PublishedResourceRequest, PublishedResourceSelector,
    PublishedResourceTime, PublishedResourceWindow, PublishedResources,
};
pub use crate::query_temporary_work::{StatementTemporaryWork, TemporaryWorkExplanation};
pub use crate::recipe_qualification::{
    RecipeQualificationAssessment, RecipeQualificationGap, RecipeQualificationState, RecipeQualificationSummary,
};
pub use crate::refinement::{
    FixWithholdingBasis, HistoryBasis, PresentationAspect, RefinementDecision, RefinementOutcome,
};
pub use crate::reports::backup_history_report::{BackupHistoryEntry, BackupHistoryReport};
pub use crate::reports::blocking_report::{
    BlockingReport, MetadataQueueExplanation, MetadataQueueReport, OutputBlockingExplanation, OutputBlockingReport,
};
pub use crate::reports::cache_entry_memory_report::{
    CacheEntryContextDifference, CacheEntryMemoryExplanation, CacheEntryMemoryReport, CacheEntryPopulationComparison,
    CacheEntryRetainedChange,
};
pub use crate::reports::cached_plan_report::{
    CachedPlanEntry, CachedPlanIdentity, CachedPlanLimit, CachedPlanLimitation, CachedPlanPayload, CachedPlanReport,
    CollectedCachedPlanAnalysis,
};
pub use crate::reports::cdc_report::CdcReport;
pub use crate::reports::change_capture_report::{
    ChangeCaptureEntry, ChangeCaptureEntryKind, ChangeCaptureField, ChangeCaptureReports,
};
pub use crate::reports::change_feed_report::ChangeFeedReport;
pub use crate::reports::columnstore_rowgroup_report::{ColumnstoreRowgroupEntry, ColumnstoreRowgroupReport};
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
pub use crate::reports::configured_log_rate_report::{
    ConfiguredLogRateEntry, ConfiguredLogRateReport, ConfiguredLogRateScope,
};
pub use crate::reports::connection_outcome_report::{
    ConnectionOutcomeEntry, ConnectionOutcomeMetric, ConnectionOutcomeReference, ConnectionOutcomeReport,
};
pub use crate::reports::counter_ratio_report::{CounterRatioEntry, CounterRatioReport};
pub use crate::reports::current_request_work_report::{CurrentRequestWorkEntry, CurrentRequestWorkReport};
pub use crate::reports::database_properties_report::{DatabasePropertiesReport, DatabasePropertyField};
pub use crate::reports::full_text_population_report::{
    FullTextPopulationEntry, FullTextPopulationOrigin, FullTextPopulationReport,
};
pub use crate::reports::galera_report::{GaleraOrigin, GaleraReport};
pub use crate::reports::group_replication_report::{GroupReplicationOrigin, GroupReplicationReport};
pub use crate::reports::hyperscale_log_component_report::{HyperscaleLogComponentEntry, HyperscaleLogComponentReport};
pub use crate::reports::incident_history_report::{
    IncidentHistoryEntry, IncidentHistoryEvidence, IncidentHistoryProvenance, IncidentHistoryReport,
    MAX_INCIDENT_HISTORY_REVISIONS,
};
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
    JobAcquisitionReference, JobEntry, JobEntryKind, JobExecution, JobExecutionAssessment, JobExecutionDiagnostics,
    JobExecutionEvent, JobExecutionIdentity, JobExecutionKind, JobExecutionLabel, JobExecutionLabelOrigin,
    JobExecutionPlacement, JobExecutionProjection, JobExecutionReference, JobExecutionSourceCoverage,
    JobExecutionStatus, JobExecutionTime, JobsReport, MAX_JOB_EXECUTION_ENTRIES, MAX_JOB_EXECUTION_RECORDS,
    MAX_JOB_EXECUTION_SOURCES,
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
    ObservedProbeAttempt, ObservedScanAttempt, OriginalProbeResult, ProbeOutcome, ProviderAcquisitionReport,
    ProviderReaderExplanation, ReadWorkExplanation, RecordedProviderAcquisition,
};
pub use crate::reports::replication_report::{
    ReplicationCondition, ReplicationEntry, ReplicationField, ReplicationFieldGroup, ReplicationReference,
    ReplicationReport,
};
pub use crate::reports::retained_failure_report::{RetainedFailureExplanation, RetainedFailureReport};
pub use crate::reports::runtime_distribution_report::{RuntimeDistributionExplanation, RuntimeDistributionReport};
pub use crate::reports::session_census_report::{
    RecentClientPopulationCoverage, SessionCensusClientGroup, SessionCensusClientGroups, SessionCensusEntry,
    SessionCensusField, SessionCensusRecentClients, SessionCensusReport, SessionClientDatabase, SessionClientGroupKey,
};
pub use crate::reports::source_overhead_report::{
    CollectedSourceOverheadAnalysis, SourceConnectionExplanation, SourceNativeIntervalExplanation,
    SourceOverheadCaptureSummary, SourceOverheadEvidence, SourceOverheadReport,
};
pub use crate::reports::statement_grant_report::{StatementGrantExplanation, StatementGrantRead, StatementGrantReport};
pub use crate::reports::statement_work_report::{StatementOutcomeCounts, StatementWorkEntry, StatementWorkReport};
pub use crate::reports::storage_report::{StorageEntry, StorageField, StorageFileSummary, StorageReport};
pub use crate::reports::table_full_text_report::{TableFullTextEntry, TableFullTextReport};
pub use crate::reports::table_memory_report::{TableMemoryOrigin, TableMemoryReport};
pub use crate::reports::table_temporal_report::{TableTemporalEntry, TableTemporalField, TableTemporalReport};
pub use crate::reports::task_space_report::{
    TaskAllocationActivity, TaskSpaceCurrentRequest, TaskSpaceExplanation, TaskSpaceReport,
};
pub use crate::reports::tempdb_metadata_memory_report::{TempdbMetadataMemoryEntry, TempdbMetadataMemoryReport};
pub use crate::reports::tuning_report::{TuningExplanation, TuningReport};
pub use crate::reports::wait_counter_report::{WaitCounterEntry, WaitCounterIssue, WaitCounterReport};
pub use crate::reports::{
    blocking_report, cache_entry_memory_report, cached_plan_report, compilation_report, compiler_admission_report,
    completed_spill_report, connection_outcome_report, counter_ratio_report, current_request_work_report,
    incident_history_report, jobs_report, maintenance_blocking_report, maintenance_progress_report,
    page_server_read_report, page_wait_report, query_runtime_report, query_store_statement_report, query_wait_report,
    replication_report, retained_failure_report, runtime_distribution_report, source_overhead_report,
    statement_grant_report, statement_work_report, task_space_report, tuning_report, wait_counter_report,
};
pub use crate::runtime_distribution::{
    DistributionPopulation, MAX_RUNTIME_DISTRIBUTIONS, MAX_RUNTIME_HISTOGRAM_BUCKETS, RuntimeDistribution,
    RuntimeDistributionIssue, RuntimeDistributionOrigin, RuntimeDuration, RuntimeHistogramBucket, RuntimeQuantile,
};
pub use crate::runtime_population::{
    MAX_RUNTIME_POPULATIONS, NativeRuntimePopulation, NativeRuntimePopulationCatalog, PopulationAcquisition,
    PopulationSnapshots, RuntimePopulation, RuntimePopulationCatalog, RuntimePopulationMembership,
    RuntimePopulationProperties,
};
pub use crate::source_acquisition::{
    CapturedSourceAcquisition, HistoricalSourceOverhead, MAX_RECORDED_SOURCE_ACQUISITIONS, RecordedSourceAcquisition,
    SourceAcquisitionSeal, append_source_acquisition, source_acquisition_positions,
};
pub use crate::verification::{Verification, VerifiedFinding, VerifyStatus, compare_reports};
pub use crate::waits::{
    ActivityCategory, ActivityEvent, ActivityHistory, ActivityPeriod, ActivityQuery, ActivityReport, CleanupHolder,
    OpenTransaction, Pressure, QueryWaitCoverage, Signal, SignalScope, SignalStatus, SignalUnit, TransactionActivity,
    WaitCategory, WaitQuery, WaitSample, WaitScope, WaitsReport, signal_id,
};
pub use crate::warehouse_artifact::{
    MAX_WAREHOUSE_ARTIFACT_CHUNK_CHARS, MAX_WAREHOUSE_ARTIFACT_PAYLOADS, MAX_WAREHOUSE_ARTIFACT_RECORDS,
    MAX_WAREHOUSE_ARTIFACT_REFERENCES, WarehouseArtifactGap, WarehouseArtifactQuery, WarehouseArtifactRecord,
    WarehouseArtifactReport, WarehouseArtifactScope, WarehouseArtifactText, WarehouseArtifactTextCursor,
    WarehouseArtifactTextRead, WarehouseDefinitionArtifact,
};
use crate::warehouse_connection::prepare_incident_report;
pub use crate::warehouse_connection::{
    SaveWarehouseConnection, WarehouseAnalysisLimitations, WarehouseAwsProfile, WarehouseAzureProfile,
    WarehouseConnectionInfo, WarehouseConnectionRef, WarehouseConnectionSettings, WarehouseEndpoint,
    WarehouseIncidentView, WarehouseRecovery,
};
pub use crate::warehouse_fleet::{
    DEFAULT_WAREHOUSE_FLEET_MAX_AGE_SECONDS, MAX_WAREHOUSE_FLEET_AGE_SECONDS, MAX_WAREHOUSE_FLEET_PAGE_ROWS,
    WarehouseCollectorTarget, WarehouseFleetCursor, WarehouseFleetFilter, WarehouseFleetFreshness, WarehouseFleetGap,
    WarehouseFleetReport, WarehouseFleetRequest, WarehouseFleetRow, WarehouseFleetRowTelemetry,
    WarehouseFleetSharedGroup, WarehouseFleetSort, WarehouseFleetSummary,
};
pub use crate::warehouse_window::{
    DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS, MAX_WAREHOUSE_WINDOW_PAGE_ROWS, WarehouseWindowGap, WarehouseWindowQuery,
    WarehouseWindowReport, WarehouseWindowView, WindowActivityPoint, WindowClickHouseCapture, WindowJobsPoint,
    WindowMemoryClerkPoint, WindowMemoryGrantKind, WindowMemoryGrantPoint, WindowNativeClock, WindowOriginal,
    WindowOriginalTime, WindowPublishedAnalysis, WindowPublishedChange, WindowPublishedFinding, WindowPublishedRules,
    WindowReplicationPoint, WindowResourceCapture, WindowRowPlacement, WindowRowTime, WindowSchemaCatalog,
    WindowSpillPoint, WindowStoragePoint, WindowTelemetry, WindowWaitDelta, WindowWaitInterval, WindowWorkload,
    prepare_window_report_for_reader, window_native_clock,
};
pub use culprit_model::cleanup_report;
pub use culprit_model::cleanup_report::{
    CleanupBoundary, CleanupExplanation, CleanupMechanism, CleanupReference, CleanupReport,
};
pub use culprit_model::{GenericSection, JobEntryRow, JobsSection, SectionCell, SectionStatus};
pub use culprit_mssql::resources::managed_instance::report::{
    ManagedInstanceResourceField, ManagedInstanceResourceInterval, ManagedInstanceResourceReport,
};

#[cfg(test)]
mod test_support;
