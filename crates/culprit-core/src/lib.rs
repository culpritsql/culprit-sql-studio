extern crate self as culprit_core;

pub use culprit_model::engine_owners::MAX_OWNER_DEPTH;
pub use culprit_model::{EngineOwners, OwnerVisitor, OwnerWalkError, OwnerWalkResult};

pub mod actual;
pub mod changes;
pub mod cloud;
pub use culprit_model::Secret;
pub use culprit_model::{CheckId, Counter, FindingId, MetricKey};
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
pub mod index_filter;
pub mod io_accounting;
#[cfg(all(test, feature = "telemetry"))]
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
#[cfg(feature = "telemetry")]
pub mod read_adapter;
pub mod redact;
pub mod serialization;
pub mod signals;
pub mod sql;
#[cfg(feature = "telemetry")]
pub mod telemetry;
#[cfg(not(feature = "telemetry"))]
#[path = "portable_telemetry.rs"]
pub mod telemetry;
pub mod wait_resources;
pub mod window;

pub use actual::page_server_io::{PlanPageServerIo, PlanPageServerIoIssue, PlanPageServerMetric};
pub use actual::{ActualSummary, NodeProgress, NodeRuntime, NodeState, self_times};
#[cfg(feature = "telemetry")]
pub use actual::{QueryProgress, SessionProgressContext};
pub use changes::Period;
#[cfg(feature = "telemetry")]
pub use changes::{ChangeRequest, ChangeStatus, Changes, PeriodStats, PlanSwitch, QueryChange};
pub use cloud::CloudProvider;
#[cfg(feature = "telemetry")]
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
#[cfg(feature = "telemetry")]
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
#[cfg(feature = "telemetry")]
pub use engines::{ResolvedReport, ResolvedSnapshot};
pub use error::{Error, ErrorCode, ErrorDetail, Result};
pub use finding::*;
pub use io_accounting::{FileIoContext, IoAccounting};
pub use measurement::*;
pub use model::*;
pub use native_log_analysis::{
    ExtendedEventsBatch, ExtendedEventsFormat, ImportedEventDeadlock, ImportedEventLocation, NativeLogArtifact,
    NativeLogFormat, NativeLogIssue, NativeLogLimits, NativeLogProblem,
};
#[cfg(feature = "telemetry")]
pub use native_log_analysis::{ImportedNativeEvents, NativeLogAnalysis};
pub use plan::*;
pub use plan_facts::{
    PlanAutomaticIndex, PlanChangedColumn, PlanConversion, PlanConversionIssue, PlanExecutionMode, PlanFacts,
    PlanIndexColumns, PlanMemoryGrantFeedback, PlanMemoryGrantFeedbackIssue, PlanMemoryGrantFeedbackState,
    PlanNodeFacts, PlanParentRelationship, PlanSampleSource,
};
pub use plan_format::PlanFormat;
pub use plan_view::{PlanInsightShare, PlanOperatorView, PlanPageServerIoView, PlanView};
pub use platform::Platform;
#[cfg(feature = "telemetry")]
pub use provenance::ReportEvidence;
pub use provenance::{
    AnalysisExtension, AnalysisOrigin, AnalysisProvenance, AnalysisStage, BaselinePurpose, BaselineReference,
    CollectionProvenance, ComponentVersion, PipelineProvenance, ScanReference,
};
#[cfg(feature = "telemetry")]
pub use signals::{
    ColumnHistogram, ConstraintIssue, ConstraintKind, ContentionBaseline, CountBaseline, EscalationBaseline, FileIo,
    FileKind, FileScope, FileWriteOperation, IndexContention, IndexEscalationCounts, IndexLockCounts, QueryCosts,
    Replica, ReplicaCondition, ReplicaRole, SizeBaseline, TableStorage, escalations_by_table,
};
pub use sql::{ColumnSort, SortDirection, TablePreview, TablePreviewOptions};
pub use telemetry::{FileSize, FileSizeLimit};
pub use wait_resources::{ObservedWaitResource, WaitResourceKind};
pub use window::{MAX_WINDOW_MINUTES, MINUTES_PER_DAY, parse_window, window_label};

#[cfg(feature = "telemetry")]
pub mod advice;
#[cfg(feature = "telemetry")]
pub mod analysis;
#[cfg(feature = "telemetry")]
pub mod blocking;
#[cfg(feature = "telemetry")]
pub mod catalog_projection;
#[cfg(feature = "telemetry")]
pub mod check;
#[cfg(feature = "telemetry")]
pub mod collected_analysis;
#[cfg(feature = "telemetry")]
pub mod collected_resource_analysis;
#[cfg(feature = "telemetry")]
mod collected_window;
#[cfg(feature = "telemetry")]
mod commit_pipeline;
#[cfg(feature = "telemetry")]
pub mod compilation;
#[cfg(feature = "telemetry")]
pub mod connection_outcomes;
#[cfg(feature = "telemetry")]
pub mod counter_rates;
#[cfg(feature = "telemetry")]
pub mod coverage;
#[cfg(feature = "telemetry")]
pub mod dashboard;
#[cfg(feature = "telemetry")]
pub mod derived_diagnosis;
#[cfg(feature = "telemetry")]
mod diagnostic_ancestry;
#[cfg(feature = "telemetry")]
pub mod digest;
#[cfg(feature = "telemetry")]
pub mod drift;
#[cfg(feature = "telemetry")]
pub mod events;
#[cfg(feature = "telemetry")]
pub mod facts;
#[cfg(feature = "telemetry")]
pub mod finding_facts;
#[cfg(feature = "telemetry")]
mod incident_read;
#[cfg(feature = "telemetry")]
pub mod local_capture_analysis;
#[cfg(feature = "telemetry")]
pub mod maintenance;
#[cfg(feature = "telemetry")]
pub mod memory_participants;
#[cfg(feature = "telemetry")]
pub mod observation;
#[cfg(feature = "telemetry")]
pub mod operations;
#[cfg(feature = "telemetry")]
pub mod posture;
#[cfg(feature = "telemetry")]
pub mod provider;
#[cfg(feature = "telemetry")]
mod provider_observation;
#[cfg(feature = "telemetry")]
mod published_resources;
#[cfg(feature = "telemetry")]
pub mod query_temporary_work;
#[cfg(feature = "telemetry")]
mod recipe_qualification;
#[cfg(feature = "telemetry")]
pub mod refinement;
#[cfg(feature = "telemetry")]
pub mod reports;
#[cfg(feature = "telemetry")]
pub mod runtime_distribution;
#[cfg(feature = "telemetry")]
pub mod runtime_population;
#[cfg(feature = "telemetry")]
mod source_acquisition;
#[cfg(feature = "telemetry")]
pub mod verification;
#[cfg(feature = "telemetry")]
pub mod waits;
#[cfg(feature = "telemetry")]
mod warehouse_artifact;
#[cfg(feature = "telemetry")]
mod warehouse_connection;
#[cfg(feature = "telemetry")]
mod warehouse_fleet;
#[cfg(feature = "telemetry")]
mod warehouse_window;

#[cfg(feature = "telemetry")]
mod telemetry_reexports {
    pub use crate::advice::*;
    pub use crate::blocking::{BlockNode, Blocking, BlockingChain, HeadKind, LockWait};
    pub use crate::check::{Check, CheckAssessment, CheckEngines, CheckEvidence, CheckPlans, CheckStatus, Diagnosis};
    pub use crate::collected_window::*;
    pub use crate::commit_pipeline::*;
    pub use crate::compilation::CompilationMemory;
    pub use crate::connection_outcomes::*;
    pub use crate::coverage::{Coverage, Source, SourceOutcome, SourceState, same_source, source_id};
    pub use crate::dashboard::{Dashboard, DashboardLive, ItemKind, Tile, TileItem, TileKey, TileMetric, TileStatus};
    pub use crate::derived_diagnosis::*;
    pub use crate::diagnostic_ancestry::*;
    pub use crate::digest::{
        Digest, DigestChanges, DigestCounts, DigestDay, DigestDeadlockPattern, DigestDeadlocks, DigestDetail,
        DigestFinding, DigestIndexAdvice, DigestIndexCreate, DigestIndexDrop, DigestMetric, DigestQuery,
        DigestTopQuery,
    };
    pub use crate::drift::{Drift, DriftItem, DriftKind, DriftPresence, DriftSide, server_label};
    pub use crate::events::{ChangeEvent, EventAction, EventKind, EventLink, EventSource};
    pub use crate::facts::EngineFact;
    pub use crate::finding_facts::*;
    pub use crate::incident_read::*;
    pub use crate::local_capture_analysis::{LocalCaptureAnalysisKind, LocalCaptureReadPlan, LocalSnapshotReport};
    pub use crate::maintenance::*;
    pub use crate::memory_participants::{
        MemoryGrantAdmission, MemoryParticipantExplanation, MemoryParticipantMechanism, MemoryParticipantReference,
        MemoryParticipantsReport,
    };
    pub use crate::observation::{Observation, ObservationBody, ObservationWindow, SourceId};
    pub use crate::operations::{
        MemoryLimit, NodeResource, NodeResources, ProcessMemory, QueryTermination, TerminationHistory,
        TerminationReason,
    };
    pub use crate::posture::{POSTURE_SOURCE, PostureSnapshot};
    pub use crate::provider::{
        ExplainMode, Provider, RecordedStatement, ServerStatement, SnapshotOptIn, SnapshotOptions, TelemetryProvider,
    };
    pub use crate::provider_observation::*;
    pub use crate::published_resources::*;
    pub use crate::query_temporary_work::{StatementTemporaryWork, TemporaryWorkExplanation};
    pub use crate::recipe_qualification::*;
    pub use crate::refinement::{
        FixWithholdingBasis, HistoryBasis, PresentationAspect, RefinementDecision, RefinementOutcome,
    };
    pub use crate::reports::backup_history_report::{BackupHistoryEntry, BackupHistoryReport};
    pub use crate::reports::blocking_report::{
        BlockingReport, MetadataQueueExplanation, MetadataQueueReport, OutputBlockingExplanation, OutputBlockingReport,
    };
    pub use crate::reports::cache_entry_memory_report::{
        CacheEntryContextDifference, CacheEntryMemoryExplanation, CacheEntryMemoryReport,
        CacheEntryPopulationComparison, CacheEntryRetainedChange,
    };
    pub use crate::reports::cached_plan_report::{
        CachedPlanEntry, CachedPlanIdentity, CachedPlanLimit, CachedPlanLimitation, CachedPlanPayload,
        CachedPlanReport, CollectedCachedPlanAnalysis,
    };
    pub use crate::reports::cdc_report::CdcReport;
    pub use crate::reports::change_capture_report::{
        ChangeCaptureEntry, ChangeCaptureEntryKind, ChangeCaptureField, ChangeCaptureReports,
    };
    pub use crate::reports::change_feed_report::ChangeFeedReport;
    pub use crate::reports::cleanup_report::{
        CleanupBoundary, CleanupExplanation, CleanupMechanism, CleanupReference, CleanupReport,
    };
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
    pub use crate::reports::configured_log_rate_report::*;
    pub use crate::reports::connection_outcome_report::*;
    pub use crate::reports::counter_ratio_report::{CounterRatioEntry, CounterRatioReport};
    pub use crate::reports::current_request_work_report::{CurrentRequestWorkEntry, CurrentRequestWorkReport};
    pub use crate::reports::database_properties_report::{DatabasePropertiesReport, DatabasePropertyField};
    pub use crate::reports::full_text_population_report::{
        FullTextPopulationEntry, FullTextPopulationOrigin, FullTextPopulationReport,
    };
    pub use crate::reports::galera_report::{GaleraOrigin, GaleraReport};
    pub use crate::reports::group_replication_report::{GroupReplicationOrigin, GroupReplicationReport};
    pub use crate::reports::hyperscale_log_component_report::*;
    pub use crate::reports::incident_history_report::*;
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
    pub use crate::reports::jobs_report::*;
    pub use crate::reports::maintenance_blocking_report::MaintenanceBlockingReport;
    pub use crate::reports::maintenance_progress_report::{MaintenanceProgressEntry, MaintenanceProgressReport};
    pub use crate::reports::managed_instance_resource_report::{
        ManagedInstanceResourceField, ManagedInstanceResourceInterval, ManagedInstanceResourceReport,
    };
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
    pub use crate::reports::provider_acquisition_report::*;
    pub use crate::reports::replication_report::*;
    pub use crate::reports::retained_failure_report::{RetainedFailureExplanation, RetainedFailureReport};
    pub use crate::reports::runtime_distribution_report::*;
    pub use crate::reports::session_census_report::{
        RecentClientPopulationCoverage, SessionCensusClientGroup, SessionCensusClientGroups, SessionCensusEntry,
        SessionCensusField, SessionCensusRecentClients, SessionCensusReport, SessionClientDatabase,
        SessionClientGroupKey,
    };
    pub use crate::reports::source_overhead_report::{
        CollectedSourceOverheadAnalysis, SourceConnectionExplanation, SourceNativeIntervalExplanation,
        SourceOverheadCaptureSummary, SourceOverheadEvidence, SourceOverheadReport,
    };
    pub use crate::reports::statement_grant_report::{
        StatementGrantExplanation, StatementGrantRead, StatementGrantReport,
    };
    pub use crate::reports::statement_work_report::{StatementOutcomeCounts, StatementWorkEntry, StatementWorkReport};
    pub use crate::reports::storage_report::{StorageEntry, StorageField, StorageFileSummary, StorageReport};
    pub use crate::reports::table_full_text_report::{TableFullTextEntry, TableFullTextReport};
    pub use crate::reports::table_memory_report::{TableMemoryOrigin, TableMemoryReport};
    pub use crate::reports::table_temporal_report::{TableTemporalEntry, TableTemporalField, TableTemporalReport};
    pub use crate::reports::task_space_report::*;
    pub use crate::reports::tempdb_metadata_memory_report::{TempdbMetadataMemoryEntry, TempdbMetadataMemoryReport};
    pub use crate::reports::tuning_report::{TuningExplanation, TuningReport};
    pub use crate::reports::wait_counter_report::{WaitCounterEntry, WaitCounterIssue, WaitCounterReport};
    pub use crate::reports::{
        blocking_report, cache_entry_memory_report, cached_plan_report, cleanup_report, compilation_report,
        compiler_admission_report, completed_spill_report, connection_outcome_report, counter_ratio_report,
        current_request_work_report, incident_history_report, jobs_report, maintenance_blocking_report,
        maintenance_progress_report, page_server_read_report, page_wait_report, query_runtime_report,
        query_store_statement_report, query_wait_report, replication_report, retained_failure_report,
        runtime_distribution_report, source_overhead_report, statement_grant_report, statement_work_report,
        task_space_report, tuning_report, wait_counter_report,
    };
    pub use crate::runtime_distribution::*;
    pub use crate::runtime_population::*;
    pub use crate::source_acquisition::*;
    pub use crate::verification::{Verification, VerifiedFinding, VerifyStatus, compare_reports};
    pub use crate::waits::{
        ActivityCategory, ActivityEvent, ActivityHistory, ActivityPeriod, ActivityQuery, ActivityReport, CleanupHolder,
        OpenTransaction, Pressure, QueryWaitCoverage, Signal, SignalScope, SignalStatus, SignalUnit,
        TransactionActivity, WaitCategory, WaitQuery, WaitSample, WaitScope, WaitsReport, signal_id,
    };
    pub use crate::warehouse_artifact::*;
    pub use crate::warehouse_connection::*;
    pub use crate::warehouse_fleet::*;
    pub use crate::warehouse_window::*;
    pub use culprit_model::{GenericSection, JobEntryRow, JobsSection, SectionCell, SectionStatus};
}
#[cfg(feature = "telemetry")]
pub use telemetry_reexports::*;

#[cfg(test)]
mod test_support;
