//! Closed SQL Server fact catalogue shared by live capture and retained replay.
//!
//! Type parameters are supplied by the host for envelope types that refer back to its
//! cross-engine capture, observation or prepared-report graph.

use crate::backup_history::{MssqlBackupHistoryObservation, MssqlBackupHistoryScope};
use crate::catalog::check_constraints::MssqlCheckConstraint;
use crate::catalog::columns::MssqlColumnDefinition;
use crate::catalog::foreign_keys::MssqlForeignKey;
use crate::catalog::index_operations::MssqlIndexOperations;
use crate::catalog::indexes::{MssqlIndexSnapshot, MssqlIndexedViewCatalog};
use crate::catalog::missing_indexes::MssqlMissingIndexSnapshot;
use crate::catalog::objects::MssqlCatalogObject;
use crate::catalog::partitions::MssqlPartitionBoundary;
use crate::catalog::statistics::MssqlStatisticsSnapshot;
use crate::catalog::tables::MssqlTableSnapshot;
use crate::catalog::triggers::MssqlDmlTrigger;
use crate::columnstore_rowgroups::{MssqlColumnstoreRowgroup, MssqlColumnstoreTarget};
use crate::memory_failures::{MemoryFailureSnapshot, MssqlOutOfMemoryObservation};
use crate::native_failures::extended_events::MssqlExtendedEventsSnapshot;
use crate::operations::cdc::MssqlCdcObservation;
use crate::operations::change_feed::MssqlChangeFeedObservation;
use crate::operations::full_text_populations::{
    MssqlFullTextPopulation, MssqlFullTextPopulationMetadata, MssqlFullTextPopulationTarget,
};
use crate::operations::persistent_versions::MssqlPersistentVersionStore;
use crate::operations::queues::QueueSample;
use crate::operations::table_memory::{MssqlTableMemory, MssqlTableMemoryMetadata};
use crate::operations::transactions::{MssqlCleanupHorizon, MssqlCleanupTransaction};
use crate::replication::hyperscale::{MssqlHyperscaleReplica, MssqlReplicationScope};
use crate::resources::hyperscale_log_components::HyperscaleLogComponent;
use crate::resources::log_rates::ConfiguredLogRateLimits;
use crate::resources::managed_instance::MssqlManagedInstanceResourceHistory;
use crate::source_read::MssqlQuestion;
use crate::workload_advice::AutomaticTuningOption;
use culprit_model::NativeIdentity;
use culprit_mssql_portable::plan::{MssqlExtendedEventObservation, MssqlObjectIdentity};
use culprit_protocol::{DiagnosticCaptureRef, NativeReadContext};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Closed catalog of SQL Server facts across live scans, captures, object definitions, replication, and scopes.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum MssqlFact<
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
    DatabasePropertiesRead,
    PageWaitSnapshot,
    TaskSpaceSnapshot,
    CompilerAdmissionSnapshot,
    RecordedPerformanceCounters,
    RecordedQueryHistoryRead,
    MssqlDatabaseFile,
    DatabasePropertiesObservation,
    MssqlInstanceResourceObservation,
    MssqlWorkerStarvationPoint,
    MssqlCurrentExecutionProfilePoint,
    MssqlAgentJob,
    MssqlAgentStep,
    MssqlAgentHistory,
    MssqlAgentContext,
    StatementGrantStatistics,
    MssqlCacheEntryMemory,
    MssqlQueryCompilation,
    CachedStatementRuntime,
    CompilerWaiterObservation,
    PageWaitObservation,
    PageWaitWriterObservation,
    PageTaskHolderObservation,
    TaskSpaceObservation,
    ExecutionGrantObservation,
    FileIoCounters,
    MssqlReadableSecondaryRecoveryPoint,
    MssqlCurrentRequestWorkObservation,
    NativeTuningRecommendation,
    NativeForcedPlan,
    NativeQueryHint,
    MssqlCachedDefinition,
    MssqlRetainedPlanDefinition,
    AvailabilityReplicaSample,
    GeoReplicationSample,
    MssqlAzureReplicaState,
    MssqlSessionReadWork,
    MssqlReadableResourceHistory,
    MssqlAgentJobsMetadata,
    CacheEntryMemoryFocus,
    MssqlPoolCurrentAuthority,
    MssqlPoolSettingsMembership,
    ActivityWaitFocusResult,
    PageTaskHolderFocus,
    PageWaitWriterFocus,
    ActivityCompilationAdmissionFocusResult,
    ActivityRequestSelector,
> {
    SourceQuestion(MssqlQuestion),
    FocusedRequestMemoryScope {
        result: Box<ActivityRequestMemoryFocusResult>,
    },
    ReadableSecondaryRecoveryScope,
    // Snapshot & read containers
    IndexedViews(Box<MssqlIndexedViewCatalog>),
    IndexedViewOriginal(RecordedOperationalRead),
    IndexConfiguration(RecordedOperationalRead),
    ManagedInstanceResources(Box<RecordedManagedInstanceResourceRead>),
    PoolSettings(Box<RecordedPoolSettingsRead>),
    CachedRuntime(Box<CachedRuntimeRead>),
    MemoryClerks(Box<CapturedOperationalRead>),
    TableMemory(RecordedOperationalRead),
    FullTextPopulation(RecordedOperationalRead),
    ChangeCapture(Box<RecordedChangeCaptureHistories>),
    NumaNodes(RecordedOperationalRead),
    ProcessCpuOriginal(RecordedOperationalRead),
    TempdbMetadataMemory(Box<CapturedOperationalRead>),
    HyperscaleLogComponents(Box<CapturedOperationalRead>),
    QueryCompilation(Box<CompilationSnapshot>),
    AgentJobs {
        snapshot: Box<MssqlAgentJobsSnapshot>,
        read_complete: bool,
    },
    ExtendedEvents(Box<MssqlExtendedEventsSnapshot>),
    MemoryFailures(Box<MemoryFailureSnapshot>),
    Cleanup(Box<CleanupSnapshot>),
    Storage(Box<StorageRead>),
    DatabasePropertiesRead(Box<DatabasePropertiesRead>),
    PageWaits(Box<PageWaitSnapshot>),
    TaskSpaceRead(Box<TaskSpaceSnapshot>),
    CompilerAdmission(Box<CompilerAdmissionSnapshot>),
    DatabasePerformanceCounters(Box<RecordedPerformanceCounters>),
    RuntimeFragments(Box<RecordedQueryHistoryRead>),
    QueryWaitFragments(Box<RecordedQueryHistoryRead>),

    // Operational sample rows
    MssqlDatabaseFile(Box<MssqlDatabaseFile>),
    DatabaseProperties(Box<DatabasePropertiesObservation>),
    MssqlInstanceResources(Box<MssqlInstanceResourceObservation>),
    MssqlWorkerStarvation(Box<MssqlWorkerStarvationPoint>),
    MssqlCurrentExecutionProfile(Box<MssqlCurrentExecutionProfilePoint>),
    MssqlOutOfMemory(Box<MssqlOutOfMemoryObservation>),
    MssqlExtendedEvent(Box<MssqlExtendedEventObservation>),
    MssqlAgentJob(Box<MssqlAgentJob>),
    MssqlAgentStep(Box<MssqlAgentStep>),
    MssqlAgentHistory(Box<MssqlAgentHistory>),
    MssqlAgentContext(Box<MssqlAgentContext>),
    MssqlCdc(Box<MssqlCdcObservation>),
    MssqlChangeFeed(Box<MssqlChangeFeedObservation>),
    MssqlBackupHistory(Box<MssqlBackupHistoryObservation>),
    MssqlColumnstoreRowgroup(Box<MssqlColumnstoreRowgroup>),
    MssqlTableMemory(Box<MssqlTableMemory>),
    MssqlFullTextPopulation(Box<MssqlFullTextPopulation>),
    MssqlCleanupHorizon(MssqlCleanupHorizon),
    MssqlCleanupTransaction(Box<MssqlCleanupTransaction>),
    MssqlPersistentVersionStore(Box<MssqlPersistentVersionStore>),
    MssqlStatementGrants(Box<StatementGrantStatistics>),
    MssqlCacheEntryMemory(Box<MssqlCacheEntryMemory>),
    MssqlIndexOperations(Box<MssqlIndexOperations>),
    MssqlTable(Box<MssqlTableSnapshot>),
    MssqlStatistics(Box<MssqlStatisticsSnapshot>),
    MssqlIndex(Box<MssqlIndexSnapshot>),
    MssqlMissingIndex(Box<MssqlMissingIndexSnapshot>),
    MssqlQueryCompilation(Box<MssqlQueryCompilation>),
    HyperscaleLogComponent(Box<HyperscaleLogComponent>),
    MssqlCachedRuntime(Box<CachedStatementRuntime>),
    CompilerWaiter(Box<CompilerWaiterObservation>),
    PageWait(Box<PageWaitObservation>),
    PageWaitWriters(Box<PageWaitWriterObservation>),
    PageTaskHolders(Box<PageTaskHolderObservation>),
    TaskSpace(Box<TaskSpaceObservation>),
    ConfiguredLogRateLimits(Box<ConfiguredLogRateLimits>),
    ExecutionGrant(Box<ExecutionGrantObservation>),
    Queue(QueueSample),
    FileIo(Box<FileIoCounters>),
    ReadableSecondaryRecovery(Box<MssqlReadableSecondaryRecoveryPoint>),
    CurrentRequestWork(Box<MssqlCurrentRequestWorkObservation>),

    // Object-definition, tuning, replication, and session-accounting facts
    MssqlTuningAutomaticOption(AutomaticTuningOption),
    MssqlTuningRecommendation(Box<NativeTuningRecommendation>),
    MssqlTuningForcedPlan(Box<NativeForcedPlan>),
    MssqlTuningQueryHint(Box<NativeQueryHint>),
    MssqlForeignKey(Box<MssqlForeignKey>),
    MssqlColumn(Box<MssqlColumnDefinition>),
    MssqlCheckConstraint(Box<MssqlCheckConstraint>),
    MssqlObject(Box<MssqlCatalogObject>),
    MssqlDmlTrigger(Box<MssqlDmlTrigger>),
    MssqlPartitionBoundary(Box<MssqlPartitionBoundary>),
    MssqlCachedDefinition(Box<MssqlCachedDefinition>),
    MssqlRetainedPlan(Box<MssqlRetainedPlanDefinition>),
    AvailabilityGroup(Box<AvailabilityReplicaSample>),
    GeoLink(Box<GeoReplicationSample>),
    HyperscaleReplica(Box<MssqlHyperscaleReplica>),
    AzureReplicaState(Box<MssqlAzureReplicaState>),
    MssqlSessionReadWork(Box<MssqlSessionReadWork>),

    // Source-observation header scopes
    MssqlReadableResources(Box<MssqlReadableResourceHistory>),
    MssqlManagedInstanceResourcesScope(Box<MssqlManagedInstanceResourceHistory>),
    SuspectPagesScope {
        native_database: Box<NativeIdentity>,
        database_writable: bool,
    },
    BackupHistoryScope {
        scope: Box<MssqlBackupHistoryScope>,
        database_writable: bool,
    },
    MssqlAgentJobsScope {
        metadata: Box<MssqlAgentJobsMetadata>,
    },
    CacheEntryMemoryScope {
        focus: Box<CacheEntryMemoryFocus>,
    },
    MssqlPoolCurrentScope {
        authority: Box<MssqlPoolCurrentAuthority>,
    },
    MssqlPoolSettingsScope {
        membership: Box<MssqlPoolSettingsMembership>,
    },
    MssqlReplicationScope {
        scope: Box<MssqlReplicationScope>,
        database_writable: bool,
    },
    TableMemoryScope {
        target: Box<MssqlObjectIdentity>,
        metadata: Box<MssqlTableMemoryMetadata>,
        database_writable: bool,
    },
    ColumnstoreRowgroupsScope {
        target: Box<MssqlColumnstoreTarget>,
        index_type: u8,
        database_writable: bool,
    },
    FullTextPopulationsScope {
        target: Box<MssqlFullTextPopulationTarget>,
        metadata: Box<MssqlFullTextPopulationMetadata>,
        database_writable: bool,
    },
    DatabasePerformanceCountersScope {
        native_database: Box<NativeIdentity>,
        database_writable: bool,
    },
    PageWaitTargetsScope {
        database_writable: Option<bool>,
        original_activity: Option<DiagnosticCaptureRef>,
    },
    FocusedPageWaitScope {
        result: Box<ActivityWaitFocusResult>,
    },
    PageTaskHoldersScope {
        focus: Box<PageTaskHolderFocus>,
        database_writable: Option<bool>,
    },
    PageWaitWritersScope {
        focus: Box<PageWaitWriterFocus>,
        database_writable: Option<bool>,
    },
    FocusedCompilationAdmissionScope {
        result: Box<ActivityCompilationAdmissionFocusResult>,
    },

    // Snapshot selection targets
    TableMemorySelection(Box<MssqlObjectIdentity>),
    ColumnstoreRowgroupsSelection(Box<MssqlColumnstoreTarget>),
    FullTextPopulationsSelection(Box<MssqlFullTextPopulationTarget>),
    CacheEntryMemorySelection(Box<CacheEntryMemoryFocus>),
    PageWaitTasksSelection {
        activity: DiagnosticCaptureRef,
        original_context: Box<NativeReadContext>,
        original_requests: Vec<ActivityRequestSelector>,
    },
    PageWaitWritersSelection(Box<PageWaitWriterFocus>),
    PageTaskHoldersSelection(Box<PageTaskHolderFocus>),
}

impl<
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
    DatabasePropertiesRead,
    PageWaitSnapshot,
    TaskSpaceSnapshot,
    CompilerAdmissionSnapshot,
    RecordedPerformanceCounters,
    RecordedQueryHistoryRead,
    MssqlDatabaseFile,
    DatabasePropertiesObservation,
    MssqlInstanceResourceObservation,
    MssqlWorkerStarvationPoint,
    MssqlCurrentExecutionProfilePoint,
    MssqlAgentJob,
    MssqlAgentStep,
    MssqlAgentHistory,
    MssqlAgentContext,
    StatementGrantStatistics,
    MssqlCacheEntryMemory,
    MssqlQueryCompilation,
    CachedStatementRuntime,
    CompilerWaiterObservation,
    PageWaitObservation,
    PageWaitWriterObservation,
    PageTaskHolderObservation,
    TaskSpaceObservation,
    ExecutionGrantObservation,
    FileIoCounters,
    MssqlReadableSecondaryRecoveryPoint,
    MssqlCurrentRequestWorkObservation,
    NativeTuningRecommendation,
    NativeForcedPlan,
    NativeQueryHint,
    MssqlCachedDefinition,
    MssqlRetainedPlanDefinition,
    AvailabilityReplicaSample,
    GeoReplicationSample,
    MssqlAzureReplicaState,
    MssqlSessionReadWork,
    MssqlReadableResourceHistory,
    MssqlAgentJobsMetadata,
    CacheEntryMemoryFocus,
    MssqlPoolCurrentAuthority,
    MssqlPoolSettingsMembership,
    ActivityWaitFocusResult,
    PageTaskHolderFocus,
    PageWaitWriterFocus,
    ActivityCompilationAdmissionFocusResult,
    ActivityRequestSelector,
>
    MssqlFact<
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
        DatabasePropertiesRead,
        PageWaitSnapshot,
        TaskSpaceSnapshot,
        CompilerAdmissionSnapshot,
        RecordedPerformanceCounters,
        RecordedQueryHistoryRead,
        MssqlDatabaseFile,
        DatabasePropertiesObservation,
        MssqlInstanceResourceObservation,
        MssqlWorkerStarvationPoint,
        MssqlCurrentExecutionProfilePoint,
        MssqlAgentJob,
        MssqlAgentStep,
        MssqlAgentHistory,
        MssqlAgentContext,
        StatementGrantStatistics,
        MssqlCacheEntryMemory,
        MssqlQueryCompilation,
        CachedStatementRuntime,
        CompilerWaiterObservation,
        PageWaitObservation,
        PageWaitWriterObservation,
        PageTaskHolderObservation,
        TaskSpaceObservation,
        ExecutionGrantObservation,
        FileIoCounters,
        MssqlReadableSecondaryRecoveryPoint,
        MssqlCurrentRequestWorkObservation,
        NativeTuningRecommendation,
        NativeForcedPlan,
        NativeQueryHint,
        MssqlCachedDefinition,
        MssqlRetainedPlanDefinition,
        AvailabilityReplicaSample,
        GeoReplicationSample,
        MssqlAzureReplicaState,
        MssqlSessionReadWork,
        MssqlReadableResourceHistory,
        MssqlAgentJobsMetadata,
        CacheEntryMemoryFocus,
        MssqlPoolCurrentAuthority,
        MssqlPoolSettingsMembership,
        ActivityWaitFocusResult,
        PageTaskHolderFocus,
        PageWaitWriterFocus,
        ActivityCompilationAdmissionFocusResult,
        ActivityRequestSelector,
    >
{
    pub fn is_jobs_scope(&self) -> bool {
        matches!(self, Self::MssqlAgentJobsScope { .. })
    }

    pub fn default_sample_scope(&self) -> culprit_model::MeasurementScope {
        use culprit_model::MeasurementScope;
        match self {
            Self::MssqlInstanceResources(_)
            | Self::MssqlWorkerStarvation(_)
            | Self::MssqlOutOfMemory(_)
            | Self::MssqlExtendedEvent(_)
            | Self::MssqlAgentJob(_)
            | Self::MssqlAgentStep(_)
            | Self::MssqlAgentHistory(_)
            | Self::MssqlAgentContext(_)
            | Self::CompilerWaiter(_)
            | Self::TaskSpace(_) => MeasurementScope::Server,
            _ => MeasurementScope::Database,
        }
    }

    pub fn is_valid_native_failures_read(&self) -> bool {
        match self {
            Self::ExtendedEvents(s) => s.is_valid(),
            _ => false,
        }
    }

    pub fn native_failures_count(&self) -> Option<usize> {
        match self {
            Self::ExtendedEvents(s) => Some(s.observations.len()),
            _ => None,
        }
    }

    pub fn is_operational_health(&self) -> bool {
        false
    }

    pub fn is_jobs_fact(&self) -> bool {
        matches!(self, Self::AgentJobs { .. })
    }

    pub fn is_native_failures_fact(&self) -> bool {
        matches!(self, Self::ExtendedEvents(_))
    }
}
