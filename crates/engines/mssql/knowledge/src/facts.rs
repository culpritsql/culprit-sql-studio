//! Closed SQL Server fact catalogue shared by live capture and retained replay.
//!
//! Type parameters are supplied by the host for envelope types that refer back to its
//! cross-engine capture, observation or prepared-report graph.

use crate::agent_jobs::{MssqlAgentContext, MssqlAgentHistory, MssqlAgentJob, MssqlAgentJobsMetadata, MssqlAgentStep};
use crate::catalog::database_properties::{DatabasePropertiesObservation, DatabasePropertiesRead};
use crate::plan_cache::definitions::{MssqlCachedDefinition, MssqlRetainedPlanDefinition};
use crate::plan_cache::grants::StatementGrantStatistics;
use crate::plan_cache::memory::{CacheEntryMemoryFocus, MssqlCacheEntryMemory};
use crate::plan_cache::runtime::CachedStatementRuntime;
use crate::query_store::compilation::MssqlQueryCompilation;
use crate::request_work::compiler::{CompilationWaitRequest, CompilerWaiterObservation};
use crate::request_work::execution_profile::{
    ExecutionFocus as OriginalExecutionFocus, MssqlCurrentExecutionProfilePoint,
};
use crate::request_work::original::MssqlCurrentRequestWorkObservation;
use crate::request_work::page_waits::{PageWaitObservation, PageWaitRequest, PageWaitSnapshot};
use crate::request_work::page_waits::{holders::PageTaskHolderObservation, writers::PageWaitWriterObservation};
use crate::request_work::workers::{MssqlWorkerStarvationPoint, WorkerRequestObservation};
use crate::request_work::{
    memory::ExecutionGrantObservation,
    task_space::{TaskSpaceObservation, TaskSpaceSnapshot},
};
use crate::resources::files::MssqlDatabaseFile;
use crate::resources::instance::MssqlInstanceResourceObservation;
use crate::resources::pool::{MssqlPoolCurrentAuthority, settings::MssqlPoolSettingsMembership};
use crate::resources::readable_history::MssqlReadableResourceHistory;
use crate::resources::session_read::MssqlSessionReadWork;
use crate::workload_advice::originals::{NativeForcedPlan, NativeQueryHint, NativeTuningRecommendation};
use crate::workload_advice::{
    QueryStoreScope,
    originals::{
        tuning_scoped_key, valid_tuning_forced_plan, valid_tuning_option, valid_tuning_query_hint,
        valid_tuning_recommendation,
    },
};
use culprit_model::plan::DefinitionPayload;
use culprit_model::resources::FileIoCounters;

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
    Request,
    ExecutionFocus,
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
    AvailabilityReplicaSample,
    GeoReplicationSample,
    MssqlAzureReplicaState,
    SessionQualification,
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
    PageWaits(Box<PageWaitSnapshot<Request>>),
    TaskSpaceRead(Box<TaskSpaceSnapshot<Request>>),
    CompilerAdmission(Box<CompilerAdmissionSnapshot>),
    DatabasePerformanceCounters(Box<RecordedPerformanceCounters>),
    RuntimeFragments(Box<RecordedQueryHistoryRead>),
    QueryWaitFragments(Box<RecordedQueryHistoryRead>),

    // Operational sample rows
    MssqlDatabaseFile(Box<MssqlDatabaseFile>),
    DatabaseProperties(Box<DatabasePropertiesObservation>),
    MssqlInstanceResources(Box<MssqlInstanceResourceObservation>),
    MssqlWorkerStarvation(Box<MssqlWorkerStarvationPoint<Request>>),
    MssqlCurrentExecutionProfile(Box<MssqlCurrentExecutionProfilePoint<ExecutionFocus>>),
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
    CompilerWaiter(Box<CompilerWaiterObservation<Request>>),
    PageWait(Box<PageWaitObservation<Request>>),
    PageWaitWriters(Box<PageWaitWriterObservation<Request>>),
    PageTaskHolders(Box<PageTaskHolderObservation<Request>>),
    TaskSpace(Box<TaskSpaceObservation<Request>>),
    ConfiguredLogRateLimits(Box<ConfiguredLogRateLimits>),
    ExecutionGrant(Box<ExecutionGrantObservation<Request>>),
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
    MssqlSessionReadWork(Box<MssqlSessionReadWork<SessionQualification>>),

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
    Request,
    ExecutionFocus,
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
    AvailabilityReplicaSample,
    GeoReplicationSample,
    MssqlAzureReplicaState,
    SessionQualification,
    ActivityWaitFocusResult,
    PageTaskHolderFocus,
    PageWaitWriterFocus,
    ActivityCompilationAdmissionFocusResult,
    ActivityRequestSelector,
>
    MssqlFact<
        Request,
        ExecutionFocus,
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
        AvailabilityReplicaSample,
        GeoReplicationSample,
        MssqlAzureReplicaState,
        SessionQualification,
        ActivityWaitFocusResult,
        PageTaskHolderFocus,
        PageWaitWriterFocus,
        ActivityCompilationAdmissionFocusResult,
        ActivityRequestSelector,
    >
{
    pub fn is_valid_native_sample(&self) -> bool
    where
        Request: CompilationWaitRequest + PageWaitRequest + WorkerRequestObservation,
        ExecutionFocus: OriginalExecutionFocus,
    {
        match self {
            Self::MssqlDatabaseFile(file) => file.is_valid(),
            Self::DatabaseProperties(point) => point.is_valid(),
            Self::MssqlInstanceResources(point) => point.is_valid(),
            Self::MssqlWorkerStarvation(point) => point.is_valid(),
            Self::MssqlCurrentExecutionProfile(point) => point.is_valid(),
            Self::MssqlOutOfMemory(obs) => obs.is_valid(),
            Self::MssqlExtendedEvent(obs) => obs.is_valid(),
            Self::MssqlAgentJob(point) => point.is_valid(),
            Self::MssqlAgentStep(point) => point.is_valid(),
            Self::MssqlAgentHistory(point) => point.is_valid(),
            Self::MssqlAgentContext(point) => point.is_valid(),
            Self::MssqlCdc(point) => point.is_valid(),
            Self::MssqlChangeFeed(point) => point.is_valid(),
            Self::MssqlBackupHistory(point) => point.is_valid(),
            Self::MssqlColumnstoreRowgroup(point) => point.is_valid(),
            Self::MssqlTableMemory(point) => point.is_valid(),
            Self::MssqlFullTextPopulation(point) => point.is_valid(),
            Self::MssqlCleanupHorizon(horizon) => horizon.is_valid(),
            Self::MssqlPersistentVersionStore(store) => store.is_valid(),
            Self::MssqlStatementGrants(grants) => grants.is_valid(),
            Self::MssqlCacheEntryMemory(entry) => entry.is_valid(),
            Self::MssqlIndexOperations(index) => index.is_valid(),
            Self::MssqlTable(table) => table.is_valid(),
            Self::MssqlStatistics(statistics) => statistics.is_valid(),
            Self::MssqlIndex(index) => index.is_valid(),
            Self::MssqlMissingIndex(index) => index.is_valid(),
            Self::MssqlQueryCompilation(compilation) => compilation.is_valid(),
            Self::HyperscaleLogComponent(point) => point.is_valid(),
            Self::MssqlCachedRuntime(runtime) => runtime.is_valid(),
            Self::CompilerWaiter(waiter) => waiter.is_valid(),
            Self::PageWait(obs) => obs.is_valid(),
            Self::PageWaitWriters(obs) => obs.is_valid(),
            Self::PageTaskHolders(obs) => obs.is_valid(),
            Self::TaskSpace(obs) => obs.is_valid(),
            Self::ConfiguredLogRateLimits(point) => point.is_valid(),
            Self::ExecutionGrant(grant) => grant.is_valid(),
            Self::Queue(queue) => queue.is_valid(),
            Self::FileIo(counters) => counters.is_valid(),
            Self::CurrentRequestWork(point) => point.is_valid(),
            _ => false,
        }
    }

    pub fn matches_native_sample_key(&self, key: &str) -> bool
    where
        Request: CompilationWaitRequest + PageWaitRequest + WorkerRequestObservation,
        ExecutionFocus: OriginalExecutionFocus,
    {
        let expected = match self {
            Self::MssqlCdc(point) => point.key(),
            Self::MssqlChangeFeed(point) => point.key(),
            Self::MssqlBackupHistory(point) => point.key(),
            Self::MssqlColumnstoreRowgroup(point) => point.key(),
            Self::MssqlTableMemory(point) => point.key(),
            Self::MssqlFullTextPopulation(point) => point.key(),
            Self::MssqlWorkerStarvation(point) => point.key(),
            Self::MssqlCurrentExecutionProfile(point) => point.key(),
            Self::MssqlOutOfMemory(obs) => obs.key(),
            Self::MssqlExtendedEvent(obs) => obs.key(),
            Self::MssqlAgentJob(point) => point.key(),
            Self::MssqlAgentStep(point) => point.key(),
            Self::MssqlAgentHistory(point) => point.key(),
            Self::MssqlAgentContext(point) => point.key(),
            Self::MssqlStatementGrants(grants) => grants.context.identity.key(),
            Self::MssqlCacheEntryMemory(entry) => entry.key(),
            Self::MssqlIndexOperations(index) => index.identity.key(),
            Self::MssqlTable(table) => table.identity.key(),
            Self::MssqlStatistics(statistics) => statistics.key(),
            Self::MssqlIndex(index) => index.key(),
            Self::MssqlMissingIndex(index) => index.key(),
            Self::MssqlQueryCompilation(compilation) => compilation.key(),
            Self::MssqlDatabaseFile(file) => file.key(),
            Self::DatabaseProperties(point) => point.key(),
            Self::MssqlInstanceResources(point) => point.key(),
            Self::HyperscaleLogComponent(point) => point.key(),
            Self::MssqlCachedRuntime(runtime) => runtime.context.identity.key(),
            Self::CompilerWaiter(waiter) => waiter.key(),
            Self::PageWait(obs) => obs.key(),
            Self::PageWaitWriters(obs) => obs.key(),
            Self::PageTaskHolders(obs) => obs.key(),
            Self::TaskSpace(obs) => obs.key(),
            Self::ConfiguredLogRateLimits(point) => point.key(),
            Self::ExecutionGrant(grant) => grant.key(),
            Self::CurrentRequestWork(point) => point.key(),
            Self::MssqlCleanupHorizon(_) | Self::MssqlPersistentVersionStore(_) | Self::Queue(_) | Self::FileIo(_) => {
                return true;
            }
            _ => return false,
        };
        expected.is_ok_and(|expected| expected == key)
    }

    pub fn matches_native_sample_source(&self, source: &str) -> bool
    where
        Request: CompilationWaitRequest + PageWaitRequest + WorkerRequestObservation,
        ExecutionFocus: OriginalExecutionFocus,
    {
        match self {
            Self::MssqlCdc(point) => source == point.source(),
            Self::MssqlChangeFeed(point) => source == point.source(),
            Self::MssqlBackupHistory(_) => source == crate::backup_history::SOURCE,
            Self::MssqlColumnstoreRowgroup(_) => source == crate::columnstore_rowgroups::SOURCE,
            Self::MssqlTableMemory(_) => source == crate::operations::table_memory::MSSQL_TABLE_MEMORY_SOURCE,
            Self::MssqlFullTextPopulation(_) => {
                source == crate::operations::full_text_populations::MSSQL_FULL_TEXT_POPULATIONS_SOURCE
            }
            Self::MssqlAgentJob(_) => source == crate::agent_jobs::JOBS,
            Self::MssqlAgentStep(_) => source == crate::agent_jobs::STEPS,
            Self::MssqlAgentHistory(_) => source == crate::agent_jobs::HISTORY,
            Self::MssqlAgentContext(_) => source == crate::agent_jobs::CONTEXT,
            Self::CompilerWaiter(_) => source == crate::read_sources::query_store::COMPILATION_GATEWAYS.id,
            Self::MssqlWorkerStarvation(_) => source == crate::read_sources::activity::WORKER_QUEUE.id,
            Self::MssqlCurrentExecutionProfile(_) => {
                source == crate::request_work::execution_profile::CURRENT_EXECUTION_PROFILE_SOURCE
            }
            Self::HyperscaleLogComponent(_) => {
                source == crate::resources::hyperscale_log_components::HYPERSCALE_LOG_COMPONENTS_SOURCE
            }
            Self::DatabaseProperties(_) => source == crate::catalog::database_properties::DATABASE_PROPERTIES_SOURCE,
            Self::MssqlDatabaseFile(_) => source == crate::pressure_checks::allocation::FILE_CAPACITY_SOURCE,
            Self::MssqlInstanceResources(_) => source == crate::resources::instance::INSTANCE_RESOURCES_SOURCE,
            Self::PageWait(obs) => obs.source == source,
            Self::PageTaskHolders(point) => point.page.as_ref().is_none_or(|page| page.source == source),
            Self::PageWaitWriters(point) => point.page.as_ref().is_none_or(|page| page.source == source),
            Self::TaskSpace(obs) => obs.source == source,
            Self::ConfiguredLogRateLimits(_) => source == crate::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE,
            Self::ExecutionGrant(grant) => grant.source == source,
            _ => self.is_valid_native_sample(),
        }
    }

    pub fn redact_native_sample(&mut self, grammar: &culprit_model::GrammarProfile)
    where
        Request: CompilationWaitRequest + PageWaitRequest + WorkerRequestObservation,
        ExecutionFocus: OriginalExecutionFocus,
    {
        match self {
            Self::CompilerWaiter(waiter) => waiter.request.redact_for_grammar(grammar),
            Self::PageWait(obs) => obs.redact_for_grammar(grammar),
            Self::PageWaitWriters(obs) => obs.redact(),
            Self::PageTaskHolders(obs) => obs.redact_for_grammar(grammar),
            Self::TaskSpace(obs) => obs.redact_for_grammar(grammar),
            Self::ExecutionGrant(grant) => grant.redact_for_grammar(grammar),
            Self::CurrentRequestWork(obs) => obs.redact(),
            Self::MssqlWorkerStarvation(point) => {
                for request in &mut point.requests {
                    request.observation.redact_for_grammar(grammar);
                }
            }
            Self::MssqlIndex(index) => index.redact(grammar),
            Self::MssqlExtendedEvent(obs) => obs.redact(),
            Self::MssqlCacheEntryMemory(entry) => entry.redact(grammar),
            Self::MssqlCurrentExecutionProfile(point) => point.redact(),
            Self::MssqlStatementGrants(grants) => {
                if let DefinitionPayload::Available { text, .. } = &grants.statement {
                    grants.statement = DefinitionPayload::sql_with_grammar(text, grammar);
                }
            }
            Self::MssqlQueryCompilation(compilation) => {
                if let DefinitionPayload::Available { text, .. } = &compilation.statement {
                    compilation.statement = DefinitionPayload::sql_with_grammar(text, grammar);
                }
            }
            _ => {}
        }
    }

    pub fn render_messages(&mut self) {
        if let Self::IndexedViews(catalog) = self {
            catalog.source.refresh_language();
        }
    }

    pub fn clear_recorded_text(&mut self) {
        if let Self::IndexedViews(catalog) = self
            && let Some(reason) = catalog.source.reason.as_mut()
        {
            reason.clear_rendered();
        }
    }

    pub fn current_request_statement(&self) -> Option<&DefinitionPayload> {
        if let Self::CurrentRequestWork(point) = self { Some(&point.statement) } else { None }
    }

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
    pub fn tuning_key(&self) -> String {
        match self {
            Self::MssqlTuningAutomaticOption(v) => format!("option:{}", v.name),
            Self::MssqlTuningRecommendation(v) => {
                tuning_scoped_key(&format!("recommendation:{}", v.name), &v.plan_scope)
            }
            Self::MssqlTuningForcedPlan(v) => {
                tuning_scoped_key(&format!("forced:{}:{}", v.query_id, v.plan_id), &v.plan_scope)
            }
            Self::MssqlTuningQueryHint(v) => tuning_scoped_key(&format!("hint:{}", v.hint_id), &v.scope),
            _ => String::new(),
        }
    }

    pub fn tuning_attribution_is_complete(&self) -> bool {
        let scope = match self {
            Self::MssqlTuningAutomaticOption(_) => return true,
            Self::MssqlTuningRecommendation(value) => &value.plan_scope,
            Self::MssqlTuningForcedPlan(value) => &value.plan_scope,
            Self::MssqlTuningQueryHint(value) => &value.scope,
            _ => return false,
        };
        scope.is_valid() && *scope != QueryStoreScope::Unknown
    }

    pub fn is_valid_tuning_fact(&self) -> bool {
        match self {
            Self::MssqlTuningAutomaticOption(option) => valid_tuning_option(option),
            Self::MssqlTuningRecommendation(rec) => valid_tuning_recommendation(rec),
            Self::MssqlTuningForcedPlan(forced) => valid_tuning_forced_plan(forced),
            Self::MssqlTuningQueryHint(hint) => valid_tuning_query_hint(hint),
            _ => false,
        }
    }

    pub fn redact_tuning(&mut self, grammar: &culprit_model::GrammarProfile) {
        let payload = match self {
            Self::MssqlTuningRecommendation(v) => &mut v.script,
            Self::MssqlTuningQueryHint(v) => &mut v.hint,
            _ => return,
        };
        if let DefinitionPayload::Available { text, .. } = payload {
            *payload = DefinitionPayload::sql_with_grammar(text, grammar);
        }
    }
}
