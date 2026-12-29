//! Closed SQL Server fact catalogue shared by live capture and retained replay.
//!
//! Type parameters are supplied by the host for envelope types that refer back to its
//! cross-engine capture, observation or prepared-report graph.

use crate::agent_jobs::{
    AgentObservation, AgentRowRef, MssqlAgentContext, MssqlAgentHistory, MssqlAgentJob, MssqlAgentJobsMetadata,
    MssqlAgentJobsSnapshot, MssqlAgentStep,
};
use crate::catalog::database_properties::{DatabasePropertiesObservation, DatabasePropertiesRead};
use crate::operations::change_capture::history::RecordedChangeCaptureHistories;
use crate::plan_cache::definitions::{MssqlCachedDefinition, MssqlRetainedPlanDefinition, MssqlStatementPlan};
use crate::plan_cache::grants::StatementGrantSnapshot;
use crate::plan_cache::memory::{CacheEntryMemoryFocus, MssqlCacheEntryMemory};
use crate::plan_cache::runtime::{CachedStatementRuntime, read::CachedRuntimeRead};
use crate::query_store::compilation::MssqlQueryCompilation;
use crate::reads::{every_read, facts_of_reads};
use crate::request_work::compiler::CompilerWaiterObservation;
use crate::request_work::execution_profile::{ExecutionFocusRedaction, MssqlCurrentExecutionProfilePoint};
use crate::request_work::original::MssqlCurrentRequestWorkObservation;
use crate::request_work::page_waits::focus::{holders::PageTaskHolderFocus, writers::PageWaitWriterFocus};
use crate::request_work::page_waits::{PageWaitObservation, PageWaitSnapshot};
use crate::request_work::page_waits::{holders::PageTaskHolderObservation, writers::PageWaitWriterObservation};
use crate::request_work::workers::{MssqlWorkerRequest, MssqlWorkerStarvationPoint};
use crate::request_work::{
    memory::{ExecutionGrantObservation, RequestMemorySnapshot},
    task_space::{TaskSpaceObservation, TaskSpaceSnapshot},
};
use crate::resources::files::MssqlDatabaseFile;
use crate::resources::instance::{INSTANCE_RESOURCES_SOURCE, InstanceResourceRead, MssqlInstanceResourceObservation};
use crate::resources::pool::{MssqlPoolCurrentAuthority, settings::MssqlPoolSettingsMembership};
use crate::resources::readable_history::MssqlReadableResourceHistory;
use crate::resources::session_read::MssqlSessionReadWork;
use crate::resources::session_read::qualification::accounting::MssqlQualificationReadWork;
use crate::resources::space::MssqlOperationalSpace;
use crate::suspect_pages::SuspectPageSample;
use crate::workload_advice::capture::TuningEvidence;
use crate::workload_advice::originals::{NativeForcedPlan, NativeQueryHint, NativeTuningRecommendation};
use culprit_model::redact::public;
use culprit_model::resources::FileIoCounters;
use culprit_protocol::{
    capture_history::RecordedRead, captured_snapshot::CapturedSnapshotRead, settings::SettingObservation,
};

use crate::backup_history::{MssqlBackupHistoryObservation, MssqlBackupHistoryScope};
use crate::catalog::check_constraints::MssqlCheckConstraint;
use crate::catalog::columns::MssqlColumnDefinition;
use crate::catalog::foreign_keys::MssqlForeignKey;
use crate::catalog::indexes::{MssqlIndexSnapshot, MssqlIndexedViewCatalog};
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
use crate::own_reports::labels::carried;
use crate::replication::hyperscale::{MssqlHyperscaleReplica, MssqlReplicationScope};
use crate::replication::samples::{AvailabilityReplicaSample, GeoReplicationSample, MssqlAzureReplicaState};
use crate::resources::hyperscale_log_components::HyperscaleLogComponent;
use crate::resources::log_rates::{CONFIGURED_LOG_RATES_SOURCE, ConfiguredLogRateLimits, ConfiguredLogRateRead};
use crate::resources::managed_instance::{MssqlManagedInstanceResourceHistory, MssqlManagedInstanceResourceSample};
use crate::source_read::MssqlQuestion;
use crate::workload_advice::AutomaticTuningOption;
use culprit_model::NativeIdentity;
use culprit_mssql_portable::capture::LabelledSection;
use culprit_mssql_portable::plan::{MssqlExtendedEventObservation, MssqlObjectIdentity};
use culprit_protocol::redact::FactShareDisposition;
use culprit_protocol::{DefinitionFields, DiagnosticCaptureRef, NativeReadContext};

mod catalog;
mod definitions;
pub mod pages;
pub mod scan;
pub mod selected;
mod selection;
pub mod snapshot;
use crate::replication::recovery::MssqlRecoveryEndpoint;
use crate::request_work::{
    compiler::focus::ActivityCompilationAdmissionFocusResult, memory::focused::ActivityRequestMemoryFocusResult,
    page_waits::focus::ActivityWaitFocusResult,
};
use crate::{
    operations::transactions::CleanupSnapshot, query_store::compilation::capture::CompilationSnapshot,
    request_work::compiler::snapshot::CompilerAdmissionSnapshot, resources::space::read::StorageRead,
};
use culprit_mssql_portable::reports::{page_holders::AskedRequests, statements::RowName};
use culprit_protocol::activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession};
use culprit_protocol::secondary_recovery::SecondaryRecoveryPoint;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

macro_rules! declare_facts {
    ($($dataset:ident = $form:ident $read:ty => $fact:ident($row:ty);)*) => {
        /// Closed catalog of SQL Server facts across live scans, captures, object definitions, replication, and scopes.
        #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
        #[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
        #[derive(culprit_model::EngineOwners)]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
        pub enum MssqlFact<Request, Source, Row> {
            SourceQuestion(MssqlQuestion),
            BlockingStatementsScope {
                result: Box<crate::activity::blocking::statements::BlockingStatements<Request>>,
            },
            FocusedRequestMemoryScope {
                result: Box<ActivityRequestMemoryFocusResult<Request>>,
            },
            ReadableSecondaryRecoveryScope,
            // Snapshot & read containers
            IndexedViews(Box<MssqlIndexedViewCatalog>),
            IndexedViewOriginal(RecordedRead<CapturedSnapshotRead<Source, Row>>),
            IndexConfiguration(RecordedRead<CapturedSnapshotRead<Source, Row>>),
            ManagedInstanceResources(Box<RecordedRead<CapturedSnapshotRead<Source, MssqlManagedInstanceResourceSample>>>),
            PoolSettings(Box<RecordedRead<CapturedSnapshotRead<Source, SettingObservation>>>),
            CachedRuntime(Box<CachedRuntimeRead<Source, Row>>),
            /// A saved read of labels and values that a scan carries. `carried` in `own_reports::labels` says all else about it.
            Section {
                section: LabelledSection,
                read: Box<CapturedSnapshotRead<Source, Row>>,
            },
            TableMemory(RecordedRead<CapturedSnapshotRead<Source, Row>>),
            FullTextPopulation(RecordedRead<CapturedSnapshotRead<Source, Row>>),
            ChangeCapture(Box<RecordedChangeCaptureHistories<CapturedSnapshotRead<Source, Row>>>),
            NumaNodes(RecordedRead<CapturedSnapshotRead<Source, Row>>),
            ProcessCpuOriginal(RecordedRead<CapturedSnapshotRead<Source, Row>>),
            QueryCompilation(Box<CompilationSnapshot<Row>>),
            AgentJobs {
                snapshot: Box<MssqlAgentJobsSnapshot<Row>>,
                read_complete: bool,
            },
            ExtendedEvents(Box<MssqlExtendedEventsSnapshot>),
            MemoryFailures(Box<MemoryFailureSnapshot>),
            Cleanup(Box<CleanupSnapshot<Row>>),
            Storage(Box<StorageRead>),
            DatabasePropertiesRead(Box<DatabasePropertiesRead>),
            PageWaits(Box<PageWaitSnapshot<Request>>),
            TaskSpaceRead(Box<TaskSpaceSnapshot<Request>>),
            CompilerAdmission(Box<CompilerAdmissionSnapshot<Row>>),
            DatabasePerformanceCounters(Box<RecordedRead<CapturedSnapshotRead<Source, Row>>>),
            /// Which requests hold memory for their queries or wait for it. Only a scan that was asked for it has it,
            /// so a missing read never means that no request waited.
            RequestMemory(Box<RequestMemorySnapshot<Request>>),
            /// How much memory the cached statements reserved and used. Each read of the cache is kept by itself.
            StatementGrants(Box<StatementGrantSnapshot<Source>>),
            /// What the whole server has and uses, kept as read also when it can't be judged for this database.
            InstanceResourcesRead(Box<InstanceResourceRead>),
            /// The log rates that were configured when the scan ran. They say nothing about past use or throttling.
            ConfiguredLogRatesRead(Box<ConfiguredLogRateRead>),

            // Operational sample rows
            MssqlDatabaseFile(Box<MssqlDatabaseFile>),
            /// How much of a transaction log, of tempdb or of a filegroup is in use.
            #[serde(rename = "operational-space")]
            MssqlOperationalSpace(Box<MssqlOperationalSpace>),
            /// What the server keeps about damaged pages of a database, with the clock and the key of its own read.
            #[serde(rename = "suspect-pages")]
            MssqlSuspectPages(Box<SuspectPageSample>),
            DatabaseProperties(Box<DatabasePropertiesObservation>),
            MssqlInstanceResources(Box<MssqlInstanceResourceObservation>),
            MssqlWorkerStarvation(Box<MssqlWorkerStarvationPoint<Request>>),
            MssqlCurrentExecutionProfile(Box<MssqlCurrentExecutionProfilePoint<ActivityRequestFocus<Request>>>),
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
            MssqlCacheEntryMemory(Box<MssqlCacheEntryMemory>),
            MssqlTable(Box<MssqlTableSnapshot>),
            MssqlStatistics(Box<MssqlStatisticsSnapshot>),
            MssqlIndex(Box<MssqlIndexSnapshot>),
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
            ReadableSecondaryRecovery(Box<SecondaryRecoveryPoint<ActivityRequestFocus<Request>, MssqlRecoveryEndpoint>>),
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
            MssqlStatementPlan(Box<MssqlStatementPlan>),
            MssqlRetainedPlan(Box<MssqlRetainedPlanDefinition>),
            AvailabilityGroup(Box<AvailabilityReplicaSample>),
            GeoLink(Box<GeoReplicationSample>),
            HyperscaleReplica(Box<MssqlHyperscaleReplica>),
            AzureReplicaState(Box<MssqlAzureReplicaState>),
            MssqlSessionReadWork(Box<MssqlSessionReadWork<MssqlQualificationReadWork>>),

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
                result: Box<ActivityWaitFocusResult<Request>>,
            },
            PageTaskHoldersScope {
                focus: Box<PageTaskHolderFocus<Request>>,
                database_writable: Option<bool>,
            },
            PageWaitWritersScope {
                focus: Box<PageWaitWriterFocus<Request>>,
                database_writable: Option<bool>,
            },
            FocusedCompilationAdmissionScope {
                result: Box<ActivityCompilationAdmissionFocusResult<Request>>,
            },

            // Snapshot selection targets
            TableMemorySelection(Box<MssqlObjectIdentity>),
            ColumnstoreRowgroupsSelection(Box<MssqlColumnstoreTarget>),
            FullTextPopulationsSelection(Box<MssqlFullTextPopulationTarget>),
            CacheEntryMemorySelection(Box<CacheEntryMemoryFocus>),
            PageWaitTasksSelection {
                activity: DiagnosticCaptureRef,
                original_context: Box<NativeReadContext>,
                original_requests: AskedRequests,
            },
            PageWaitWritersSelection(Box<PageWaitWriterFocus<Request>>),
            PageTaskHoldersSelection(Box<PageTaskHolderFocus<Request>>),

            // The rows of the table's reads.
            $($fact(Box<$row>),)*
        }
    };
}
every_read! { declare_facts }

impl<NativeSession: RequestSession, Lock: ActivityLock, Source, Row>
    MssqlFact<RequestPoint<NativeSession, Lock>, Source, Row>
{
    /// The scope supplies the authoritative dataset even when a restored header claims another one.
    pub fn snapshot_dataset<D: From<crate::dataset::MssqlDataset>>(
        &self,
    ) -> Option<culprit_protocol::DatasetFields<D>> {
        use crate::dataset::MssqlDataset;
        use culprit_protocol::DatasetFields;
        let native = |dataset| DatasetFields::Native(D::from(dataset));
        Some(match self {
            Self::BlockingStatementsScope { .. } => native(MssqlDataset::BlockingStatements),
            Self::FocusedRequestMemoryScope { .. } => native(MssqlDataset::CurrentRequestMemory),
            Self::CacheEntryMemoryScope { .. } => native(MssqlDataset::CacheEntryMemory),
            Self::BackupHistoryScope { .. } => native(MssqlDataset::BackupHistory),
            Self::SuspectPagesScope { .. } => native(MssqlDataset::SuspectPages),
            Self::TableMemoryScope { .. } => native(MssqlDataset::TableMemory),
            Self::MssqlPoolCurrentScope { authority } => authority.snapshot_dataset(),
            Self::MssqlPoolSettingsScope { .. } => DatasetFields::Settings,
            Self::MssqlReplicationScope { .. } => DatasetFields::Replication,
            Self::ColumnstoreRowgroupsScope { .. } => native(MssqlDataset::ColumnstoreRowgroups),
            Self::FullTextPopulationsScope { .. } => native(MssqlDataset::FullTextPopulations),
            Self::MssqlAgentJobsScope { .. } => DatasetFields::Jobs,
            Self::DatabasePerformanceCountersScope { .. } => native(MssqlDataset::DatabasePerformanceCounters),
            Self::PageWaitTargetsScope { .. } | Self::FocusedPageWaitScope { .. } => {
                native(MssqlDataset::PageWaitTargets)
            }
            Self::PageWaitWritersScope { .. } => native(MssqlDataset::PageWaitWriters),
            Self::PageTaskHoldersScope { .. } => native(MssqlDataset::PageTaskHolders),
            Self::FocusedCompilationAdmissionScope { .. } => native(MssqlDataset::CompilerAdmission),
            _ => return None,
        })
    }

    /// Admit the header and its exact native population under the same dataset as the request.
    pub fn snapshot_scope_covers_request<D: From<crate::dataset::MssqlDataset> + PartialEq>(
        &self,
        snapshot: &culprit_protocol::StateSnapshotDescription<culprit_protocol::DatasetFields<D>>,
    ) -> bool {
        use crate::columnstore_rowgroups::ColumnstoreSelection;
        use crate::operations::{
            full_text_populations::{FullTextSelection, MAX_FULL_TEXT_POPULATIONS, MSSQL_FULL_TEXT_POPULATIONS_SOURCE},
            table_memory::{MSSQL_TABLE_MEMORY_SOURCE, TableMemoryCoverage},
        };
        use crate::resources::performance::{DatabaseCounterRead, validate_database_performance_identity};

        if self.snapshot_dataset().as_ref() != Some(&snapshot.dataset) || !snapshot.is_valid() {
            return false;
        }
        match self {
            Self::BlockingStatementsScope { result } => result.matches_snapshot(snapshot),
            Self::FocusedRequestMemoryScope { result } => result.matches_snapshot(snapshot),
            Self::BackupHistoryScope { .. } => {
                matches!(snapshot.sources.as_slice(), [source] if crate::backup_history::valid_coverage(source, snapshot.records))
            }
            Self::SuspectPagesScope { native_database, .. } => {
                crate::suspect_pages::valid_coverage(snapshot.records, &snapshot.sources)
                    && validate_database_performance_identity(native_database)
            }
            Self::MssqlAgentJobsScope { metadata } => metadata.matches_sources(snapshot.records, &snapshot.sources),
            Self::MssqlPoolCurrentScope { authority } => authority.matches_snapshot(snapshot),
            Self::MssqlPoolSettingsScope { membership } => membership.matches_snapshot(snapshot),
            Self::MssqlReplicationScope { scope, .. } => scope.validates_coverage(&snapshot.sources),
            Self::TableMemoryScope { target, metadata, .. } => {
                snapshot.records <= 1
                    && matches!(snapshot.sources.as_slice(), [source] if source.source == MSSQL_TABLE_MEMORY_SOURCE && source.records == snapshot.records)
                    && target.is_valid()
                    && metadata.is_valid()
            }
            Self::ColumnstoreRowgroupsScope { target, index_type, .. } => {
                matches!(snapshot.sources.as_slice(), [coverage] if crate::columnstore_rowgroups::valid_coverage(coverage, snapshot.records))
                    && target.is_valid()
                    && crate::columnstore_rowgroups::is_columnstore_index_type(*index_type)
            }
            Self::FullTextPopulationsScope { target, metadata, .. } => {
                metadata.is_valid()
                    && culprit_model::ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)
                        .is_some_and(|bounds| bounds.contains(&metadata.observed_at))
                    && snapshot.records <= MAX_FULL_TEXT_POPULATIONS
                    && matches!(snapshot.sources.as_slice(), [coverage] if coverage.source == MSSQL_FULL_TEXT_POPULATIONS_SOURCE)
                    && target.is_valid()
            }
            Self::CacheEntryMemoryScope { focus } => focus.is_valid(),
            Self::DatabasePerformanceCountersScope { native_database, .. } => {
                DatabaseCounterRead::population(&snapshot.sources).is_some()
                    && validate_database_performance_identity(native_database)
            }
            Self::PageWaitTargetsScope { original_activity, .. } => {
                original_activity.as_ref().is_none_or(DiagnosticCaptureRef::is_valid)
                    && crate::request_work::page_waits::validates_target_coverage(&snapshot.sources)
            }
            Self::FocusedPageWaitScope { result } => result.matches_snapshot(snapshot),
            Self::PageTaskHoldersScope { focus, database_writable } => {
                focus.matches_snapshot(snapshot, *database_writable)
            }
            Self::PageWaitWritersScope { focus, database_writable } => {
                focus.matches_snapshot(snapshot, *database_writable)
            }
            Self::FocusedCompilationAdmissionScope { result } => result.matches_snapshot(snapshot),
            _ => false,
        }
    }

    pub fn scope_database_writable(&self) -> Option<bool> {
        match self {
            Self::MssqlPoolCurrentScope { authority } => Some(authority.before.database_writable),
            Self::MssqlPoolSettingsScope { membership } => Some(membership.database_writable),
            Self::MssqlReplicationScope { database_writable, .. }
            | Self::SuspectPagesScope { database_writable, .. }
            | Self::DatabasePerformanceCountersScope { database_writable, .. }
            | Self::BackupHistoryScope { database_writable, .. }
            | Self::ColumnstoreRowgroupsScope { database_writable, .. }
            | Self::FullTextPopulationsScope { database_writable, .. }
            | Self::TableMemoryScope { database_writable, .. } => Some(*database_writable),
            Self::PageWaitTargetsScope { database_writable, .. }
            | Self::PageWaitWritersScope { database_writable, .. }
            | Self::PageTaskHoldersScope { database_writable, .. } => *database_writable,
            _ => None,
        }
    }

    pub fn singleton_envelope(&self) -> Option<(&str, culprit_model::MeasurementScope)> {
        use crate::read_sources::{activity, query_store, resources};
        use crate::{
            agent_jobs::JOBS as MSSQL_AGENT_JOBS_SOURCE, catalog::database_properties::DATABASE_PROPERTIES_SOURCE,
            operations::cdc::MSSQL_CDC_STATUS_SOURCE, plan_capture::cache::CACHED_RUNTIME_READ_SOURCE,
            resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE,
        };
        use culprit_model::MeasurementScope;
        match self {
            Self::IndexedViews(_) => Some((culprit_model::coverage::sources::INDEXES, MeasurementScope::Database)),
            Self::ManagedInstanceResources(_) => {
                Some((resources::MANAGED_INSTANCE_RESOURCES.id, MeasurementScope::Server))
            }
            Self::PoolSettings(_) => Some((MSSQL_POOL_SETTINGS_SOURCE, MeasurementScope::Server)),
            Self::CachedRuntime(_) => Some((CACHED_RUNTIME_READ_SOURCE, MeasurementScope::Database)),
            Self::Section { section, .. } => {
                let row = carried(*section);
                Some((row.decl.source, row.scope))
            }
            Self::ChangeCapture(_) => Some((MSSQL_CDC_STATUS_SOURCE, MeasurementScope::Database)),
            Self::QueryCompilation(_) => Some((query_store::QUERY_COMPILATION.id, MeasurementScope::Database)),
            Self::AgentJobs { .. } => Some((MSSQL_AGENT_JOBS_SOURCE, MeasurementScope::Server)),
            Self::ExtendedEvents(v) => Some((v.source.as_str(), MeasurementScope::Server)),
            Self::MemoryFailures(v) => Some((v.source.as_str(), v.scope)),
            Self::Storage(_) => {
                Some((crate::pressure_checks::allocation::FILE_CAPACITY_SOURCE, MeasurementScope::Database))
            }
            Self::DatabasePropertiesRead(_) => Some((DATABASE_PROPERTIES_SOURCE, MeasurementScope::Database)),
            Self::PageWaits(_) => Some((activity::PAGE_WAIT_TARGETS.id, MeasurementScope::Database)),
            Self::TaskSpaceRead(_) => Some((activity::TASK_SPACE.id, MeasurementScope::Server)),
            Self::CompilerAdmission(_) => Some((query_store::COMPILATION_GATEWAYS.id, MeasurementScope::Server)),
            Self::DatabasePerformanceCounters(_) => {
                Some((resources::PERFORMANCE_COUNTERS.id, MeasurementScope::Database))
            }
            Self::RequestMemory(_) => Some((crate::sources::CURRENT_REQUEST_MEMORY.name, MeasurementScope::Server)),
            Self::InstanceResourcesRead(_) => Some((INSTANCE_RESOURCES_SOURCE, MeasurementScope::Server)),
            Self::ConfiguredLogRatesRead(_) => Some((CONFIGURED_LOG_RATES_SOURCE, MeasurementScope::Database)),
            _ => None,
        }
    }

    pub fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        use culprit_protocol::DefinitionContentKind::{Expression, Hint, Plan, Script, Sql};
        if let Some(row) = self.read_row() {
            return row.record_texts(fields);
        }
        match self {
            facts_of_reads!() => {}
            Self::MssqlCacheEntryMemory(entry) => {
                for (index, statement) in entry.statements.iter().enumerate() {
                    fields.add(Sql, format_args!("statements/{index}/statement"), &statement.statement);
                }
            }
            Self::MssqlIndex(index) => {
                if let Some(filter) = &index.filter {
                    fields.add(Expression, "filter/payload", &filter.payload);
                }
            }
            Self::TaskSpace(point) => definitions::request(fields, point.request.as_ref()),
            Self::ExecutionGrant(grant) => definitions::request(fields, grant.request.as_ref()),
            Self::PageWait(wait) => definitions::request(fields, Some(&wait.request)),
            Self::CompilerWaiter(waiter) => definitions::request(fields, Some(&waiter.request)),
            Self::PageTaskHolders(holders) => holders.record_definitions(fields),
            Self::PageWaitWriters(writers) => writers.record_definitions(fields),
            Self::MssqlCurrentExecutionProfile(profile) => profile.record_definitions(fields),
            Self::MssqlWorkerStarvation(point) => {
                for (index, request) in point.requests.iter().enumerate() {
                    fields.add_request(format_args!("requests/{index}/observation"), &request.observation);
                }
            }
            Self::MssqlExtendedEvent(event) => fields.add(Sql, "statement", &event.statement),
            Self::MssqlQueryCompilation(compilation) => fields.add(Sql, "statement", &compilation.statement),
            Self::MssqlColumn(column) => {
                if let Some(default) = &column.default {
                    fields.add(Expression, "default/payload", &default.payload);
                }
                if let Some(computed) = &column.computed {
                    fields.add(Expression, "computed/payload", &computed.payload);
                }
            }
            Self::MssqlCheckConstraint(check) => {
                fields.add(Expression, "definition/payload", &check.definition.payload)
            }
            Self::MssqlPartitionBoundary(boundary) => {
                if let Some(display) = &boundary.display_value {
                    fields.add(Expression, "display_value/payload", &display.payload);
                }
            }
            Self::MssqlCachedDefinition(definition) => {
                fields.add(Sql, "statement/payload", &definition.statement.payload);
                fields.add(Plan, "estimated_plan/payload", &definition.estimated_plan.payload);
            }
            Self::MssqlStatementPlan(named) => {
                fields.add(Sql, "statement/payload", &named.statement.payload);
                fields.add(Plan, "plan/payload", &named.plan.payload);
            }
            Self::MssqlRetainedPlan(retained) => {
                fields.add(Sql, "statement/payload", &retained.statement.payload);
                fields.add(Plan, "batch_plan/payload", &retained.batch_plan.payload);
            }
            Self::ReadableSecondaryRecovery(point) => fields.add_request("focus/original", &*point.focus),
            Self::CurrentRequestWork(point) => definitions::current_work(fields, &point.statement, Some(&point.work)),
            Self::MssqlTuningRecommendation(advice) => fields.add(Script, "script", &advice.script),
            Self::MssqlTuningQueryHint(advice) => fields.add(Hint, "hint", &advice.hint),
            // Rows without a statement, a plan or an expression.
            Self::MssqlDatabaseFile(_)
            | Self::MssqlOperationalSpace(_)
            | Self::MssqlSuspectPages(_)
            | Self::DatabaseProperties(_)
            | Self::MssqlInstanceResources(_)
            | Self::MssqlOutOfMemory(_)
            | Self::MssqlAgentJob(_)
            | Self::MssqlAgentStep(_)
            | Self::MssqlAgentHistory(_)
            | Self::MssqlAgentContext(_)
            | Self::MssqlCdc(_)
            | Self::MssqlChangeFeed(_)
            | Self::MssqlBackupHistory(_)
            | Self::MssqlColumnstoreRowgroup(_)
            | Self::MssqlTableMemory(_)
            | Self::MssqlFullTextPopulation(_)
            | Self::MssqlCleanupHorizon(_)
            | Self::MssqlCleanupTransaction(_)
            | Self::MssqlPersistentVersionStore(_)
            | Self::MssqlTable(_)
            | Self::MssqlStatistics(_)
            | Self::HyperscaleLogComponent(_)
            | Self::MssqlCachedRuntime(_)
            | Self::ConfiguredLogRateLimits(_)
            | Self::Queue(_)
            | Self::FileIo(_)
            | Self::MssqlTuningAutomaticOption(_)
            | Self::MssqlTuningForcedPlan(_)
            | Self::MssqlForeignKey(_)
            | Self::MssqlObject(_)
            | Self::MssqlDmlTrigger(_)
            | Self::AvailabilityGroup(_)
            | Self::GeoLink(_)
            | Self::HyperscaleReplica(_)
            | Self::AzureReplicaState(_)
            | Self::MssqlSessionReadWork(_) => {}
            // Whole reads belong to a scan. The archive takes their rows one by one.
            Self::ManagedInstanceResources(_)
            | Self::PoolSettings(_)
            | Self::IndexedViewOriginal(_)
            | Self::IndexConfiguration(_)
            | Self::TableMemory(_)
            | Self::ProcessCpuOriginal(_)
            | Self::NumaNodes(_)
            | Self::FullTextPopulation(_)
            | Self::DatabasePerformanceCounters(_)
            | Self::ChangeCapture(_)
            | Self::Section { .. }
            | Self::Storage(_)
            | Self::DatabasePropertiesRead(_)
            | Self::IndexedViews(_)
            | Self::CachedRuntime(_)
            | Self::QueryCompilation(_)
            | Self::AgentJobs { .. }
            | Self::ExtendedEvents(_)
            | Self::MemoryFailures(_)
            | Self::Cleanup(_)
            | Self::PageWaits(_)
            | Self::TaskSpaceRead(_)
            | Self::RequestMemory(_)
            | Self::StatementGrants(_)
            | Self::InstanceResourcesRead(_)
            | Self::ConfiguredLogRatesRead(_)
            | Self::CompilerAdmission(_) => {}
            // What a read was asked. A request in it comes from a row that is already in the archive.
            Self::SourceQuestion(_)
            | Self::BlockingStatementsScope { .. }
            | Self::FocusedRequestMemoryScope { .. }
            | Self::ReadableSecondaryRecoveryScope
            | Self::MssqlReadableResources(_)
            | Self::MssqlManagedInstanceResourcesScope(_)
            | Self::SuspectPagesScope { .. }
            | Self::BackupHistoryScope { .. }
            | Self::MssqlAgentJobsScope { .. }
            | Self::CacheEntryMemoryScope { .. }
            | Self::MssqlPoolCurrentScope { .. }
            | Self::MssqlPoolSettingsScope { .. }
            | Self::MssqlReplicationScope { .. }
            | Self::TableMemoryScope { .. }
            | Self::ColumnstoreRowgroupsScope { .. }
            | Self::FullTextPopulationsScope { .. }
            | Self::DatabasePerformanceCountersScope { .. }
            | Self::PageWaitTargetsScope { .. }
            | Self::FocusedPageWaitScope { .. }
            | Self::PageTaskHoldersScope { .. }
            | Self::PageWaitWritersScope { .. }
            | Self::FocusedCompilationAdmissionScope { .. }
            | Self::TableMemorySelection(_)
            | Self::ColumnstoreRowgroupsSelection(_)
            | Self::FullTextPopulationsSelection(_)
            | Self::CacheEntryMemorySelection(_)
            | Self::PageWaitTasksSelection { .. }
            | Self::PageWaitWritersSelection(_)
            | Self::PageTaskHoldersSelection(_) => {}
        }
    }

    /// The sample carries its own key unless its source supplies a separate envelope key.
    pub fn sample_key(&self) -> culprit_model::Result<String> {
        if let Some(row) = self.read_row() {
            return row.row_key();
        }
        match self {
            facts_of_reads!() => Err(crate::row::invalid_data()),
            Self::ReadableSecondaryRecovery(point) => point.key(),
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
            Self::MssqlCacheEntryMemory(entry) => entry.key(),
            Self::MssqlTable(table) => table.identity.key(),
            Self::MssqlStatistics(statistics) => statistics.key(),
            Self::MssqlIndex(index) => index.key(),
            Self::MssqlQueryCompilation(compilation) => compilation.key(),
            Self::MssqlDatabaseFile(file) => file.key(),
            Self::MssqlSuspectPages(sample) => Ok(sample.key.clone()),
            Self::DatabaseProperties(point) => point.key(),
            Self::MssqlInstanceResources(point) => point.key(),
            Self::HyperscaleLogComponent(point) => point.key(),
            Self::MssqlCachedRuntime(runtime) => runtime.context.identity.row_name().map(RowName::into_text),
            Self::CompilerWaiter(waiter) => waiter.key(),
            Self::PageWait(obs) => obs.key(),
            Self::PageWaitWriters(obs) => obs.key(),
            Self::PageTaskHolders(obs) => obs.key(),
            Self::TaskSpace(obs) => obs.key(),
            Self::ConfiguredLogRateLimits(point) => point.key(),
            Self::ExecutionGrant(grant) => grant.key(),
            Self::Queue(queue) => Ok(queue.kind.observation_key().into()),
            Self::FileIo(counters) => Ok(crate::resources::files::file_io_key(counters)),
            Self::CurrentRequestWork(point) => point.key(),
            // A definition has its `definition_key`. The others aren't one row of a read.
            Self::SourceQuestion(_)
            | Self::BlockingStatementsScope { .. }
            | Self::FocusedRequestMemoryScope { .. }
            | Self::ReadableSecondaryRecoveryScope
            | Self::IndexedViews(_)
            | Self::IndexedViewOriginal(_)
            | Self::IndexConfiguration(_)
            | Self::ManagedInstanceResources(_)
            | Self::PoolSettings(_)
            | Self::CachedRuntime(_)
            | Self::Section { .. }
            | Self::TableMemory(_)
            | Self::FullTextPopulation(_)
            | Self::ChangeCapture(_)
            | Self::NumaNodes(_)
            | Self::ProcessCpuOriginal(_)
            | Self::QueryCompilation(_)
            | Self::AgentJobs { .. }
            | Self::ExtendedEvents(_)
            | Self::MemoryFailures(_)
            | Self::Cleanup(_)
            | Self::Storage(_)
            | Self::DatabasePropertiesRead(_)
            | Self::PageWaits(_)
            | Self::TaskSpaceRead(_)
            | Self::RequestMemory(_)
            | Self::StatementGrants(_)
            | Self::InstanceResourcesRead(_)
            | Self::ConfiguredLogRatesRead(_)
            | Self::CompilerAdmission(_)
            | Self::DatabasePerformanceCounters(_)
            | Self::MssqlOperationalSpace(_)
            | Self::MssqlCleanupHorizon(_)
            | Self::MssqlCleanupTransaction(_)
            | Self::MssqlPersistentVersionStore(_)
            | Self::MssqlTuningAutomaticOption(_)
            | Self::MssqlTuningRecommendation(_)
            | Self::MssqlTuningForcedPlan(_)
            | Self::MssqlTuningQueryHint(_)
            | Self::MssqlForeignKey(_)
            | Self::MssqlColumn(_)
            | Self::MssqlCheckConstraint(_)
            | Self::MssqlObject(_)
            | Self::MssqlDmlTrigger(_)
            | Self::MssqlPartitionBoundary(_)
            | Self::MssqlCachedDefinition(_)
            | Self::MssqlStatementPlan(_)
            | Self::MssqlRetainedPlan(_)
            | Self::AvailabilityGroup(_)
            | Self::GeoLink(_)
            | Self::HyperscaleReplica(_)
            | Self::AzureReplicaState(_)
            | Self::MssqlSessionReadWork(_)
            | Self::MssqlReadableResources(_)
            | Self::MssqlManagedInstanceResourcesScope(_)
            | Self::SuspectPagesScope { .. }
            | Self::BackupHistoryScope { .. }
            | Self::MssqlAgentJobsScope { .. }
            | Self::CacheEntryMemoryScope { .. }
            | Self::MssqlPoolCurrentScope { .. }
            | Self::MssqlPoolSettingsScope { .. }
            | Self::MssqlReplicationScope { .. }
            | Self::TableMemoryScope { .. }
            | Self::ColumnstoreRowgroupsScope { .. }
            | Self::FullTextPopulationsScope { .. }
            | Self::DatabasePerformanceCountersScope { .. }
            | Self::PageWaitTargetsScope { .. }
            | Self::FocusedPageWaitScope { .. }
            | Self::PageTaskHoldersScope { .. }
            | Self::PageWaitWritersScope { .. }
            | Self::FocusedCompilationAdmissionScope { .. }
            | Self::TableMemorySelection(_)
            | Self::ColumnstoreRowgroupsSelection(_)
            | Self::FullTextPopulationsSelection(_)
            | Self::CacheEntryMemorySelection(_)
            | Self::PageWaitTasksSelection { .. }
            | Self::PageWaitWritersSelection(_)
            | Self::PageTaskHoldersSelection(_) => Err(crate::row::invalid_data()),
        }
    }

    /// Complete reads are evidence of their own. A shared report keeps them with their receipts.
    pub fn snapshot_disposition(&self) -> FactShareDisposition {
        if let Some(row) = self.read_row() {
            return row.disposition();
        }
        match self {
            facts_of_reads!() => FactShareDisposition::OutsideSnapshot,
            Self::ManagedInstanceResources(_)
            | Self::PoolSettings(_)
            | Self::IndexedViewOriginal(_)
            | Self::IndexConfiguration(_)
            | Self::TableMemory(_)
            | Self::ProcessCpuOriginal(_)
            | Self::NumaNodes(_)
            | Self::FullTextPopulation(_)
            | Self::DatabasePerformanceCounters(_)
            | Self::ChangeCapture(_)
            | Self::Storage(_)
            | Self::Section { .. }
            | Self::DatabasePropertiesRead(_)
            | Self::IndexedViews(_)
            | Self::CachedRuntime(_)
            | Self::QueryCompilation(_)
            | Self::AgentJobs { .. }
            | Self::ExtendedEvents(_)
            | Self::MemoryFailures(_)
            | Self::Cleanup(_)
            | Self::PageWaits(_)
            | Self::TaskSpaceRead(_)
            | Self::RequestMemory(_)
            | Self::StatementGrants(_)
            | Self::InstanceResourcesRead(_)
            | Self::ConfiguredLogRatesRead(_)
            | Self::CompilerAdmission(_) => FactShareDisposition::Keep,
            // Bare samples, questions and selections are private to the read that interprets them.
            Self::SourceQuestion(_)
            | Self::BlockingStatementsScope { .. }
            | Self::FocusedRequestMemoryScope { .. }
            | Self::ReadableSecondaryRecoveryScope
            | Self::MssqlDatabaseFile(_)
            | Self::MssqlOperationalSpace(_)
            | Self::MssqlSuspectPages(_)
            | Self::DatabaseProperties(_)
            | Self::MssqlInstanceResources(_)
            | Self::MssqlWorkerStarvation(_)
            | Self::MssqlCurrentExecutionProfile(_)
            | Self::MssqlOutOfMemory(_)
            | Self::MssqlExtendedEvent(_)
            | Self::MssqlAgentJob(_)
            | Self::MssqlAgentStep(_)
            | Self::MssqlAgentHistory(_)
            | Self::MssqlAgentContext(_)
            | Self::MssqlCdc(_)
            | Self::MssqlChangeFeed(_)
            | Self::MssqlBackupHistory(_)
            | Self::MssqlColumnstoreRowgroup(_)
            | Self::MssqlTableMemory(_)
            | Self::MssqlFullTextPopulation(_)
            | Self::MssqlCleanupHorizon(_)
            | Self::MssqlCleanupTransaction(_)
            | Self::MssqlPersistentVersionStore(_)
            | Self::MssqlCacheEntryMemory(_)
            | Self::MssqlTable(_)
            | Self::MssqlStatistics(_)
            | Self::MssqlIndex(_)
            | Self::MssqlQueryCompilation(_)
            | Self::HyperscaleLogComponent(_)
            | Self::MssqlCachedRuntime(_)
            | Self::CompilerWaiter(_)
            | Self::PageWait(_)
            | Self::PageWaitWriters(_)
            | Self::PageTaskHolders(_)
            | Self::TaskSpace(_)
            | Self::ConfiguredLogRateLimits(_)
            | Self::ExecutionGrant(_)
            | Self::Queue(_)
            | Self::FileIo(_)
            | Self::ReadableSecondaryRecovery(_)
            | Self::CurrentRequestWork(_)
            | Self::MssqlTuningAutomaticOption(_)
            | Self::MssqlTuningRecommendation(_)
            | Self::MssqlTuningForcedPlan(_)
            | Self::MssqlTuningQueryHint(_)
            | Self::MssqlForeignKey(_)
            | Self::MssqlColumn(_)
            | Self::MssqlCheckConstraint(_)
            | Self::MssqlObject(_)
            | Self::MssqlDmlTrigger(_)
            | Self::MssqlPartitionBoundary(_)
            | Self::MssqlCachedDefinition(_)
            | Self::MssqlStatementPlan(_)
            | Self::MssqlRetainedPlan(_)
            | Self::AvailabilityGroup(_)
            | Self::GeoLink(_)
            | Self::HyperscaleReplica(_)
            | Self::AzureReplicaState(_)
            | Self::MssqlSessionReadWork(_)
            | Self::MssqlReadableResources(_)
            | Self::MssqlManagedInstanceResourcesScope(_)
            | Self::SuspectPagesScope { .. }
            | Self::BackupHistoryScope { .. }
            | Self::MssqlAgentJobsScope { .. }
            | Self::CacheEntryMemoryScope { .. }
            | Self::MssqlPoolCurrentScope { .. }
            | Self::MssqlPoolSettingsScope { .. }
            | Self::MssqlReplicationScope { .. }
            | Self::TableMemoryScope { .. }
            | Self::ColumnstoreRowgroupsScope { .. }
            | Self::FullTextPopulationsScope { .. }
            | Self::DatabasePerformanceCountersScope { .. }
            | Self::PageWaitTargetsScope { .. }
            | Self::FocusedPageWaitScope { .. }
            | Self::PageTaskHoldersScope { .. }
            | Self::PageWaitWritersScope { .. }
            | Self::FocusedCompilationAdmissionScope { .. }
            | Self::TableMemorySelection(_)
            | Self::ColumnstoreRowgroupsSelection(_)
            | Self::FullTextPopulationsSelection(_)
            | Self::CacheEntryMemorySelection(_)
            | Self::PageWaitTasksSelection { .. }
            | Self::PageWaitWritersSelection(_)
            | Self::PageTaskHoldersSelection(_) => FactShareDisposition::OutsideSnapshot,
        }
    }

    pub fn redact_compilation_sample(
        &mut self,
        grammar: &culprit_model::GrammarProfile,
        redact_request: impl FnOnce(&mut RequestPoint<NativeSession, Lock>),
    ) {
        match self {
            Self::CompilerWaiter(waiter) => redact_request(&mut waiter.request),
            _ => self.redact_sample(grammar),
        }
    }

    pub fn redact_sample(&mut self, grammar: &culprit_model::GrammarProfile) {
        if let Some(row) = self.read_row_mut() {
            return row.mask_texts(grammar);
        }
        match self {
            facts_of_reads!() => {}
            Self::ReadableSecondaryRecovery(point) => point.focus.redact_original(grammar),
            Self::CompilerWaiter(waiter) => {
                let CompilerWaiterObservation { observed_at, request } = waiter.as_mut();
                public(observed_at);
                request.redact_for_grammar(grammar);
            }
            Self::PageWait(obs) => obs.redact_for_grammar(grammar),
            Self::PageWaitWriters(obs) => obs.redact(),
            Self::PageTaskHolders(obs) => obs.redact_for_grammar(grammar),
            Self::TaskSpace(obs) => obs.redact_for_grammar(grammar),
            Self::ExecutionGrant(grant) => grant.redact_for_grammar(grammar),
            Self::CurrentRequestWork(obs) => obs.redact(),
            Self::MssqlWorkerStarvation(point) => {
                for MssqlWorkerRequest { observation, before_check, after_check } in &mut point.requests {
                    public((before_check, after_check));
                    observation.redact_for_grammar(grammar);
                }
            }
            Self::MssqlIndex(index) => index.redact(grammar),
            Self::MssqlExtendedEvent(obs) => obs.redact(),
            Self::MssqlCacheEntryMemory(entry) => entry.redact(grammar),
            Self::MssqlCurrentExecutionProfile(point) => point.redact(),
            Self::MssqlQueryCompilation(compilation) => {
                compilation.statement.redact_for_grammar(grammar);
            }
            Self::MssqlTuningRecommendation(recommendation) => recommendation.redact_for_grammar(grammar),
            Self::MssqlTuningQueryHint(hint) => hint.redact_for_grammar(grammar),
            // The archive takes definitions as records of their own, which `redact_definition` masks.
            Self::MssqlForeignKey(_)
            | Self::MssqlColumn(_)
            | Self::MssqlCheckConstraint(_)
            | Self::MssqlObject(_)
            | Self::MssqlDmlTrigger(_)
            | Self::MssqlPartitionBoundary(_)
            | Self::MssqlCachedDefinition(_)
            | Self::MssqlStatementPlan(_)
            | Self::MssqlRetainedPlan(_) => {}
            // Whole reads belong to a scan. The archive takes their rows one by one.
            Self::ManagedInstanceResources(_)
            | Self::PoolSettings(_)
            | Self::IndexedViewOriginal(_)
            | Self::IndexConfiguration(_)
            | Self::TableMemory(_)
            | Self::ProcessCpuOriginal(_)
            | Self::NumaNodes(_)
            | Self::FullTextPopulation(_)
            | Self::DatabasePerformanceCounters(_)
            | Self::ChangeCapture(_)
            | Self::Section { .. }
            | Self::Storage(_)
            | Self::DatabasePropertiesRead(_)
            | Self::IndexedViews(_)
            | Self::CachedRuntime(_)
            | Self::QueryCompilation(_)
            | Self::AgentJobs { .. }
            | Self::ExtendedEvents(_)
            | Self::MemoryFailures(_)
            | Self::Cleanup(_)
            | Self::PageWaits(_)
            | Self::TaskSpaceRead(_)
            | Self::RequestMemory(_)
            | Self::StatementGrants(_)
            | Self::InstanceResourcesRead(_)
            | Self::ConfiguredLogRatesRead(_)
            | Self::CompilerAdmission(_) => {}
            // What a read was asked. A request in it comes from a row that is already in the archive.
            Self::SourceQuestion(_)
            | Self::BlockingStatementsScope { .. }
            | Self::FocusedRequestMemoryScope { .. }
            | Self::ReadableSecondaryRecoveryScope
            | Self::MssqlReadableResources(_)
            | Self::MssqlManagedInstanceResourcesScope(_)
            | Self::SuspectPagesScope { .. }
            | Self::BackupHistoryScope { .. }
            | Self::MssqlAgentJobsScope { .. }
            | Self::CacheEntryMemoryScope { .. }
            | Self::MssqlPoolCurrentScope { .. }
            | Self::MssqlPoolSettingsScope { .. }
            | Self::MssqlReplicationScope { .. }
            | Self::TableMemoryScope { .. }
            | Self::ColumnstoreRowgroupsScope { .. }
            | Self::FullTextPopulationsScope { .. }
            | Self::DatabasePerformanceCountersScope { .. }
            | Self::PageWaitTargetsScope { .. }
            | Self::FocusedPageWaitScope { .. }
            | Self::PageTaskHoldersScope { .. }
            | Self::PageWaitWritersScope { .. }
            | Self::FocusedCompilationAdmissionScope { .. }
            | Self::TableMemorySelection(_)
            | Self::ColumnstoreRowgroupsSelection(_)
            | Self::FullTextPopulationsSelection(_)
            | Self::CacheEntryMemorySelection(_)
            | Self::PageWaitTasksSelection { .. }
            | Self::PageWaitWritersSelection(_)
            | Self::PageTaskHoldersSelection(_) => {}
            // Names, IDs, states, clocks and counts.
            Self::MssqlDatabaseFile(_)
            | Self::MssqlOperationalSpace(_)
            | Self::MssqlSuspectPages(_)
            | Self::DatabaseProperties(_)
            | Self::MssqlInstanceResources(_)
            | Self::MssqlOutOfMemory(_)
            | Self::MssqlAgentJob(_)
            | Self::MssqlAgentStep(_)
            | Self::MssqlAgentHistory(_)
            | Self::MssqlAgentContext(_)
            | Self::MssqlCdc(_)
            | Self::MssqlChangeFeed(_)
            | Self::MssqlBackupHistory(_)
            | Self::MssqlColumnstoreRowgroup(_)
            | Self::MssqlTableMemory(_)
            | Self::MssqlFullTextPopulation(_)
            | Self::MssqlCleanupHorizon(_)
            | Self::MssqlCleanupTransaction(_)
            | Self::MssqlPersistentVersionStore(_)
            | Self::MssqlTable(_)
            | Self::MssqlStatistics(_)
            | Self::HyperscaleLogComponent(_)
            | Self::MssqlCachedRuntime(_)
            | Self::ConfiguredLogRateLimits(_)
            | Self::Queue(_)
            | Self::FileIo(_)
            | Self::MssqlTuningAutomaticOption(_)
            | Self::MssqlTuningForcedPlan(_)
            | Self::AvailabilityGroup(_)
            | Self::GeoLink(_)
            | Self::HyperscaleReplica(_)
            | Self::AzureReplicaState(_)
            | Self::MssqlSessionReadWork(_) => {}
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

    pub fn current_request_work(&self) -> Option<&MssqlCurrentRequestWorkObservation> {
        if let Self::CurrentRequestWork(point) = self { Some(point) } else { None }
    }

    /// Range, source validation and publication all require the same native header.
    pub fn scoped_history(
        &self,
        header: &culprit_protocol::SampleHistoryHeader,
    ) -> Option<crate::resources::history::scope::ScopedHistory<'_>> {
        use crate::resources::history::scope::ScopedHistory;
        let scope = match self {
            Self::MssqlReadableResources(history) => ScopedHistory::Readable(history),
            Self::MssqlManagedInstanceResourcesScope(history) => ScopedHistory::Managed(history),
            _ => return None,
        };
        scope.matches_header(header).then_some(scope)
    }

    /// Only a readable secondary's history holds measurements that any engine could have.
    pub fn history_holds<
        Role: culprit_protocol::own_rows::Lends<crate::resources::readable_history::MssqlResourceReplicaRole>,
    >(
        &self,
        point: &culprit_model::resources::ResourceMeasurement<Role>,
    ) -> bool {
        matches!(self, Self::MssqlReadableResources(history) if history.accepts_point(point))
    }

    /// Only the retained window and its public limitations belong in analytical coverage.
    pub fn published_history<'a>(
        &'a self,
        header: &culprit_protocol::SampleHistoryHeader,
    ) -> Option<impl Serialize + 'a> {
        self.scoped_history(header).map(|scope| scope.published())
    }

    /// Only explicitly published fields may cross from a private capture into analytical coverage.
    /// Selected operations publish through their registration instead of an unattached scope.
    pub(crate) fn published_snapshot<'a, D: Serialize>(
        &'a self,
        snapshot: &'a culprit_protocol::StateSnapshotDescription<D>,
    ) -> culprit_model::Result<Option<impl Serialize + 'a>>
    where
        RequestPoint<NativeSession, Lock>: Serialize,
    {
        use crate::columnstore_rowgroups::ColumnstoreSelection;
        use crate::operations::full_text_populations::FullTextSelection;
        use crate::publication::{LocalPointKind, PublishedSnapshot};
        Ok(Some(match self {
            Self::BlockingStatementsScope { result } => {
                PublishedSnapshot::BlockingStatementsContext { snapshot, focus_key: result.focus.key()? }
            }
            Self::FocusedRequestMemoryScope { result } => PublishedSnapshot::FocusedRequestMemoryContext {
                snapshot,
                focus_key: result.focus.key()?,
                source: result.source,
                membership: result.membership,
            },
            Self::PageWaitWritersScope { focus, database_writable } => PublishedSnapshot::PageWaitWritersContext {
                snapshot,
                focus_key: focus.key()?,
                database_writable: *database_writable,
            },
            Self::PageTaskHoldersScope { focus, database_writable } => PublishedSnapshot::PageTaskHoldersContext {
                snapshot,
                focus_key: focus.key()?,
                database_writable: *database_writable,
            },
            Self::FocusedCompilationAdmissionScope { result } => {
                PublishedSnapshot::FocusedCompilationAdmissionContext {
                    snapshot,
                    focus_key: result.focus.key()?,
                    source: result.source,
                    membership: result.membership,
                }
            }
            Self::FocusedPageWaitScope { result } => PublishedSnapshot::FocusedPageWaitContext {
                snapshot,
                result: Box::new(crate::publication::PublishedPageWait::from_result(result)?),
            },
            Self::PageWaitTargetsScope { database_writable, original_activity } => {
                PublishedSnapshot::PageWaitTargetsContext {
                    snapshot,
                    database_writable: *database_writable,
                    original_activity_key: original_activity.as_ref().map(DiagnosticCaptureRef::key).transpose()?,
                }
            }
            Self::DatabasePerformanceCountersScope { database_writable, .. } => PublishedSnapshot::LocalPoint(
                LocalPointKind::DatabasePerformanceCountersContext.with_snapshot(snapshot, *database_writable),
            ),
            Self::SuspectPagesScope { native_database, database_writable } => {
                if !*database_writable
                    || !crate::suspect_pages::valid_coverage(snapshot.records, &snapshot.sources)
                    || !crate::resources::performance::validate_database_performance_identity(native_database)
                {
                    return Err(culprit_protocol::CollectionStop::InvalidPage.error());
                }
                snapshot.observation_frame()?;
                PublishedSnapshot::LocalPoint(
                    LocalPointKind::SuspectPagesContext.with_snapshot(snapshot, *database_writable),
                )
            }
            Self::MssqlReplicationScope { database_writable, .. } => {
                PublishedSnapshot::LocalPoint(LocalPointKind::Replication.with_snapshot(snapshot, *database_writable))
            }
            Self::BackupHistoryScope { scope, database_writable } => {
                PublishedSnapshot::BackupHistory { snapshot, scope, database_writable: *database_writable }
            }
            Self::MssqlAgentJobsScope { metadata } => PublishedSnapshot::MssqlAgentJobs { snapshot, metadata },
            Self::MssqlPoolCurrentScope { .. } => PublishedSnapshot::MssqlPoolCurrentContext { snapshot },
            Self::MssqlPoolSettingsScope { .. } => PublishedSnapshot::MssqlPoolSettingsContext { snapshot },
            Self::TableMemoryScope { target, metadata, database_writable } => PublishedSnapshot::TableMemoryContext {
                snapshot,
                target_key: target.key()?,
                metadata,
                database_writable: *database_writable,
            },
            Self::ColumnstoreRowgroupsScope { target, index_type, database_writable } => {
                PublishedSnapshot::ColumnstoreRowgroupsContext {
                    snapshot,
                    target_key: target.key()?,
                    index_type: *index_type,
                    database_writable: *database_writable,
                }
            }
            Self::FullTextPopulationsScope { target, metadata, database_writable } => {
                PublishedSnapshot::FullTextPopulationsContext {
                    snapshot,
                    metadata,
                    target_key: target.key()?,
                    database_writable: *database_writable,
                }
            }
            Self::CacheEntryMemoryScope { focus } => {
                PublishedSnapshot::CacheEntryMemoryContext { snapshot, focus_key: focus.key()? }
            }
            _ => return Ok(None),
        }))
    }

    pub fn change_capture_point(&self) -> Option<crate::operations::change_capture::ChangeCapturePoint<'_>> {
        use crate::operations::change_capture::ChangeCapturePoint;
        match self {
            Self::MssqlCdc(point) => Some(ChangeCapturePoint::Cdc(point)),
            Self::MssqlChangeFeed(point) => Some(ChangeCapturePoint::ChangeFeed(point)),
            _ => None,
        }
    }

    pub fn bind_jobs(&self, rows: culprit_protocol::scheduler::SchedulerRows<Row>, read_complete: bool) -> Option<Self>
    where
        Row: AgentObservation,
    {
        let Self::MssqlAgentJobsScope { metadata } = self else {
            return None;
        };
        let snapshot = rows.with_metadata(metadata.as_ref().clone(), read_complete)?;
        Some(Self::AgentJobs { snapshot, read_complete })
    }

    pub fn is_jobs_scope(&self) -> bool {
        matches!(self, Self::MssqlAgentJobsScope { .. })
    }

    pub fn agent_row(&self) -> Option<AgentRowRef<'_>> {
        match self {
            Self::MssqlAgentJob(point) => Some(AgentRowRef::Job(point)),
            Self::MssqlAgentStep(point) => Some(AgentRowRef::Step(point)),
            Self::MssqlAgentHistory(point) => Some(AgentRowRef::History(point)),
            Self::MssqlAgentContext(point) => Some(AgentRowRef::Context(point)),
            _ => None,
        }
    }

    pub fn recovery_window(
        &self,
    ) -> Option<
        culprit_protocol::secondary_recovery::RecoveryWindow<
            '_,
            ActivityRequestFocus<RequestPoint<NativeSession, Lock>>,
        >,
    > {
        match self {
            Self::ReadableSecondaryRecovery(point) => point.verified_window(),
            _ => None,
        }
    }

    pub fn memory_failure_point(&self) -> Option<&MssqlOutOfMemoryObservation> {
        let Self::MssqlOutOfMemory(row) = self else { return None };
        Some(row.as_ref())
    }

    pub fn native_failure_buffer(
        &self,
    ) -> Option<culprit_check_kit::sections::failures::FailureView<'_, MssqlExtendedEventObservation>> {
        let Self::ExtendedEvents(buffer) = self else { return None };
        Some(crate::native_failures::view(buffer))
    }
    pub fn tuning_evidence(&self) -> Option<TuningEvidence<'_>> {
        Some(match self {
            Self::MssqlTuningAutomaticOption(v) => TuningEvidence::Option(v),
            Self::MssqlTuningRecommendation(v) => TuningEvidence::Recommendation(v),
            Self::MssqlTuningForcedPlan(v) => TuningEvidence::ForcedPlan(v),
            Self::MssqlTuningQueryHint(v) => TuningEvidence::Hint(v),
            _ => return None,
        })
    }
}

impl<NativeSession: RequestSession, Lock: ActivityLock, Source, Row> culprit_protocol::SamplePayload
    for MssqlFact<RequestPoint<NativeSession, Lock>, Source, Row>
{
    fn sample_scope(&self) -> culprit_model::MeasurementScope {
        use culprit_model::MeasurementScope;
        if let Some(row) = self.read_row() {
            return row.scope();
        }
        match self {
            Self::MssqlOperationalSpace(space) => space.scope.into(),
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

    fn valid_sample_from(&self, source: &str) -> bool {
        if let Some((read, row)) = self.declared_read().zip(self.read_row()) {
            return source == read.source() && row.is_valid_row();
        }
        match self {
            facts_of_reads!() => false,
            Self::ReadableSecondaryRecovery(point) => {
                source == culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE && point.is_valid()
            }
            Self::MssqlDatabaseFile(file) => {
                source == crate::pressure_checks::allocation::FILE_CAPACITY_SOURCE && file.is_valid()
            }
            Self::MssqlOperationalSpace(space) => space.matches_sample_source(source),
            Self::MssqlSuspectPages(sample) => {
                source == crate::suspect_pages::SOURCE && crate::suspect_pages::valid_sample(sample)
            }
            Self::DatabaseProperties(point) => {
                source == crate::catalog::database_properties::DATABASE_PROPERTIES_SOURCE && point.is_valid()
            }
            Self::MssqlInstanceResources(point) => {
                source == crate::resources::instance::INSTANCE_RESOURCES_SOURCE && point.is_valid()
            }
            Self::MssqlWorkerStarvation(point) => {
                source == crate::read_sources::activity::WORKER_QUEUE.id && point.is_valid()
            }
            Self::MssqlCurrentExecutionProfile(point) => {
                source == crate::request_work::execution_profile::CURRENT_EXECUTION_PROFILE_SOURCE && point.is_valid()
            }
            Self::MssqlOutOfMemory(obs) => obs.is_valid(),
            Self::MssqlExtendedEvent(obs) => obs.is_valid(),
            Self::MssqlAgentJob(point) => source == crate::agent_jobs::JOBS && point.is_valid(),
            Self::MssqlAgentStep(point) => source == crate::agent_jobs::STEPS && point.is_valid(),
            Self::MssqlAgentHistory(point) => source == crate::agent_jobs::HISTORY && point.is_valid(),
            Self::MssqlAgentContext(point) => source == crate::agent_jobs::CONTEXT && point.is_valid(),
            Self::MssqlCdc(point) => source == point.source() && point.is_valid(),
            Self::MssqlChangeFeed(point) => source == point.source() && point.is_valid(),
            Self::MssqlBackupHistory(point) => source == crate::backup_history::SOURCE && point.is_valid(),
            Self::MssqlColumnstoreRowgroup(point) => source == crate::columnstore_rowgroups::SOURCE && point.is_valid(),
            Self::MssqlTableMemory(point) => {
                source == crate::operations::table_memory::MSSQL_TABLE_MEMORY_SOURCE && point.is_valid()
            }
            Self::MssqlFullTextPopulation(point) => {
                source == crate::operations::full_text_populations::MSSQL_FULL_TEXT_POPULATIONS_SOURCE
                    && point.is_valid()
            }
            Self::MssqlCleanupHorizon(horizon) => horizon.is_valid(),
            Self::MssqlPersistentVersionStore(store) => store.is_valid(),
            Self::MssqlCacheEntryMemory(entry) => entry.is_valid(),
            Self::MssqlTable(table) => table.is_valid(),
            Self::MssqlStatistics(statistics) => statistics.is_valid(),
            Self::MssqlIndex(index) => index.is_valid(),
            Self::MssqlQueryCompilation(compilation) => compilation.is_valid(),
            Self::HyperscaleLogComponent(point) => {
                source == crate::resources::hyperscale_log_components::HYPERSCALE_LOG_COMPONENTS_SOURCE
                    && point.is_valid()
            }
            Self::MssqlCachedRuntime(runtime) => runtime.is_valid(),
            Self::CompilerWaiter(waiter) => {
                source == crate::read_sources::query_store::COMPILATION_GATEWAYS.id && waiter.is_valid()
            }
            Self::PageWait(obs) => obs.source == source && obs.is_valid(),
            Self::PageWaitWriters(obs) => obs.page.as_ref().is_none_or(|page| page.source == source) && obs.is_valid(),
            Self::PageTaskHolders(obs) => obs.page.as_ref().is_none_or(|page| page.source == source) && obs.is_valid(),
            Self::TaskSpace(obs) => obs.source == source && obs.is_valid(),
            Self::ConfiguredLogRateLimits(point) => {
                source == crate::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE && point.is_valid()
            }
            Self::ExecutionGrant(grant) => grant.source == source && grant.is_valid(),
            Self::Queue(queue) => source == queue.kind.source_id() && queue.is_valid(),
            Self::FileIo(counters) => source == crate::read_sources::resources::FILE_LATENCY.id && counters.is_valid(),
            Self::CurrentRequestWork(point) => point.is_valid(),
            // A definition answers `is_valid_definition`. The others aren't one row of a read.
            Self::SourceQuestion(_)
            | Self::BlockingStatementsScope { .. }
            | Self::FocusedRequestMemoryScope { .. }
            | Self::ReadableSecondaryRecoveryScope
            | Self::IndexedViews(_)
            | Self::IndexedViewOriginal(_)
            | Self::IndexConfiguration(_)
            | Self::ManagedInstanceResources(_)
            | Self::PoolSettings(_)
            | Self::CachedRuntime(_)
            | Self::Section { .. }
            | Self::TableMemory(_)
            | Self::FullTextPopulation(_)
            | Self::ChangeCapture(_)
            | Self::NumaNodes(_)
            | Self::ProcessCpuOriginal(_)
            | Self::QueryCompilation(_)
            | Self::AgentJobs { .. }
            | Self::ExtendedEvents(_)
            | Self::MemoryFailures(_)
            | Self::Cleanup(_)
            | Self::Storage(_)
            | Self::DatabasePropertiesRead(_)
            | Self::PageWaits(_)
            | Self::TaskSpaceRead(_)
            | Self::RequestMemory(_)
            | Self::StatementGrants(_)
            | Self::InstanceResourcesRead(_)
            | Self::ConfiguredLogRatesRead(_)
            | Self::CompilerAdmission(_)
            | Self::DatabasePerformanceCounters(_)
            | Self::MssqlCleanupTransaction(_)
            | Self::MssqlTuningAutomaticOption(_)
            | Self::MssqlTuningRecommendation(_)
            | Self::MssqlTuningForcedPlan(_)
            | Self::MssqlTuningQueryHint(_)
            | Self::MssqlForeignKey(_)
            | Self::MssqlColumn(_)
            | Self::MssqlCheckConstraint(_)
            | Self::MssqlObject(_)
            | Self::MssqlDmlTrigger(_)
            | Self::MssqlPartitionBoundary(_)
            | Self::MssqlCachedDefinition(_)
            | Self::MssqlStatementPlan(_)
            | Self::MssqlRetainedPlan(_)
            | Self::AvailabilityGroup(_)
            | Self::GeoLink(_)
            | Self::HyperscaleReplica(_)
            | Self::AzureReplicaState(_)
            | Self::MssqlSessionReadWork(_)
            | Self::MssqlReadableResources(_)
            | Self::MssqlManagedInstanceResourcesScope(_)
            | Self::SuspectPagesScope { .. }
            | Self::BackupHistoryScope { .. }
            | Self::MssqlAgentJobsScope { .. }
            | Self::CacheEntryMemoryScope { .. }
            | Self::MssqlPoolCurrentScope { .. }
            | Self::MssqlPoolSettingsScope { .. }
            | Self::MssqlReplicationScope { .. }
            | Self::TableMemoryScope { .. }
            | Self::ColumnstoreRowgroupsScope { .. }
            | Self::FullTextPopulationsScope { .. }
            | Self::DatabasePerformanceCountersScope { .. }
            | Self::PageWaitTargetsScope { .. }
            | Self::FocusedPageWaitScope { .. }
            | Self::PageTaskHoldersScope { .. }
            | Self::PageWaitWritersScope { .. }
            | Self::FocusedCompilationAdmissionScope { .. }
            | Self::TableMemorySelection(_)
            | Self::ColumnstoreRowgroupsSelection(_)
            | Self::FullTextPopulationsSelection(_)
            | Self::CacheEntryMemorySelection(_)
            | Self::PageWaitTasksSelection { .. }
            | Self::PageWaitWritersSelection(_)
            | Self::PageTaskHoldersSelection(_) => false,
        }
    }

    fn matches_sample_key(&self, key: &str) -> bool {
        self.is_named_by_its_read() || self.sample_key().is_ok_and(|expected| expected == key)
    }

    fn is_named_by_its_read(&self) -> bool {
        matches!(
            self,
            Self::MssqlOperationalSpace(_) | Self::MssqlCleanupHorizon(_) | Self::MssqlPersistentVersionStore(_)
        )
    }
}

impl<Request, Source, Row> From<MssqlExtendedEventsSnapshot> for MssqlFact<Request, Source, Row> {
    fn from(snapshot: MssqlExtendedEventsSnapshot) -> Self {
        Self::ExtendedEvents(Box::new(snapshot))
    }
}

impl<Request, Source, Row> From<SecondaryRecoveryPoint<ActivityRequestFocus<Request>, MssqlRecoveryEndpoint>>
    for MssqlFact<Request, Source, Row>
{
    fn from(point: SecondaryRecoveryPoint<ActivityRequestFocus<Request>, MssqlRecoveryEndpoint>) -> Self {
        Self::ReadableSecondaryRecovery(Box::new(point))
    }
}

impl<Request, Source, Row> culprit_protocol::own_rows::Holds<MssqlFact<(), (), ()>>
    for MssqlFact<Request, Source, Row>
{
    type Own = Self;
}

pub use crate::host_ext::*;

#[cfg(test)]
mod tests;
