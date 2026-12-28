//! SQL Server checks each request read before it's shared and after.
use super::{RequestRead, agent_jobs_disposition, redact_compilation};
use crate::{
    agent_jobs::AgentObservation,
    facts::MssqlFact,
    query_store::compilation::capture::CompilationSample,
    request_work::{
        compiler::focus::CompilerEvidence, memory::RequestMemorySnapshot, page_waits::PageWaitRequest,
        participant::RequestObservation,
    },
};
use culprit_model::{DatabaseIdentity, Result, hide_secrets, without_secrets};
use culprit_protocol::{
    CollectionStop,
    redact::{FactShareDisposition, ShareRows},
};

impl<Request: PageWaitRequest, Source, Row> MssqlFact<Request, Source, Row>
where
    Row: CompilerEvidence<Request = Request> + CompilationSample + AgentObservation,
{
    pub fn redact_native_for_sharing(
        &mut self,
        database: &DatabaseIdentity,
        rows: &mut impl ShareRows<Row = Row>,
        redact_request: impl FnMut(&mut Request),
        redact_compiler_row: impl FnMut(&mut Row),
    ) -> FactShareDisposition {
        match self {
            Self::AgentJobs { snapshot, read_complete } => {
                agent_jobs_disposition(snapshot.is_valid_read(*read_complete))
            }
            Self::CompilerAdmission(read) => RequestRead::CompilerAdmission.disposition(project_database_read(
                read.as_mut(),
                &database.database,
                |read, name| read.is_valid() && read.fits_database(name),
                |read| {
                    redact_compilation(
                        &mut read.source,
                        read.context.as_mut(),
                        &mut read.observations,
                        rows,
                        redact_compiler_row,
                    )
                },
            )),
            Self::QueryCompilation(read) => RequestRead::QueryCompilation.disposition((|| {
                if !read.is_valid_for_database(database) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                redact_compilation(
                    &mut read.source,
                    read.context.as_mut(),
                    &mut read.observations,
                    rows,
                    redact_compiler_row,
                );
                read.is_valid().then_some(()).ok_or_else(|| CollectionStop::InvalidPage.error())
            })()),
            Self::PageWaits(read) => RequestRead::PageWaits.disposition(project_database_read(
                read.as_mut(),
                &database.database,
                |read, name| read.is_valid_for_database(name),
                |read| read.redact_for_sharing(redact_request),
            )),
            Self::TaskSpaceRead(read) => RequestRead::TaskSpace.disposition(project_database_read(
                read.as_mut(),
                &database.database,
                |read, name| read.is_valid_for_database(name),
                |read| read.redact_for_sharing(redact_request),
            )),
            Self::MemoryFailures(evidence) => {
                hide_secrets([&mut evidence.source]);
                crate::redact::redact_memory_failures(evidence);
                FactShareDisposition::Keep
            }
            Self::ExtendedEvents(evidence) => {
                hide_secrets([&mut evidence.source]);
                crate::redact::redact_extended_events(evidence);
                FactShareDisposition::Keep
            }
            // `redact_for_sharing` answers for these before it asks here.
            Self::ManagedInstanceResources(_)
            | Self::PoolSettings(_)
            | Self::IndexedViewOriginal(_)
            | Self::IndexConfiguration(_)
            | Self::TableMemory(_)
            | Self::ProcessCpuOriginal(_)
            | Self::NumaNodes(_)
            | Self::FullTextPopulation(_)
            | Self::DatabasePerformanceCounters(_)
            | Self::RequestMemory(_)
            | Self::StatementGrants(_)
            | Self::InstanceResourcesRead(_)
            | Self::ConfiguredLogRatesRead(_)
            | Self::ChangeCapture(_)
            | Self::Section { .. }
            | Self::Storage(_)
            | Self::DatabasePropertiesRead(_)
            | Self::CachedRuntime(_)
            | Self::IndexedViews(_) => FactShareDisposition::Keep,
            // Names, IDs, states, clocks and counts. A program lost its passwords when it was read.
            Self::Cleanup(_) => FactShareDisposition::Keep,
            // They left the report before (`snapshot_disposition`).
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
            | Self::MssqlStatementGrants(_)
            | Self::MssqlCacheEntryMemory(_)
            | Self::MssqlIndexOperations(_)
            | Self::MssqlTable(_)
            | Self::MssqlStatistics(_)
            | Self::MssqlIndex(_)
            | Self::MssqlMissingIndex(_)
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
}

impl<Request: RequestObservation> RequestMemorySnapshot<Request> {
    pub fn share_for_database(&mut self, database: &str, redact_request: impl FnMut(&mut Request)) -> Result<()> {
        project_database_read(
            self,
            database,
            |read, name| read.is_valid_for_database(name),
            |read| read.redact_for_sharing(redact_request),
        )
    }
}

fn project_database_read<Read>(
    read: &mut Read,
    database: &str,
    valid: impl Fn(&Read, &str) -> bool,
    share: impl FnOnce(&mut Read),
) -> Result<()> {
    if !valid(read, database) {
        return Err(CollectionStop::InvalidPage.error());
    }
    share(read);
    valid(read, &without_secrets(database)).then_some(()).ok_or_else(|| CollectionStop::InvalidPage.error())
}
