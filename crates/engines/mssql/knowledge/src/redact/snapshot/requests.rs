//! SQL Server validates each original request before reserving labels and validates
//! the shared form before publishing those labels or their associated coverage.
use super::{RequestRead, SourceLabels, agent_jobs_disposition, redact_compilation, visit_compilation};
use crate::{
    agent_jobs::AgentObservation,
    facts::MssqlFact,
    operations::compiler_receipts::CompilerInput,
    query_store::compilation::capture::CompilationSample,
    request_work::{
        compiler::focus::CompilerEvidence, memory::RequestMemorySnapshot, page_waits::PageWaitRequest,
        participant::RequestObservation,
    },
};
use culprit_model::{DatabaseIdentity, Result, SensitiveKind, StampLookup};
use culprit_protocol::{CollectionStop, redact::FactShareDisposition};

impl<Request: PageWaitRequest, Source, Row> MssqlFact<Request, Source, Row>
where
    Row: CompilerEvidence<Request = Request> + CompilationSample + AgentObservation,
{
    pub fn visit_native_sensitive(
        &self,
        visit: &mut dyn FnMut(SensitiveKind, &str),
        visit_request: impl Fn(&Request, &mut dyn FnMut(SensitiveKind, &str)),
        visit_row: impl Fn(&Row, &mut dyn FnMut(SensitiveKind, &str)),
    ) {
        let compiler_row = |row: &Row, visit: &mut dyn FnMut(SensitiveKind, &str)| {
            visit_row(row, visit);
            if let Some(CompilerInput::Waiter(waiter)) = row.compiler_sample() {
                visit_request(&waiter.request, visit);
            }
        };
        match self {
            Self::MemoryFailures(evidence) => crate::redact::visit_memory_failures(evidence, visit),
            Self::ExtendedEvents(evidence) => crate::redact::visit_extended_events(evidence, visit),
            Self::PageWaits(read) => read.visit_sensitive(visit, visit_request),
            Self::TaskSpaceRead(read) => read.visit_sensitive(visit, visit_request),
            Self::CompilerAdmission(read) => {
                visit_compilation(&read.source, read.context.as_ref(), &read.observations, compiler_row, visit)
            }
            Self::QueryCompilation(read) => {
                visit_compilation(&read.source, read.context.as_ref(), &read.observations, compiler_row, visit)
            }
            // The host visits these with its own capture types.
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
            | Self::HyperscaleLogComponents(_)
            | Self::Storage(_)
            | Self::TempdbMetadataMemory(_)
            | Self::MemoryClerks(_)
            | Self::DatabasePropertiesRead(_)
            | Self::CachedRuntime(_) => {}
            // Names, IDs, states, clocks and counts.
            Self::IndexedViews(_) | Self::AgentJobs { .. } | Self::Cleanup(_) => {}
            // They left the report before (`snapshot_disposition`).
            Self::SourceQuestion(_)
            | Self::FocusedRequestMemoryScope { .. }
            | Self::ReadableSecondaryRecoveryScope
            | Self::MssqlDatabaseFile(_)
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
            | Self::PageTaskHoldersSelection(_) => {}
        }
    }

    pub fn redact_native_for_sharing(
        &mut self,
        database: &DatabaseIdentity,
        labels: &mut impl SourceLabels<Row = Row>,
        lookup: &StampLookup<'_>,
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
                labels,
                lookup,
                |read, name| read.is_valid() && read.fits_database(name),
                |read, labels| {
                    redact_compilation(
                        &mut read.source,
                        read.context.as_mut(),
                        &mut read.observations,
                        labels,
                        lookup,
                        redact_compiler_row,
                    )
                },
            )),
            Self::QueryCompilation(read) => RequestRead::QueryCompilation.disposition(labels.try_read(|labels| {
                // Both detached names and endpoints can collide. Only the original logical
                // namespace can authorize the read. The projected envelope must still be valid.
                if !read.is_valid_for_database(database) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                redact_compilation(
                    &mut read.source,
                    read.context.as_mut(),
                    &mut read.observations,
                    labels,
                    lookup,
                    redact_compiler_row,
                );
                read.is_valid().then_some(()).ok_or_else(|| CollectionStop::InvalidPage.error())
            })),
            Self::PageWaits(read) => RequestRead::PageWaits.disposition(project_database_read(
                read.as_mut(),
                &database.database,
                labels,
                lookup,
                |read, name| read.is_valid_for_database(name),
                |read, labels| read.redact_for_sharing(labels, lookup, redact_request),
            )),
            Self::TaskSpaceRead(read) => RequestRead::TaskSpace.disposition(project_database_read(
                read.as_mut(),
                &database.database,
                labels,
                lookup,
                |read, name| read.is_valid_for_database(name),
                |read, labels| read.redact_for_sharing(labels, redact_request),
            )),
            Self::MemoryFailures(evidence) => {
                evidence.source = labels.name(&evidence.source);
                crate::redact::redact_memory_failures(evidence, lookup);
                FactShareDisposition::Keep
            }
            Self::ExtendedEvents(evidence) => {
                evidence.source = labels.name(&evidence.source);
                crate::redact::redact_extended_events(evidence, lookup);
                FactShareDisposition::Keep
            }
            // The host redacts these with its own capture types.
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
            | Self::HyperscaleLogComponents(_)
            | Self::Storage(_)
            | Self::TempdbMetadataMemory(_)
            | Self::MemoryClerks(_)
            | Self::DatabasePropertiesRead(_)
            | Self::CachedRuntime(_)
            | Self::IndexedViews(_) => FactShareDisposition::Keep,
            // Names, IDs, states, clocks and counts. A program lost its passwords when it was read.
            Self::Cleanup(_) => FactShareDisposition::Keep,
            // They left the report before (`snapshot_disposition`).
            Self::SourceQuestion(_)
            | Self::FocusedRequestMemoryScope { .. }
            | Self::ReadableSecondaryRecoveryScope
            | Self::MssqlDatabaseFile(_)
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
    pub fn share_for_database(
        &mut self,
        database: &str,
        labels: &mut impl SourceLabels,
        lookup: &StampLookup<'_>,
        redact_request: impl FnMut(&mut Request),
    ) -> Result<()> {
        project_database_read(
            self,
            database,
            labels,
            lookup,
            |read, name| read.is_valid_for_database(name),
            |read, labels| read.redact_for_sharing(labels, lookup, redact_request),
        )
    }
}

fn project_database_read<Read, Labels: SourceLabels>(
    read: &mut Read,
    database: &str,
    labels: &mut Labels,
    lookup: &StampLookup<'_>,
    valid: impl Fn(&Read, &str) -> bool,
    project: impl FnOnce(&mut Read, &mut Labels),
) -> Result<()> {
    labels.try_read(|labels| {
        if !valid(read, database) {
            return Err(CollectionStop::InvalidPage.error());
        }
        project(read, labels);
        let projected_database = lookup.mask(SensitiveKind::DatabaseName, database);
        valid(read, &projected_database).then_some(()).ok_or_else(|| CollectionStop::InvalidPage.error())
    })
}
