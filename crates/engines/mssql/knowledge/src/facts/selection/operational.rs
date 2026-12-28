//! A scope names the only operational sample families that can belong to its receipt.
//! Empty and unavailable results never authorize substituting an unrelated sample.
use crate::{
    agent_jobs::AgentObservation,
    authority::invalid,
    dataset::MssqlDataset,
    facts::{MssqlFact, snapshot::SnapshotSample},
    request_work::compiler::focus::CompilerEvidence,
    resources::{performance::DatabaseCounterRead, sample::ResourceSample},
    suspect_pages::PageHistorySample,
};
use culprit_model::{ObservationBounds, Result, StateSourceCoverage};
use culprit_protocol::{
    DatasetFields, NativeReadContext, StateSnapshotDescription,
    activity::{ActivityFocusSource, ActivityLock, RequestPoint, RequestSession},
    captured_snapshot::OperationalSource,
    own_rows::RowSource,
    source_observation::CollectionSource,
};
use serde::Serialize;

impl<N: RequestSession, L: ActivityLock, Source, Row> MssqlFact<RequestPoint<N, L>, Source, Row> {
    /// The same request may have reservations and allocations. Each belongs to its own capture.
    pub fn matches_request_measurement(&self, dataset: MssqlDataset, context: &NativeReadContext) -> bool {
        match (dataset, self) {
            (MssqlDataset::CurrentRequestMemory, Self::ExecutionGrant(grant)) => grant.fits_context(context),
            (MssqlDataset::TaskSpace, Self::TaskSpace(task)) => task.fits_context(context),
            _ => false,
        }
    }

    /// A valid measurement from another native read cannot borrow this read's source coverage.
    pub fn matches_native_measurement(
        &self,
        dataset: MssqlDataset,
        target: &culprit_protocol::CollectionTarget,
        sample: &culprit_protocol::ObservedSample<'_>,
    ) -> bool {
        use crate::{
            catalog::capture::CatalogRead, memory_failures::MemoryFailureSnapshot, read_sources,
            source_read::logical::LogicalRead,
        };
        if !sample.is_plain() {
            return false;
        }
        let source = sample.source.as_str();
        match (dataset, self) {
            (MssqlDataset::MemoryFailures, Self::MssqlOutOfMemory(_)) => {
                source == read_sources::resources::MEMORY_FAILURES.id
                    && MemoryFailureSnapshot::retained_resource(target).is_some()
            }
            (MssqlDataset::QueryCompilation, Self::MssqlQueryCompilation(_)) => {
                source == LogicalRead::QueryCompilation.source() && target.database().is_some()
            }
            (MssqlDataset::HyperscaleLogComponents, Self::HyperscaleLogComponent(point)) => {
                source == LogicalRead::HyperscaleLogComponents.source()
                    && target.database().is_some_and(|database| point.fits_database(database))
            }
            (MssqlDataset::IndexOperations, Self::MssqlIndexOperations(_)) => {
                source == CatalogRead::IndexOperations.source() && target.database().is_some()
            }
            (MssqlDataset::MissingIndexes, Self::MssqlMissingIndex(_)) => {
                source == read_sources::catalog::MISSING_INDEXES.id && target.database().is_some()
            }
            // The row belongs to another dataset, or to one whose scope or question says which rows it holds.
            (
                MssqlDataset::Cdc
                | MssqlDataset::ChangeFeed
                | MssqlDataset::BackupHistory
                | MssqlDataset::ColumnstoreRowgroups
                | MssqlDataset::TableMemory
                | MssqlDataset::FullTextPopulations
                | MssqlDataset::NumaNodes
                | MssqlDataset::ProcessCpu
                | MssqlDataset::DatabasePerformanceCounters
                | MssqlDataset::SuspectPages
                | MssqlDataset::HyperscaleLogComponents
                | MssqlDataset::WaitCounters
                | MssqlDataset::PlanCacheSummary
                | MssqlDataset::CacheEntryMemory
                | MssqlDataset::Tuning
                | MssqlDataset::StatementGrants
                | MssqlDataset::CurrentRequestMemory
                | MssqlDataset::PageWaitTargets
                | MssqlDataset::PageWaitWriters
                | MssqlDataset::PageTaskHolders
                | MssqlDataset::TaskSpace
                | MssqlDataset::MemoryFailures
                | MssqlDataset::IndexOperations
                | MssqlDataset::MissingIndexes
                | MssqlDataset::QueryCompilation
                | MssqlDataset::CompilerAdmission
                | MssqlDataset::WorkerStarvation
                | MssqlDataset::BlockingStatements
                | MssqlDataset::CurrentExecutionProfile
                | MssqlDataset::CachedRuntime
                | MssqlDataset::CachedDefinitions,
                _,
            ) => false,
        }
    }

    /// Only the ordinary snapshot families are eligible here. Focused, scoped and
    /// question responses must have been accepted by their own original receipts.
    pub fn fits_ordinary_snapshot(&self, dataset: DatasetFields<MssqlDataset>, source: &Source) -> bool
    where
        Source: OperationalSource<Row> + crate::resources::space::read::StorageSource,
    {
        use crate::{operations::current::points::CurrentPoint, resources::space::read::StorageRow};
        match self {
            Self::ConfiguredLogRateLimits(point) => point.fits_source(source),
            Self::DatabaseProperties(point) => point.fits_source(source),
            Self::MssqlInstanceResources(point) => point.fits_source(source),
            Self::MssqlDatabaseFile(file) => StorageRow::DatabaseFile(file).fits_source(source),
            Self::MssqlOperationalSpace(space) => space.fits_source(source),
            Self::Queue(_) | Self::FileIo(_) => dataset == DatasetFields::Operational,
            Self::MssqlCleanupHorizon(_) | Self::MssqlPersistentVersionStore(_) => {
                matches!(dataset, DatasetFields::Cleanup | DatasetFields::Operational)
            }
            _ => {
                self.cache_measurement().map(|read| read.dataset()).or_else(|| self.retained_catalog_dataset())
                    == Some(dataset)
            }
        }
    }

    pub fn database_counter_read<'a, D: From<MssqlDataset> + PartialEq>(
        &'a self,
        snapshot: &'a StateSnapshotDescription<DatasetFields<D>>,
        source: &impl CollectionSource,
    ) -> Result<DatabaseCounterRead<'a>> {
        let (target, partition) = source.target_partition();
        let context = snapshot.read_context(target, partition, self.scope_database_writable());
        self.bound_database_counters(snapshot, context, &snapshot.sources)
    }

    /// `sources` are those of the snapshot, for a caller whose snapshot doesn't outlive the read.
    pub(crate) fn bound_database_counters<'a, D: From<MssqlDataset> + PartialEq>(
        &'a self,
        snapshot: &StateSnapshotDescription<DatasetFields<D>>,
        context: NativeReadContext,
        sources: &'a [StateSourceCoverage],
    ) -> Result<DatabaseCounterRead<'a>> {
        let Self::DatabasePerformanceCountersScope { native_database, .. } = self else { return invalid() };
        if !self.snapshot_scope_covers_request(snapshot) {
            return invalid();
        }
        DatabaseCounterRead::bind(context, native_database, sources)
    }
}

impl<N: RequestSession, L: ActivityLock, Source, Row> MssqlFact<RequestPoint<N, L>, Source, Row>
where
    RequestPoint<N, L>: Serialize,
    Source: ActivityFocusSource + RowSource<Row>,
    Source::NativeDataset: From<MssqlDataset> + PartialEq,
    Row: SnapshotSample<NativeFact = Self>
        + PageHistorySample
        + ResourceSample
        + AgentObservation
        + CompilerEvidence<Request = RequestPoint<N, L>>,
{
    pub fn accepts_scoped_operational_row(&self, source: &Source, row: &Row) -> Result<bool> {
        let Some(snapshot) = source.operational_header() else { return invalid() };
        let bounds = || ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until);
        Ok(match self {
            // The original poll owns every participant. The reply is entirely in this header.
            Self::BlockingStatementsScope { .. } => false,
            Self::FocusedRequestMemoryScope { result } => {
                let Some(Self::ExecutionGrant(grant)) = row.native_fact() else { return Ok(false) };
                result.focus.matches_capture_scope(source)
                    && result.accepts_observation(grant)
                    && source.operational_context().is_ok_and(|context| grant.fits_context(&context))
            }
            Self::PageWaitTargetsScope { .. } | Self::FocusedPageWaitScope { .. } => {
                let Some(Self::PageWait(page)) = row.native_fact() else { return Ok(false) };
                page.fits_snapshot(source, snapshot)
                    && match self {
                        Self::FocusedPageWaitScope { result } => {
                            result.focus.matches_capture_scope(source) && result.accepts_observation(page)
                        }
                        _ => true,
                    }
            }
            Self::PageTaskHoldersScope { .. } | Self::PageWaitWritersScope { .. } => {
                let Some(point) = row.native_fact() else { return Ok(false) };
                self.page_followup(&source.operational_context()?, Some(point)).is_some()
            }
            Self::FocusedCompilationAdmissionScope { result } => {
                result.focus.matches_capture_scope(source) && result.accepts_observation(row)
            }
            Self::CacheEntryMemoryScope { focus } => {
                let Some(Self::MssqlCacheEntryMemory(entry)) = row.native_fact() else { return Ok(false) };
                bounds().is_some_and(|window| window.contains(&entry.observed_at)) && focus.accepts_entry(entry)
            }
            Self::MssqlPoolCurrentScope { authority } => {
                authority.operational_population(snapshot).is_some_and(|population| population.accepts(row))
            }
            Self::MssqlAgentJobsScope { metadata } => row
                .agent_sample()
                .is_some_and(|sample| bounds().is_some_and(|window| sample.row.fits(metadata, sample.source, &window))),
            Self::BackupHistoryScope { .. }
            | Self::TableMemoryScope { .. }
            | Self::ColumnstoreRowgroupsScope { .. }
            | Self::FullTextPopulationsScope { .. } => row
                .native_fact()
                .is_some_and(|point| self.selected_read(snapshot, source).is_ok_and(|read| read.contains(point))),
            Self::DatabasePerformanceCountersScope { .. } => row.counter_set().is_some_and(|sample| {
                self.database_counter_read(snapshot, source).is_ok_and(|read| read.accepts(sample))
            }),
            Self::SuspectPagesScope { native_database, database_writable } => {
                crate::suspect_pages::scope_holds(source, native_database, *database_writable, row)?
            }
            // Their rows never stand among the operational samples: settings and replication have streams of their own, a
            // history of resources has points, and a question judges its own answer.
            Self::MssqlPoolSettingsScope { .. }
            | Self::MssqlReplicationScope { .. }
            | Self::MssqlReadableResources(_)
            | Self::MssqlManagedInstanceResourcesScope(_)
            | Self::ReadableSecondaryRecoveryScope => false,
            // Anything else isn't a scope, or it is a new one that has no rule yet.
            _ => return invalid(),
        })
    }
}
