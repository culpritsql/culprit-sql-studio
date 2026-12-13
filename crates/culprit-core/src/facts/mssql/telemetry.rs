//! SQL Server telemetry capture scope, selection target, and row-admission helpers.

use crate::telemetry::NativeDataset;

use culprit_mssql::{
    plan_cache::memory::CacheEntryMemoryFocus,
    request_work::page_waits::capture::ActivityRequestSelector,
    resources::{performance::database_performance_candidate, pool::settings::MSSQL_POOL_SETTINGS_SOURCE},
};

use culprit_mssql_portable::reports::{columnstore::MssqlColumnstoreTarget, full_text::MssqlFullTextPopulationTarget};

use culprit_mssql_portable::capture::MssqlDataset;

use culprit_model::time::ObservationBounds;
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::{CollectionSubject, DiagnosticCaptureRef, NativeReadContext};

use super::MssqlFact;
use crate::facts::EngineFact;
use crate::telemetry::*;

impl From<culprit_mssql::query_store::fragment::QueryStoreFragment> for TelemetryRecord {
    fn from(fragment: culprit_mssql::query_store::fragment::QueryStoreFragment) -> Self {
        use culprit_mssql::query_store::fragment::QueryStoreFragment;
        match fragment {
            QueryStoreFragment::QueryRuntime(row) => Self::QueryRuntime(row),
            QueryStoreFragment::QueryWaits(row) => Self::QueryWaits(row),
        }
    }
}

pub(crate) trait MssqlCaptureFact {
    fn scope_partition_is_consistent(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> bool;
    fn matches_selection_scope(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        subject: &CollectionSubject,
        input: Option<&SnapshotInput>,
    ) -> bool;
    fn accepts_retained_operational_row(&self, snapshot: &StateSnapshotDescription, row: &crate::Observation) -> bool;
    fn accepts_scoped_operational_row(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        row: &crate::Observation,
    ) -> culprit_model::error::Result<Option<bool>>;
    fn fits_focused_request_memory_source(
        &self,
        source: &CollectionDescription,
        result: &ActivityRequestMemoryFocusResult,
    ) -> bool;
    fn fits_restricted_source_read(
        &self,
        source: &CollectionDescription,
        dataset: SnapshotDataset,
        execution: &NativeReadContext,
    ) -> bool;
    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool;
}

impl MssqlCaptureFact for MssqlFact {
    fn scope_partition_is_consistent(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> bool {
        match self {
            Self::MssqlPoolCurrentScope { .. } => {
                mssql_pool_current_authority(source).is_ok_and(|authority| authority.is_some())
            }
            Self::SuspectPagesScope { .. } => suspect_page_context(source).is_ok(),
            Self::DatabasePerformanceCountersScope { .. } => database_performance_context(source).is_ok(),
            Self::BackupHistoryScope { .. } => backup_history_context(source).is_ok(),
            Self::MssqlAgentJobsScope { metadata } => agent_metadata_matches_source(metadata, source, snapshot),
            Self::MssqlPoolSettingsScope { .. } => {
                mssql_pool_settings_membership(source).is_ok() && source.is_partition_qualified()
            }
            Self::MssqlReplicationScope { .. } => {
                source.replication_topology_scope().is_ok() && source.is_partition_qualified()
            }
            Self::TableMemoryScope { .. } => table_memory_context(source).is_ok() && source.is_partition_qualified(),
            Self::ColumnstoreRowgroupsScope { .. } => {
                columnstore_rowgroup_context(source).is_ok() && source.is_partition_qualified()
            }
            Self::FullTextPopulationsScope { .. } => {
                full_text_population_context(source).is_ok() && source.is_partition_qualified()
            }
            _ => self.focused_partition_is_consistent(source, snapshot),
        }
    }

    fn matches_selection_scope(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        subject: &CollectionSubject,
        input: Option<&SnapshotInput>,
    ) -> bool {
        if !self.snapshot_scope_covers_request(snapshot) {
            return false;
        }
        match input {
            Some(SnapshotInput::Focused { focus, partition }) => {
                self.matches_focused_selection(source, subject, focus, partition.as_ref())
            }
            Some(SnapshotInput::Target(target)) => {
                let EngineFact::Mssql(selected) = target.as_ref() else { return false };
                self.matches_target_selection(source, snapshot, subject, selected)
            }
            Some(SnapshotInput::Source(selected)) => self.matches_source_selection(Some(selected)),
            None => self.matches_source_selection(None),
        }
    }

    fn accepts_retained_operational_row(&self, snapshot: &StateSnapshotDescription, row: &crate::Observation) -> bool {
        match self {
            Self::MssqlPoolCurrentScope { authority } if authority.native.is_some() => {
                authority.operational_population(snapshot).is_some_and(|population| population.accepts(row))
            }
            _ => true,
        }
    }

    fn accepts_scoped_operational_row(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        row: &crate::Observation,
    ) -> culprit_model::error::Result<Option<bool>> {
        use crate::ObservationBody;
        match self {
            Self::FocusedRequestMemoryScope { result } => Ok(Some(
                row.body.engine_fact().is_some_and(|fact| fact.fits_focused_request_memory_source(source, result)),
            )),
            Self::MssqlPoolCurrentScope { authority } => {
                if authority.native.is_some() {
                    Ok(Some(
                        authority.operational_population(snapshot).is_some_and(|population| population.accepts(row)),
                    ))
                } else {
                    Ok(Some(false))
                }
            }
            Self::MssqlAgentJobsScope { metadata } => Ok(Some(agent_accepts_row(metadata, snapshot, row))),
            Self::PageTaskHoldersScope { focus, .. } => match &row.body {
                ObservationBody::Engine(EngineFact::Mssql(Self::PageTaskHolders(point))) => {
                    Ok(Some(focus.accepts_observation(&source.snapshot_read_context()?, point)))
                }
                _ => Ok(Some(false)),
            },
            Self::PageWaitWritersScope { focus, .. } => match &row.body {
                ObservationBody::Engine(EngineFact::Mssql(Self::PageWaitWriters(point))) => {
                    Ok(Some(focus.accepts_observation(&source.snapshot_read_context()?, point)))
                }
                _ => Ok(Some(false)),
            },
            Self::TableMemoryScope { .. } => match &row.body {
                ObservationBody::Engine(EngineFact::Mssql(Self::MssqlTableMemory(point))) => {
                    Ok(Some(table_memory_point_fits_source(point, source)))
                }
                _ => Ok(Some(false)),
            },
            Self::ColumnstoreRowgroupsScope { .. } => match &row.body {
                ObservationBody::Engine(EngineFact::Mssql(Self::MssqlColumnstoreRowgroup(point))) => {
                    Ok(Some(columnstore_point_fits_source(point, source)))
                }
                _ => Ok(Some(false)),
            },
            Self::FullTextPopulationsScope { .. } => match &row.body {
                ObservationBody::Engine(EngineFact::Mssql(Self::MssqlFullTextPopulation(point))) => {
                    Ok(Some(full_text_point_fits_source(point, source)))
                }
                _ => Ok(Some(false)),
            },
            Self::DatabasePerformanceCountersScope { .. } => match &row.body {
                ObservationBody::CounterSet(sample) if database_performance_candidate(sample) => {
                    Ok(Some(database_performance_sample_fits_source(sample, source)))
                }
                _ => Ok(Some(false)),
            },
            Self::BackupHistoryScope { .. } => match &row.body {
                ObservationBody::Engine(EngineFact::Mssql(Self::MssqlBackupHistory(point))) => {
                    Ok(Some(backup_history_point_fits_source(point, source)))
                }
                _ => Ok(Some(false)),
            },
            Self::SuspectPagesScope { .. } => Ok(Some(false)),
            Self::FocusedPageWaitScope { result } => match &row.body {
                ObservationBody::Engine(EngineFact::Mssql(Self::PageWait(page))) => Ok(Some(
                    crate::telemetry::page_wait_fits_source(page, source)
                        && result.focus.matches_capture_scope(source)
                        && result.accepts_observation(page),
                )),
                _ => Ok(None),
            },
            Self::CacheEntryMemoryScope { focus } => match &row.body {
                ObservationBody::Engine(EngineFact::Mssql(Self::MssqlCacheEntryMemory(entry))) => Ok(Some(
                    ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)
                        .is_some_and(|bounds| bounds.contains(&entry.observed_at))
                        && focus.accepts_entry(entry),
                )),
                _ => Ok(Some(false)),
            },
            Self::FocusedCompilationAdmissionScope { result } => {
                Ok(Some(result.focus.matches_capture_scope(source) && result.accepts_observation(row)))
            }
            _ => Ok(None),
        }
    }

    fn fits_focused_request_memory_source(
        &self,
        source: &CollectionDescription,
        result: &ActivityRequestMemoryFocusResult,
    ) -> bool {
        match self {
            Self::ExecutionGrant(row) => {
                result.focus.matches_capture_scope(source)
                    && result.accepts_observation(row)
                    && crate::telemetry::request_grant_fits_source(row, source)
            }
            _ => false,
        }
    }

    fn fits_restricted_source_read(
        &self,
        source: &CollectionDescription,
        dataset: SnapshotDataset,
        execution: &NativeReadContext,
    ) -> bool {
        match (dataset, self) {
            (
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
                Self::ExecutionGrant(grant),
            ) => {
                crate::telemetry::request_memory_acquisition_context(source).is_ok_and(|context| context == *execution)
                    && grant.fits_context(execution)
                    && crate::telemetry::request_grant_fits_source(grant, source)
                    && ObservationBounds::new(&execution.observed_from, &execution.observed_until)
                        .is_some_and(|bounds| bounds.contains(&grant.observed_at))
                    && source.target.database().is_some_and(|database| grant.fits_database_capture(&database.database))
            }
            (SnapshotDataset::ReadableSecondaryRecovery, Self::ReadableSecondaryRecovery(point)) => {
                point.verified_window().is_some_and(|window| source.matches_recovery(&window))
            }
            (
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WorkerStarvation)),
                Self::MssqlWorkerStarvation(point),
            ) => crate::telemetry::worker_point_fits_source(point, source),
            (
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentExecutionProfile)),
                Self::MssqlCurrentExecutionProfile(point),
            ) => crate::telemetry::execution_profile_fits_source(point, source),
            _ => false,
        }
    }

    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::MssqlAgentJob(_)
            | Self::MssqlAgentStep(_)
            | Self::MssqlAgentHistory(_)
            | Self::MssqlAgentContext(_)
            | Self::PageTaskHolders(_)
            | Self::PageWaitWriters(_)
            | Self::CompilerWaiter(_)
            | Self::MssqlCacheEntryMemory(_)
            | Self::CurrentRequestWork(_) => false,
            Self::ReadableSecondaryRecovery(point) => {
                point.verified_window().is_some_and(|window| source.matches_recovery(&window))
            }
            Self::MssqlWorkerStarvation(point) => worker_point_fits_source(point, source),
            Self::MssqlCurrentExecutionProfile(point) => execution_profile_fits_source(point, source),
            Self::MssqlTableMemory(point) => table_memory_point_fits_source(point, source),
            Self::MssqlColumnstoreRowgroup(point) => columnstore_point_fits_source(point, source),
            Self::MssqlFullTextPopulation(point) => full_text_point_fits_source(point, source),
            Self::MssqlCdc(point) => cdc_point_fits_source(point, source),
            Self::MssqlChangeFeed(point) => change_feed_point_fits_source(point, source),
            Self::MssqlBackupHistory(point) => backup_history_point_fits_source(point, source),
            Self::ConfiguredLogRateLimits(point) => {
                source.observation.snapshot().is_some_and(|snapshot| snapshot.dataset == SnapshotDataset::Operational)
                    && source.snapshot_read_context().is_ok_and(|context| point.matches_context(&context))
            }
            Self::HyperscaleLogComponent(point) => crate::telemetry::component_fits_source(point, source),
            Self::DatabaseProperties(point) => database_properties_point_fits_source(point, source),
            Self::MssqlDatabaseFile(point) => database_file_fits_source(point, source),
            Self::MssqlInstanceResources(point) => instance_resource_point_fits_source(point, source),
            Self::PageWait(page) => crate::telemetry::page_wait_fits_source(page, source),
            Self::ExecutionGrant(point) => crate::telemetry::request_grant_fits_source(point, source),
            _ => true,
        }
    }
}

pub fn table_memory_selection(target: impl Into<Box<MssqlObjectIdentity>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TableMemory)),
        MssqlFact::TableMemorySelection(target.into()),
    )
}

pub fn columnstore_rowgroups_selection(target: impl Into<Box<MssqlColumnstoreTarget>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ColumnstoreRowgroups)),
        MssqlFact::ColumnstoreRowgroupsSelection(target.into()),
    )
}

pub fn full_text_populations_selection(target: impl Into<Box<MssqlFullTextPopulationTarget>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::FullTextPopulations)),
        MssqlFact::FullTextPopulationsSelection(target.into()),
    )
}

pub fn cache_entry_memory_selection(focus: impl Into<Box<CacheEntryMemoryFocus>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CacheEntryMemory)),
        MssqlFact::CacheEntryMemorySelection(focus.into()),
    )
}

pub fn page_wait_tasks_selection(
    activity: DiagnosticCaptureRef,
    original_context: impl Into<Box<NativeReadContext>>,
    original_requests: Vec<ActivityRequestSelector>,
) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
        MssqlFact::PageWaitTasksSelection { activity, original_context: original_context.into(), original_requests },
    )
}

pub fn page_wait_writers_selection(focus: impl Into<Box<PageWaitWriterFocus>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitWriters)),
        MssqlFact::PageWaitWritersSelection(focus.into()),
    )
}

pub fn page_task_holders_selection(focus: impl Into<Box<PageTaskHolderFocus>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageTaskHolders)),
        MssqlFact::PageTaskHoldersSelection(focus.into()),
    )
}

pub fn resource_pool_settings_selection() -> CollectionSelection {
    CollectionSelection::source_snapshot(SnapshotDataset::Settings, MSSQL_POOL_SETTINGS_SOURCE)
}

pub const fn resource_pool_settings_selector() -> RecipeSelector {
    RecipeSelector::source(TelemetryCollection::Snapshot(SnapshotDataset::Settings), MSSQL_POOL_SETTINGS_SOURCE)
}
