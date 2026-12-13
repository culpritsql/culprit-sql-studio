//! SQL Server telemetry capture scope, selection target, and row-admission helpers.

use culprit_mssql::request_work::page_waits::capture::ActivityPageRoster;

use culprit_mssql::{
    plan_cache::memory::CacheEntryMemoryFocus,
    request_work::page_waits::capture::ActivityRequestSelector,
    resources::{
        performance::{database_performance_candidate, validate_database_performance_identity},
        pool::settings::MSSQL_POOL_SETTINGS_SOURCE,
    },
};

use culprit_mssql::columnstore_rowgroups::ColumnstoreSelection;
use culprit_mssql::operations::full_text_populations::FullTextSelection;
use culprit_mssql::operations::table_memory::TableMemoryCoverage;

use culprit_mssql_portable::reports::{columnstore::MssqlColumnstoreTarget, full_text::MssqlFullTextPopulationTarget};

use culprit_mssql_portable::capture::MssqlDataset;

use crate::telemetry::MssqlDiagnosticFocus;
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop, time::ObservationBounds};
use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::{
    ActivitySnapshotDescription, CollectionSubject, DiagnosticCaptureRef, NativeReadContext, NativeRecordIdentity,
    SampleHistoryHeader, SourcePartition, SourceReadHeader,
};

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
    fn retained_catalog_dataset(&self) -> Option<SnapshotDataset>;
    fn is_sample_history_scope(&self, header: &SampleHistoryHeader) -> bool;
    fn is_valid_sample_header(&self, header: &SampleHistoryHeader) -> bool;
    fn sample_covers_request(&self, header: &SampleHistoryHeader) -> bool;
    fn sample_identity_is_capture_local(&self, header: &SampleHistoryHeader) -> bool;
    fn is_valid_sample_scope(&self, source: &CollectionDescription, header: &SampleHistoryHeader) -> bool;
    fn sample_coverage_state(
        &self,
        header: &SampleHistoryHeader,
    ) -> culprit_model::error::Result<culprit_model::coverage::SourceState>;
    fn accepts_resource_sample(
        &self,
        source: &CollectionDescription,
        header: &SampleHistoryHeader,
        row: &ResourceMeasurement,
    ) -> bool;
    fn is_valid_focused_blocking_scope(
        &self,
        _snapshot: &ActivitySnapshotDescription,
        _result: &ActivityBlockingFocusResult,
    ) -> bool;
    fn is_valid_activity_source_read_header(
        &self,
        _snapshot: &ActivitySnapshotDescription,
        _header: &SourceReadHeader,
    ) -> bool;
    fn is_valid_activity_source_read_source(
        &self,
        _source: &CollectionDescription,
        _snapshot: &ActivitySnapshotDescription,
        _header: &SourceReadHeader,
    ) -> bool;
    fn accepts_activity_row(&self, _row: &ActivityObservation) -> bool;
    fn snapshot_collection(&self, snapshot: &StateSnapshotDescription) -> TelemetryCollection;
    fn activity_blocking_result(&self) -> Option<&crate::telemetry::ActivityBlockingFocusResult>;
    fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus>;
    fn scope_diagnostic_focus(&self) -> Option<DiagnosticFocus>;
    fn scope_focus_key(&self) -> culprit_model::error::Result<Option<String>>;
    fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription) -> bool;
    fn scope_database_writable(&self) -> Option<bool>;
    fn investigation_database_writable(&self, is_shared_target: bool) -> Option<Option<bool>>;
    fn scope_partition_is_consistent(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> bool;
    fn matches_selection_scope(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        request: &CollectionRequest,
    ) -> bool;
    fn selection_recipe_kind(&self, dataset: SnapshotDataset) -> Option<FocusedRecipeKind>;
    fn is_valid_snapshot_selection(&self, subject: &CollectionSubject, dataset: SnapshotDataset) -> bool;
    fn selection_activity_focus(&self) -> Option<&ActivityRequestFocus>;
    fn selection_requires_authenticated_parent(&self) -> bool;
    fn selection_diagnostic_focus(&self, dataset: SnapshotDataset) -> Option<DiagnosticFocus>;
    fn is_recorded_execution_selection(&self, _dataset: SnapshotDataset) -> bool;
    fn matches_recorded_execution_scope(&self, _dataset: SnapshotDataset, _scope: &DiagnosticScope) -> bool;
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
    fn is_change_capture_sample(&self) -> bool;
    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool;
    fn fits_readable_secondary_recovery_request(
        &self,
        request: &ActivityRequestFocus,
        source: &CollectionDescription,
    ) -> bool;
    fn matches_readable_secondary_recovery_answer(&self, answer: &ReadableSecondaryRecoveryAnswer) -> bool;
}

impl MssqlCaptureFact for MssqlFact {
    fn retained_catalog_dataset(&self) -> Option<SnapshotDataset> {
        match self {
            Self::MssqlColumn(_) => Some(SnapshotDataset::Columns),
            Self::MssqlForeignKey(_) => Some(SnapshotDataset::ForeignKeys),
            Self::MssqlCheckConstraint(_) => Some(SnapshotDataset::CheckConstraints),
            Self::MssqlDmlTrigger(_) => Some(SnapshotDataset::Triggers),
            Self::MssqlPartitionBoundary(_) => Some(SnapshotDataset::Partitions),
            Self::MssqlObject(_) => Some(SnapshotDataset::Objects),
            _ => None,
        }
    }

    fn is_sample_history_scope(&self, header: &SampleHistoryHeader) -> bool {
        match (self, header) {
            (Self::MssqlReadableResources(history), SampleHistoryHeader::Retained(retained)) => {
                retained == &history.history
            }
            (
                Self::MssqlManagedInstanceResourcesScope(history),
                SampleHistoryHeader::BoundedSource { from, until, observed_at, coverage },
            ) => {
                from == &history.from
                    && until == &history.until
                    && observed_at == &history.observed_at
                    && coverage == &history.coverage
            }
            _ => false,
        }
    }

    fn is_valid_sample_header(&self, header: &SampleHistoryHeader) -> bool {
        self.is_sample_history_scope(header)
            && match self {
                Self::MssqlReadableResources(history) => history.is_valid(),
                Self::MssqlManagedInstanceResourcesScope(history) => history.is_valid(),
                _ => false,
            }
    }

    fn sample_covers_request(&self, header: &SampleHistoryHeader) -> bool {
        self.is_valid_sample_header(header)
            && match self {
                Self::MssqlReadableResources(history) => history.history.covers_request(),
                Self::MssqlManagedInstanceResourcesScope(_) => true,
                _ => false,
            }
    }

    fn sample_identity_is_capture_local(&self, header: &SampleHistoryHeader) -> bool {
        matches!((self, header), (Self::MssqlReadableResources(_), SampleHistoryHeader::Retained(_)))
    }

    fn is_valid_sample_scope(&self, source: &CollectionDescription, header: &SampleHistoryHeader) -> bool {
        self.is_valid_sample_header(header)
            && match self {
                Self::MssqlReadableResources(history) => {
                    history.matches_source(&source.target, &source.partition, &source.continuity, &source.source)
                }
                Self::MssqlManagedInstanceResourcesScope(history) => managed_instance_history_matches(history, source),
                _ => false,
            }
    }

    fn sample_coverage_state(
        &self,
        header: &SampleHistoryHeader,
    ) -> culprit_model::error::Result<culprit_model::coverage::SourceState> {
        if !self.is_sample_history_scope(header) {
            return Err(CollectionStop::InvalidPage.error());
        }
        match self {
            Self::MssqlManagedInstanceResourcesScope(history) => Ok(history.coverage.state),
            Self::MssqlReadableResources(history) => history.coverage_state(),
            _ => Err(CollectionStop::InvalidPage.error()),
        }
    }

    fn accepts_resource_sample(
        &self,
        source: &CollectionDescription,
        header: &SampleHistoryHeader,
        row: &ResourceMeasurement,
    ) -> bool {
        self.is_valid_sample_scope(source, header)
            && match self {
                Self::MssqlReadableResources(history) => readable_resource_accepts(history, row),
                _ => false,
            }
    }

    fn is_valid_focused_blocking_scope(
        &self,
        _snapshot: &ActivitySnapshotDescription,
        _result: &ActivityBlockingFocusResult,
    ) -> bool {
        false
    }

    fn is_valid_activity_source_read_header(
        &self,
        _snapshot: &ActivitySnapshotDescription,
        _header: &SourceReadHeader,
    ) -> bool {
        false
    }

    fn is_valid_activity_source_read_source(
        &self,
        _source: &CollectionDescription,
        _snapshot: &ActivitySnapshotDescription,
        _header: &SourceReadHeader,
    ) -> bool {
        false
    }

    fn accepts_activity_row(&self, _row: &ActivityObservation) -> bool {
        false
    }

    fn snapshot_collection(&self, snapshot: &StateSnapshotDescription) -> TelemetryCollection {
        let dataset = match self {
            Self::FocusedRequestMemoryScope { .. } => SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory),
            Self::CacheEntryMemoryScope { .. } => SnapshotDataset::Mssql(MssqlDataset::CacheEntryMemory),
            Self::BackupHistoryScope { .. } => SnapshotDataset::Mssql(MssqlDataset::BackupHistory),
            Self::SuspectPagesScope { .. } => SnapshotDataset::Mssql(MssqlDataset::SuspectPages),
            Self::TableMemoryScope { .. } => SnapshotDataset::Mssql(MssqlDataset::TableMemory),
            Self::MssqlPoolSettingsScope { .. } => SnapshotDataset::Settings,
            Self::MssqlReplicationScope { .. } => SnapshotDataset::Replication,
            Self::ColumnstoreRowgroupsScope { .. } => SnapshotDataset::Mssql(MssqlDataset::ColumnstoreRowgroups),
            Self::FullTextPopulationsScope { .. } => SnapshotDataset::Mssql(MssqlDataset::FullTextPopulations),
            Self::MssqlAgentJobsScope { .. } => SnapshotDataset::Jobs,
            Self::DatabasePerformanceCountersScope { .. } => {
                SnapshotDataset::Mssql(MssqlDataset::DatabasePerformanceCounters)
            }
            Self::PageWaitTargetsScope { .. } | Self::FocusedPageWaitScope { .. } => {
                SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets)
            }
            Self::PageWaitWritersScope { .. } => SnapshotDataset::Mssql(MssqlDataset::PageWaitWriters),
            Self::PageTaskHoldersScope { .. } => SnapshotDataset::Mssql(MssqlDataset::PageTaskHolders),
            Self::FocusedCompilationAdmissionScope { .. } => SnapshotDataset::Mssql(MssqlDataset::CompilerAdmission),
            _ => snapshot.dataset,
        };
        TelemetryCollection::Snapshot(dataset)
    }

    fn activity_blocking_result(&self) -> Option<&crate::telemetry::ActivityBlockingFocusResult> {
        None
    }

    fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus> {
        match self {
            Self::FocusedRequestMemoryScope { result } => Some(&result.focus),
            Self::FocusedPageWaitScope { result } => Some(&result.focus.participant),
            Self::PageWaitWritersScope { focus, .. } => Some(&focus.waiter.participant),
            Self::PageTaskHoldersScope { focus, .. } => Some(&focus.participant),
            Self::FocusedCompilationAdmissionScope { result } => Some(&result.focus),
            _ => None,
        }
    }

    fn scope_diagnostic_focus(&self) -> Option<DiagnosticFocus> {
        match self {
            Self::FocusedRequestMemoryScope { result } => {
                Some(DiagnosticFocus::Mssql(MssqlDiagnosticFocus::RequestMemory {
                    focus: Box::new(result.focus.clone()),
                }))
            }
            Self::FocusedCompilationAdmissionScope { result } => {
                Some(DiagnosticFocus::Mssql(MssqlDiagnosticFocus::CompilationAdmission {
                    focus: Box::new(result.focus.clone()),
                }))
            }
            Self::FocusedPageWaitScope { result } => Some(result.focus.clone().into()),
            Self::PageWaitWritersScope { focus, .. } => {
                Some(DiagnosticFocus::Mssql(MssqlDiagnosticFocus::PageWaitWriters { focus: focus.clone() }))
            }
            Self::PageTaskHoldersScope { focus, .. } => {
                Some(DiagnosticFocus::Mssql(MssqlDiagnosticFocus::PageTaskHolders { focus: focus.clone() }))
            }
            _ => None,
        }
    }

    fn scope_focus_key(&self) -> culprit_model::error::Result<Option<String>> {
        match self {
            Self::FocusedRequestMemoryScope { result } => result.focus.key().map(Some),
            Self::CacheEntryMemoryScope { focus } => focus.key().map(Some),
            Self::TableMemoryScope { target, .. } => target.key().map(Some),
            Self::ColumnstoreRowgroupsScope { target, .. } => target.key().map(Some),
            Self::FullTextPopulationsScope { target, .. } => target.key().map(Some),
            Self::FocusedPageWaitScope { result } => result.focus.key().map(Some),
            Self::PageWaitWritersScope { focus, .. } => focus.key().map(Some),
            Self::PageTaskHoldersScope { focus, .. } => focus.key().map(Some),
            Self::FocusedCompilationAdmissionScope { result } => result.focus.key().map(Some),
            Self::PageWaitTargetsScope { original_activity: Some(activity), .. } => {
                culprit_mssql::request_work::page_waits::task_population_focus_key(activity).map(Some)
            }
            _ => Ok(None),
        }
    }

    fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription) -> bool {
        match self {
            Self::FocusedRequestMemoryScope { result } => {
                snapshot.is_valid()
                    && result.is_valid()
                    && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory)
                    && snapshot.records as usize
                        == result.peers.len() + usize::from(result.membership == RequestMemoryMembership::Observed)
                    && snapshot.observed_from == result.observed_from
                    && snapshot.observed_until == result.observed_until
            }
            Self::BackupHistoryScope { .. } => backup_history_header_is_valid(snapshot),
            Self::SuspectPagesScope { native_database, .. } => {
                suspect_pages_header_is_valid(snapshot) && validate_database_performance_identity(native_database)
            }
            Self::MssqlAgentJobsScope { metadata } => agent_metadata_matches_snapshot(metadata, snapshot),
            Self::MssqlPoolCurrentScope { authority } => pool_authority_matches_snapshot(authority, snapshot),
            Self::MssqlPoolSettingsScope { membership } => pool_settings_match_snapshot(membership, snapshot),
            Self::MssqlReplicationScope { scope, .. } => {
                snapshot.is_valid()
                    && snapshot.dataset == SnapshotDataset::Replication
                    && scope.validates_coverage(&snapshot.sources)
            }
            Self::TableMemoryScope { target, metadata, .. } => {
                table_memory_header_is_valid(snapshot) && target.is_valid() && metadata.is_valid()
            }
            Self::ColumnstoreRowgroupsScope { target, index_type, .. } => {
                columnstore_rowgroup_header_is_valid(snapshot)
                    && target.is_valid()
                    && culprit_mssql::columnstore_rowgroups::is_columnstore_index_type(*index_type)
            }
            Self::FullTextPopulationsScope { target, metadata, .. } => {
                full_text_population_header_is_valid(snapshot, metadata) && target.is_valid()
            }
            Self::CacheEntryMemoryScope { focus } => {
                snapshot.is_valid()
                    && focus.is_valid()
                    && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::CacheEntryMemory)
            }
            Self::DatabasePerformanceCountersScope { native_database, .. } => {
                database_performance_header_is_valid(snapshot)
                    && validate_database_performance_identity(native_database)
            }
            Self::PageWaitTargetsScope { original_activity, .. } => {
                original_activity.as_ref().is_none_or(DiagnosticCaptureRef::is_valid)
                    && snapshot.is_valid()
                    && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets)
                    && culprit_mssql::request_work::page_waits::validates_target_coverage(&snapshot.sources)
            }
            Self::FocusedPageWaitScope { result } => snapshot.is_valid() && result.is_valid(),
            Self::PageTaskHoldersScope { focus, database_writable } => {
                snapshot.is_valid()
                    && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::PageTaskHolders)
                    && focus.is_valid()
                    && culprit_mssql::request_work::page_waits::holders::validates_scope_header(
                        snapshot.records,
                        &snapshot.sources,
                        *database_writable,
                        focus.participant.database_writable,
                        &focus.original_observed_until,
                        &snapshot.observed_from,
                    )
            }
            Self::PageWaitWritersScope { focus, database_writable } => {
                snapshot.is_valid()
                    && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::PageWaitWriters)
                    && focus.is_valid()
                    && culprit_mssql::request_work::page_waits::writers::validates_scope_header(
                        snapshot.records,
                        *database_writable,
                        focus.waiter.participant.database_writable,
                    )
            }
            Self::FocusedCompilationAdmissionScope { result } => {
                snapshot.is_valid()
                    && result.is_valid()
                    && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::CompilerAdmission)
                    && culprit_mssql::request_work::compiler::validates_focused_admission_header(
                        snapshot.records,
                        result.gateways.len(),
                        result.membership == CompilationAdmissionMembership::Observed,
                        &snapshot.observed_from,
                        &snapshot.observed_until,
                        &result.observed_from,
                        &result.observed_until,
                    )
            }
            _ => false,
        }
    }

    fn scope_database_writable(&self) -> Option<bool> {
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

    fn investigation_database_writable(&self, is_shared_target: bool) -> Option<Option<bool>> {
        match self {
            Self::FocusedRequestMemoryScope { result } => Some(result.focus.database_writable),
            Self::FocusedPageWaitScope { result } => {
                culprit_mssql::request_work::page_waits::investigation_database_writable(
                    is_shared_target,
                    result.focus.participant().database_writable,
                )
            }
            Self::FocusedCompilationAdmissionScope { result } => {
                culprit_mssql::request_work::compiler::investigation_database_writable(
                    is_shared_target,
                    result.focus.database_writable,
                )
            }
            Self::CacheEntryMemoryScope { focus } => Some(focus.investigation_database_writable()),
            _ => None,
        }
    }

    fn scope_partition_is_consistent(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> bool {
        let partial = |coverage: &StateSourceCoverage| {
            !coverage.complete_scope
                && matches!(
                    coverage.state,
                    culprit_model::coverage::SourceState::Partial
                        | culprit_model::coverage::SourceState::Unavailable
                        | culprit_model::coverage::SourceState::NotApplicable
                )
        };
        match self {
            Self::FocusedRequestMemoryScope { result } => {
                source.target.database().is_some()
                    && source.is_partition_qualified()
                    && result.focus.matches_target_partition(source)
                    && self.snapshot_scope_covers_request(snapshot)
            }
            Self::MssqlPoolCurrentScope { .. } => {
                mssql_pool_current_authority(source).is_ok_and(|authority| authority.is_some())
            }
            Self::SuspectPagesScope { .. } => suspect_page_context(source).is_ok(),
            Self::DatabasePerformanceCountersScope { .. } => database_performance_context(source).is_ok(),
            Self::BackupHistoryScope { .. } => backup_history_context(source).is_ok(),
            Self::MssqlAgentJobsScope { metadata } => agent_metadata_matches_source(metadata, source, snapshot),
            Self::PageWaitTargetsScope { database_writable, original_activity } => {
                source.observation.covers_request()
                    && (source.target.database().is_some()
                        || (database_writable.is_none() && original_activity.is_none()))
                    && (source.is_partition_qualified() || snapshot.sources.iter().all(partial))
            }
            Self::PageTaskHoldersScope { focus, .. } => {
                source.observation.covers_request()
                    && source.target == focus.participant.target
                    && source.partition == focus.participant.partition
                    && matches!(
                        (&focus.page.native_key, snapshot.sources.as_slice()),
                        (NativeRecordIdentity::Operational { source, .. }, [coverage]) if coverage.source == *source
                    )
                    && matches!(source.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
            }
            Self::PageWaitWritersScope { focus, .. } => {
                let original = &focus.waiter.participant;
                source.observation.covers_request()
                    && source.target == original.target
                    && source.partition == original.partition
                    && matches!(source.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
            }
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
            Self::CacheEntryMemoryScope { focus } => {
                focus.is_valid()
                    && focus.context.target == source.target
                    && focus.context.partition == source.partition
                    && snapshot.is_valid()
                    && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::CacheEntryMemory)
                    && ObservationBounds::new(&focus.context.observed_until, &snapshot.observed_from).is_some()
                    && source.is_partition_qualified()
            }
            Self::FocusedPageWaitScope { .. } => {
                snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets)
                    && source.is_partition_qualified()
            }
            Self::FocusedCompilationAdmissionScope { .. } => {
                snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::CompilerAdmission)
                    && source.is_partition_qualified()
            }
            _ => false,
        }
    }

    fn matches_selection_scope(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        request: &CollectionRequest,
    ) -> bool {
        let CollectionSelection::Snapshot {
            dataset,
            source: requested_source,
            focus: requested_focus,
            target: requested_target,
            partition: requested_partition,
        } = &request.selection
        else {
            return false;
        };
        match self {
            Self::FocusedRequestMemoryScope { result } => {
                matches!((dataset,requested_source,requested_focus,requested_target,requested_partition),
                     (SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory),None,Some(SnapshotSelectionFocus::Request(focus)),None,None) if &result.focus == focus.as_ref() && focus.matches_capture_scope(source))
                    && self.snapshot_scope_covers_request(snapshot)
                    && request.subject == CollectionSubject::Database
                    && snapshot.records <= request.budget.max_snapshot_rows
            }
            Self::FocusedPageWaitScope { result } => {
                let (
                    SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets),
                    None,
                    Some(SnapshotSelectionFocus::Wait(focus)),
                    None,
                ) = (dataset, requested_source, requested_focus, requested_target)
                else {
                    return false;
                };
                snapshot.is_valid()
                    && result.is_valid()
                    && &result.focus == focus.as_ref()
                    && focus.is_valid_for(&request.subject)
                    && focus.matches_capture_scope(source)
                    && requested_partition.as_ref().is_none_or(|partition| source.partition == *partition)
                    && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets)
                    && snapshot.records <= request.budget.max_snapshot_rows
                    && snapshot.observed_from == result.observed_from
                    && snapshot.observed_until == result.observed_until
            }
            Self::FocusedCompilationAdmissionScope { result } => {
                let (
                    SnapshotDataset::Mssql(MssqlDataset::CompilerAdmission),
                    None,
                    Some(SnapshotSelectionFocus::Request(focus)),
                    None,
                ) = (dataset, requested_source, requested_focus, requested_target)
                else {
                    return false;
                };
                source.observation.covers_request()
                    && &result.focus == focus.as_ref()
                    && focus.matches_capture_scope(source)
                    && requested_partition.as_ref().is_none_or(|partition| source.partition == *partition)
                    && snapshot.records <= request.budget.max_snapshot_rows
            }
            Self::PageTaskHoldersScope { focus: original, .. } => {
                let (
                    SnapshotDataset::Mssql(MssqlDataset::PageTaskHolders),
                    None,
                    None,
                    Some(EngineFact::Mssql(Self::PageTaskHoldersSelection(focus))),
                    None,
                ) = (dataset, requested_source, requested_focus, requested_target.as_deref(), requested_partition)
                else {
                    return false;
                };
                source.observation.covers_request()
                    && original == focus
                    && request.subject == CollectionSubject::Database
                    && snapshot.records <= request.budget.max_snapshot_rows
            }
            Self::PageWaitWritersScope { focus: original, .. } => {
                let (
                    SnapshotDataset::Mssql(MssqlDataset::PageWaitWriters),
                    None,
                    None,
                    Some(EngineFact::Mssql(Self::PageWaitWritersSelection(focus))),
                    None,
                ) = (dataset, requested_source, requested_focus, requested_target.as_deref(), requested_partition)
                else {
                    return false;
                };
                source.observation.covers_request()
                    && original == focus
                    && request.subject == CollectionSubject::Database
                    && snapshot.records <= request.budget.max_snapshot_rows
            }
            Self::TableMemoryScope { target: original, .. } => {
                let (
                    SnapshotDataset::Mssql(MssqlDataset::TableMemory),
                    None,
                    None,
                    Some(EngineFact::Mssql(Self::TableMemorySelection(target))),
                    None,
                ) = (dataset, requested_source, requested_focus, requested_target.as_deref(), requested_partition)
                else {
                    return false;
                };
                original == target
                    && table_memory_context(source).is_ok()
                    && snapshot.records <= request.budget.max_snapshot_rows
            }
            Self::ColumnstoreRowgroupsScope { target: original, .. } => {
                let (
                    SnapshotDataset::Mssql(MssqlDataset::ColumnstoreRowgroups),
                    None,
                    None,
                    Some(EngineFact::Mssql(Self::ColumnstoreRowgroupsSelection(target))),
                    None,
                ) = (dataset, requested_source, requested_focus, requested_target.as_deref(), requested_partition)
                else {
                    return false;
                };
                original == target
                    && columnstore_rowgroup_context(source).is_ok()
                    && snapshot.records <= request.budget.max_snapshot_rows
            }
            Self::FullTextPopulationsScope { target: original, .. } => {
                let (
                    SnapshotDataset::Mssql(MssqlDataset::FullTextPopulations),
                    None,
                    None,
                    Some(EngineFact::Mssql(Self::FullTextPopulationsSelection(target))),
                    None,
                ) = (dataset, requested_source, requested_focus, requested_target.as_deref(), requested_partition)
                else {
                    return false;
                };
                original == target
                    && full_text_population_context(source).is_ok()
                    && snapshot.records <= request.budget.max_snapshot_rows
            }
            Self::CacheEntryMemoryScope { focus: original } => {
                let (
                    SnapshotDataset::Mssql(MssqlDataset::CacheEntryMemory),
                    None,
                    None,
                    Some(EngineFact::Mssql(Self::CacheEntryMemorySelection(focus))),
                    None,
                ) = (dataset, requested_source, requested_focus, requested_target.as_deref(), requested_partition)
                else {
                    return false;
                };
                focus.is_valid()
                    && original == focus
                    && snapshot.is_valid()
                    && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::CacheEntryMemory)
                    && snapshot.records <= request.budget.max_snapshot_rows
            }
            Self::MssqlAgentJobsScope { metadata } => {
                matches!(
                    (dataset, requested_source, requested_focus, requested_target, requested_partition),
                    (SnapshotDataset::Jobs, None, None, None, None)
                ) && agent_metadata_matches_source(metadata, source, snapshot)
                    && snapshot.records <= request.budget.max_snapshot_rows
            }
            Self::PageWaitTargetsScope { original_activity, .. } => {
                let associated = match (
                    dataset,
                    requested_source,
                    requested_focus,
                    requested_target.as_deref(),
                    requested_partition,
                ) {
                    (
                        SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets),
                        None,
                        None,
                        Some(EngineFact::Mssql(Self::PageWaitTasksSelection { activity, original_context, .. })),
                        None,
                    ) => {
                        request.subject == CollectionSubject::Database
                            && original_activity.as_ref() == Some(activity)
                            && source
                                .snapshot_read_context()
                                .is_ok_and(|current| current.matches_earlier_scope(original_context))
                    }
                    (SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets), None, None, None, None) => {
                        original_activity.is_none()
                    }
                    _ => false,
                };
                associated
                    && source.observation.covers_request()
                    && snapshot.records <= request.budget.max_snapshot_rows
            }
            Self::MssqlPoolCurrentScope { .. }
            | Self::BackupHistoryScope { .. }
            | Self::MssqlReplicationScope { .. }
            | Self::SuspectPagesScope { .. }
            | Self::DatabasePerformanceCountersScope { .. } => {
                requested_source.is_none()
                    && requested_focus.is_none()
                    && requested_target.is_none()
                    && requested_partition.is_none()
                    && source.observation.covers_request()
                    && snapshot.dataset == *dataset
                    && snapshot.records <= request.budget.max_snapshot_rows
            }
            Self::MssqlPoolSettingsScope { .. } => {
                *dataset == SnapshotDataset::Settings
                    && requested_source.as_deref() == Some(MSSQL_POOL_SETTINGS_SOURCE)
                    && requested_focus.is_none()
                    && requested_target.is_none()
                    && requested_partition.is_none()
                    && source.observation.covers_request()
                    && snapshot.records <= request.budget.max_snapshot_rows
            }
            _ => false,
        }
    }

    fn selection_recipe_kind(&self, dataset: SnapshotDataset) -> Option<FocusedRecipeKind> {
        match (dataset, self) {
            (SnapshotDataset::Mssql(MssqlDataset::TableMemory), Self::TableMemorySelection(_)) => {
                Some(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::TableMemory))
            }
            (SnapshotDataset::Mssql(MssqlDataset::ColumnstoreRowgroups), Self::ColumnstoreRowgroupsSelection(_)) => {
                Some(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::ColumnstoreRowgroups))
            }
            (SnapshotDataset::Mssql(MssqlDataset::FullTextPopulations), Self::FullTextPopulationsSelection(_)) => {
                Some(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::FullTextPopulations))
            }
            (SnapshotDataset::Mssql(MssqlDataset::CacheEntryMemory), Self::CacheEntryMemorySelection(_)) => {
                Some(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CacheEntryMemory))
            }
            (SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets), Self::PageWaitTasksSelection { .. }) => {
                Some(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitTasks))
            }
            (SnapshotDataset::Mssql(MssqlDataset::PageWaitWriters), Self::PageWaitWritersSelection(_)) => {
                Some(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitWriters))
            }
            (SnapshotDataset::Mssql(MssqlDataset::PageTaskHolders), Self::PageTaskHoldersSelection(_)) => {
                Some(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageTaskHolders))
            }
            _ => None,
        }
    }

    fn is_valid_snapshot_selection(&self, subject: &CollectionSubject, dataset: SnapshotDataset) -> bool {
        if *subject != CollectionSubject::Database || self.selection_recipe_kind(dataset).is_none() {
            return false;
        }
        match self {
            Self::TableMemorySelection(target) => culprit_mssql::operations::table_memory::is_valid_target(target),
            Self::ColumnstoreRowgroupsSelection(target) => target.is_valid(),
            Self::FullTextPopulationsSelection(target) => target.is_valid(),
            Self::CacheEntryMemorySelection(focus) => focus.is_valid(),
            Self::PageWaitTasksSelection { activity, original_context, original_requests } => {
                activity.is_valid()
                    && ActivityRequestSelector::is_canonical(original_requests)
                    && original_context.has_qualified_local_owner()
                    && original_context.target.database().is_some()
                    && original_context.database_writable.is_some()
            }
            Self::PageWaitWritersSelection(focus) => focus.is_valid(),
            Self::PageTaskHoldersSelection(focus) => focus.is_valid(),
            _ => false,
        }
    }

    fn selection_activity_focus(&self) -> Option<&ActivityRequestFocus> {
        match self {
            Self::PageWaitWritersSelection(focus) => Some(&focus.waiter.participant),
            Self::PageTaskHoldersSelection(focus) => Some(&focus.participant),
            _ => None,
        }
    }

    fn selection_requires_authenticated_parent(&self) -> bool {
        matches!(
            self,
            Self::PageWaitTasksSelection { .. } | Self::PageWaitWritersSelection(_) | Self::PageTaskHoldersSelection(_)
        )
    }

    fn selection_diagnostic_focus(&self, dataset: SnapshotDataset) -> Option<DiagnosticFocus> {
        match (dataset, self) {
            (SnapshotDataset::Mssql(MssqlDataset::PageWaitWriters), Self::PageWaitWritersSelection(focus)) => {
                Some(DiagnosticFocus::Mssql(MssqlDiagnosticFocus::PageWaitWriters { focus: focus.clone() }))
            }
            (SnapshotDataset::Mssql(MssqlDataset::PageTaskHolders), Self::PageTaskHoldersSelection(focus)) => {
                Some(DiagnosticFocus::Mssql(MssqlDiagnosticFocus::PageTaskHolders { focus: focus.clone() }))
            }
            _ => None,
        }
    }

    fn is_recorded_execution_selection(&self, _dataset: SnapshotDataset) -> bool {
        false
    }

    fn matches_recorded_execution_scope(&self, _dataset: SnapshotDataset, _scope: &DiagnosticScope) -> bool {
        false
    }

    fn accepts_retained_operational_row(&self, snapshot: &StateSnapshotDescription, row: &crate::Observation) -> bool {
        match self {
            Self::MssqlPoolCurrentScope { authority } if authority.native.is_some() => {
                pool_accepts_operational(authority, snapshot, row)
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
                    Ok(Some(pool_accepts_operational(authority, snapshot, row)))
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
            (SnapshotDataset::Mssql(MssqlDataset::CurrentRequestMemory), Self::ExecutionGrant(grant)) => {
                crate::telemetry::request_memory_acquisition_context(source).is_ok_and(|context| context == *execution)
                    && grant.fits_context(execution)
                    && crate::telemetry::request_grant_fits_source(grant, source)
                    && ObservationBounds::new(&execution.observed_from, &execution.observed_until)
                        .is_some_and(|bounds| bounds.contains(&grant.observed_at))
                    && source.target.database().is_some_and(|database| grant.fits_database_capture(&database.database))
            }
            (SnapshotDataset::ReadableSecondaryRecovery, Self::ReadableSecondaryRecovery(point)) => {
                point.fits_source(source)
            }
            (SnapshotDataset::Mssql(MssqlDataset::WorkerStarvation), Self::MssqlWorkerStarvation(point)) => {
                crate::telemetry::worker_point_fits_source(point, source)
            }
            (
                SnapshotDataset::Mssql(MssqlDataset::CurrentExecutionProfile),
                Self::MssqlCurrentExecutionProfile(point),
            ) => crate::telemetry::execution_profile_fits_source(point, source),
            _ => false,
        }
    }

    fn is_change_capture_sample(&self) -> bool {
        matches!(self, Self::MssqlCdc(_) | Self::MssqlChangeFeed(_))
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
            Self::ReadableSecondaryRecovery(point) => point.fits_source(source),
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

    fn fits_readable_secondary_recovery_request(
        &self,
        request: &ActivityRequestFocus,
        source: &CollectionDescription,
    ) -> bool {
        match self {
            Self::ReadableSecondaryRecovery(point) => point.focus.as_ref() == request && point.fits_source(source),
            _ => false,
        }
    }

    fn matches_readable_secondary_recovery_answer(&self, answer: &ReadableSecondaryRecoveryAnswer) -> bool {
        match self {
            Self::ReadableSecondaryRecovery(point) => point.matches_answer(answer),
            _ => false,
        }
    }
}

pub fn table_memory_selection(target: impl Into<Box<MssqlObjectIdentity>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Mssql(MssqlDataset::TableMemory),
        MssqlFact::TableMemorySelection(target.into()),
    )
}

pub fn columnstore_rowgroups_selection(target: impl Into<Box<MssqlColumnstoreTarget>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Mssql(MssqlDataset::ColumnstoreRowgroups),
        MssqlFact::ColumnstoreRowgroupsSelection(target.into()),
    )
}

pub fn full_text_populations_selection(target: impl Into<Box<MssqlFullTextPopulationTarget>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Mssql(MssqlDataset::FullTextPopulations),
        MssqlFact::FullTextPopulationsSelection(target.into()),
    )
}

pub fn cache_entry_memory_selection(focus: impl Into<Box<CacheEntryMemoryFocus>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Mssql(MssqlDataset::CacheEntryMemory),
        MssqlFact::CacheEntryMemorySelection(focus.into()),
    )
}

pub fn page_wait_tasks_selection(
    activity: DiagnosticCaptureRef,
    original_context: impl Into<Box<NativeReadContext>>,
    original_requests: Vec<ActivityRequestSelector>,
) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets),
        MssqlFact::PageWaitTasksSelection { activity, original_context: original_context.into(), original_requests },
    )
}

pub fn page_wait_writers_selection(focus: impl Into<Box<PageWaitWriterFocus>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Mssql(MssqlDataset::PageWaitWriters),
        MssqlFact::PageWaitWritersSelection(focus.into()),
    )
}

pub fn page_task_holders_selection(focus: impl Into<Box<PageTaskHolderFocus>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Mssql(MssqlDataset::PageTaskHolders),
        MssqlFact::PageTaskHoldersSelection(focus.into()),
    )
}

pub fn resource_pool_settings_selection() -> CollectionSelection {
    CollectionSelection::source_snapshot(SnapshotDataset::Settings, MSSQL_POOL_SETTINGS_SOURCE)
}

pub const fn resource_pool_settings_selector() -> RecipeSelector {
    RecipeSelector::source(TelemetryCollection::Snapshot(SnapshotDataset::Settings), MSSQL_POOL_SETTINGS_SOURCE)
}
