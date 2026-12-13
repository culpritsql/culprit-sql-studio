//! Match a validated snapshot request to its admitted native scope.
//! Exact receipt matching is separate from row coverage and source ownership.
use crate::{dataset::MssqlDataset, facts::MssqlFact, resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE};
use culprit_model::{
    ObservationBounds,
    coverage::{SourceState, StateSourceCoverage},
};
use culprit_protocol::{
    CollectionSubject, DatasetFields, NativeRecordIdentity, SourcePartition, StateSnapshotDescription,
    activity::{ActivityFocusSource, ActivityLock, RequestPoint, RequestSession, SnapshotSelectionFocus},
};

impl<N: RequestSession, L: ActivityLock, Managed, Pool, CachedRuntime, Operational, Row, History, Session>
    MssqlFact<RequestPoint<N, L>, Managed, Pool, CachedRuntime, Operational, Row, History, Session>
{
    /// This is part of partition validation. It must not re-enter the enclosing source validator.
    pub fn focused_partition_is_consistent<D: From<MssqlDataset> + PartialEq>(
        &self,
        source: &impl ActivityFocusSource,
        snapshot: &StateSnapshotDescription<DatasetFields<D>>,
    ) -> bool {
        let (target, partition) = source.target_partition();
        let qualified = || partition.is_qualified_for(target);
        let local = || matches!(partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) });
        match self {
            Self::FocusedRequestMemoryScope { result } => {
                target.database().is_some()
                    && qualified()
                    && result.focus.matches_target_partition(source)
                    && self.snapshot_scope_covers_request(snapshot)
            }
            Self::PageWaitTargetsScope { database_writable, original_activity } => {
                self.snapshot_scope_covers_request(snapshot)
                    && (target.database().is_some() || (database_writable.is_none() && original_activity.is_none()))
                    && (qualified() || snapshot.sources.iter().all(incomplete))
            }
            Self::PageTaskHoldersScope { focus, .. } => {
                self.snapshot_scope_covers_request(snapshot)
                    && *target == focus.participant.target
                    && *partition == focus.participant.partition
                    && local()
                    && matches!(
                        (&focus.page.native_key, snapshot.sources.as_slice()),
                        (NativeRecordIdentity::Operational { source, .. }, [coverage]) if coverage.source == *source
                    )
            }
            Self::PageWaitWritersScope { focus, .. } => {
                let original = &focus.waiter.participant;
                self.snapshot_scope_covers_request(snapshot)
                    && *target == original.target
                    && *partition == original.partition
                    && local()
            }
            Self::CacheEntryMemoryScope { focus } => {
                self.snapshot_scope_covers_request(snapshot)
                    && *target == focus.context.target
                    && *partition == focus.context.partition
                    && ObservationBounds::new(&focus.context.observed_until, &snapshot.observed_from).is_some()
                    && qualified()
            }
            Self::FocusedPageWaitScope { .. } => self.snapshot_scope_covers_request(snapshot) && qualified(),
            Self::FocusedCompilationAdmissionScope { .. } => {
                self.snapshot_dataset().as_ref() == Some(&snapshot.dataset) && qualified()
            }
            _ => false,
        }
    }

    /// The caller has already checked the capture partition. Match the original participant
    /// without running the native source validator a second time.
    pub fn matches_focused_selection(
        &self,
        source: &impl ActivityFocusSource,
        subject: &CollectionSubject,
        focus: &SnapshotSelectionFocus<RequestPoint<N, L>>,
        partition: Option<&SourcePartition>,
    ) -> bool
    where
        RequestPoint<N, L>: PartialEq,
    {
        if partition.is_some_and(|expected| source.target_partition().1 != expected) {
            return false;
        }
        match (self, focus) {
            (Self::FocusedRequestMemoryScope { result }, SnapshotSelectionFocus::Request(original)) => {
                partition.is_none()
                    && *subject == CollectionSubject::Database
                    && &result.focus == original.as_ref()
                    && original.matches_target_partition(source)
            }
            (Self::FocusedPageWaitScope { result }, SnapshotSelectionFocus::Wait(original)) => {
                &result.focus == original.as_ref()
                    && original.is_valid_for(subject)
                    && original.participant().matches_target_partition(source)
            }
            (Self::FocusedCompilationAdmissionScope { result }, SnapshotSelectionFocus::Request(original)) => {
                &result.focus == original.as_ref() && original.matches_target_partition(source)
            }
            _ => false,
        }
    }

    pub fn matches_target_selection<D>(
        &self,
        source: &impl ActivityFocusSource,
        snapshot: &StateSnapshotDescription<D>,
        subject: &CollectionSubject,
        selected: &Self,
    ) -> bool
    where
        RequestPoint<N, L>: PartialEq,
    {
        if *subject != CollectionSubject::Database {
            return false;
        }
        match (self, selected) {
            (Self::PageTaskHoldersScope { focus, .. }, Self::PageTaskHoldersSelection(selected)) => focus == selected,
            (Self::PageWaitWritersScope { focus, .. }, Self::PageWaitWritersSelection(selected)) => focus == selected,
            (Self::TableMemoryScope { target, .. }, Self::TableMemorySelection(selected)) => target == selected,
            (Self::ColumnstoreRowgroupsScope { target, .. }, Self::ColumnstoreRowgroupsSelection(selected)) => {
                target == selected
            }
            (Self::FullTextPopulationsScope { target, .. }, Self::FullTextPopulationsSelection(selected)) => {
                target == selected
            }
            (Self::CacheEntryMemoryScope { focus }, Self::CacheEntryMemorySelection(selected)) => focus == selected,
            (
                Self::PageWaitTargetsScope { original_activity, database_writable },
                Self::PageWaitTasksSelection { activity, original_context, .. },
            ) => {
                let (target, partition) = source.target_partition();
                original_activity.as_ref() == Some(activity)
                    && snapshot
                        .read_context(target, partition, *database_writable)
                        .matches_earlier_scope(original_context)
            }
            _ => false,
        }
    }

    pub fn matches_source_selection(&self, selected: Option<&str>) -> bool {
        match self {
            Self::MssqlPoolSettingsScope { .. } => selected == Some(MSSQL_POOL_SETTINGS_SOURCE),
            Self::MssqlAgentJobsScope { .. }
            | Self::PageWaitTargetsScope { original_activity: None, .. }
            | Self::MssqlPoolCurrentScope { .. }
            | Self::BackupHistoryScope { .. }
            | Self::MssqlReplicationScope { .. }
            | Self::SuspectPagesScope { .. }
            | Self::DatabasePerformanceCountersScope { .. } => selected.is_none(),
            _ => false,
        }
    }
}

fn incomplete(coverage: &StateSourceCoverage) -> bool {
    !coverage.complete_scope
        && matches!(coverage.state, SourceState::Partial | SourceState::Unavailable | SourceState::NotApplicable)
}
