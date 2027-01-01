//! What a saved capture of SQL Server recorded about its read, and which request it answers.

use crate::{
    dataset::MssqlDataset,
    facts::MssqlFact,
    reads::scopes_of_reads,
    resources::history::scope::ScopedHistory,
    suspect_pages::{READ, selected_description},
};
use culprit_model::Result;
use culprit_protocol::{
    CollectionSubject, DatasetFields, SampleHistoryHeader, StateSnapshotDescription, TelemetryCollection,
    activity::{ActivityFocusSource, ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    collection_selection::Selected,
    own_rows::RowSource,
    scheduler::SchedulerOriginal,
    source_observation::{PublishedScope, SampleProof, SampleScope, ScopeProof, ScopedRead, SnapshotProof, published},
};
use serde::Serialize;
use serde_json::Value;

type Fact<Session, Lock, Source, Row> = MssqlFact<RequestPoint<Session, Lock>, Source, Row>;
type Snapshot<D> = StateSnapshotDescription<DatasetFields<D>>;

impl<D, Session, Lock, Source, Row> SnapshotProof<DatasetFields<D>> for Fact<Session, Lock, Source, Row>
where
    D: From<MssqlDataset> + Copy + PartialEq,
    Session: RequestSession,
    Lock: ActivityLock,
    RequestPoint<Session, Lock>: Serialize,
{
    fn scope_database_writable(&self) -> Option<bool> {
        self.scope_database_writable()
    }

    fn investigation_database_writable(&self, is_shared_target: bool) -> Option<Option<bool>> {
        self.investigation_database_writable(is_shared_target)
    }

    fn snapshot_collection(&self, snapshot: &Snapshot<D>) -> TelemetryCollection<DatasetFields<D>> {
        TelemetryCollection::Snapshot(self.snapshot_dataset().unwrap_or(snapshot.dataset))
    }

    fn scope_focus_key(&self) -> Result<Option<String>> {
        self.scope_focus_key()
    }

    fn snapshot_scope_covers_request(&self, snapshot: &Snapshot<D>) -> bool {
        self.snapshot_scope_covers_request(snapshot)
    }
}

impl<Session: RequestSession, Lock: ActivityLock, Source, Row> SampleScope for Fact<Session, Lock, Source, Row> {
    fn sample_proof(&self, header: &SampleHistoryHeader) -> Option<&dyn SampleProof> {
        Some(match self.scoped_history(header)? {
            ScopedHistory::Readable(history) => history,
            ScopedHistory::Managed(history) => history,
        })
    }
}

impl<D, Session, Lock, Source, Row> ScopeProof<DatasetFields<D>, Source, RequestPoint<Session, Lock>>
    for Fact<Session, Lock, Source, Row>
where
    D: From<MssqlDataset> + Copy + PartialEq,
    Session: RequestSession,
    Lock: ActivityLock,
    RequestPoint<Session, Lock>: PartialEq,
    Source: RowSource<Row> + ActivityFocusSource,
{
    fn scope_partition_is_consistent(&self, source: &Source, snapshot: &Snapshot<D>) -> bool {
        let (target, partition) = source.target_partition();
        match self {
            Self::MssqlPoolCurrentScope { authority } => authority.fits_capture(source, snapshot),
            Self::SuspectPagesScope { native_database, database_writable } => {
                selected_description(source, snapshot, native_database, *database_writable)
                    .and_then(|read| (READ.selected.context)(&read))
                    .is_ok()
            }
            Self::DatabasePerformanceCountersScope { .. } => self.database_counter_read(snapshot, source).is_ok(),
            Self::BackupHistoryScope { .. } | scopes_of_reads!() => self.selected_read(snapshot, source).is_ok(),
            Self::MssqlAgentJobsScope { metadata } => {
                SchedulerOriginal::of(source, snapshot).and_then(|read| metadata.original(read)).is_some()
            }
            Self::MssqlPoolSettingsScope { membership } => {
                // A readable copy can hide when it started. Its settings are then those of their own time.
                let is_whole = snapshot.sources.iter().any(|source| source.complete_scope);
                let is_known = partition.is_qualified_for(target)
                    || !is_whole && crate::replica::is_database_copy(target, partition);
                membership.fits_capture(source, snapshot) && is_known
            }
            Self::MssqlReplicationScope { scope, database_writable } => {
                scope.fits_capture(source, snapshot, *database_writable)
            }
            _ => self.focused_partition_is_consistent(source, snapshot),
        }
    }

    fn matches_selection_scope(
        &self,
        source: &Source,
        snapshot: &Snapshot<D>,
        subject: &CollectionSubject,
        selected: Selected<'_, RequestPoint<Session, Lock>, Self>,
    ) -> bool {
        self.snapshot_scope_covers_request(snapshot)
            && match selected {
                Selected::Everything => self.matches_source_selection(None),
                Selected::Source(source) => self.matches_source_selection(Some(source)),
                Selected::Focused { focus, partition } => {
                    self.matches_focused_selection(source, subject, focus, partition)
                }
                Selected::Target(target) => self.matches_target_selection(source, snapshot, subject, target),
            }
    }

    fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus<RequestPoint<Session, Lock>>> {
        self.scope_activity_focus()
    }
}

impl<D, Blocking, Session, Lock, Source, Row> PublishedScope<D, Blocking> for Fact<Session, Lock, Source, Row>
where
    D: Serialize,
    Session: RequestSession,
    Lock: ActivityLock,
    RequestPoint<Session, Lock>: Serialize,
{
    fn published_scope(&self, read: ScopedRead<'_, D, Blocking>) -> Result<Option<Value>> {
        match read {
            ScopedRead::Snapshot(snapshot) => self.published_snapshot(snapshot)?.map(published).transpose(),
            ScopedRead::History(header) => self.published_history(header).map(published).transpose(),
            ScopedRead::Blocking { .. } | ScopedRead::Activity { .. } => Ok(None),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
