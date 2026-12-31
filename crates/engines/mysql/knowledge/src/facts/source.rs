//! The same native membership rules apply to the live selection and its reopened rows.
use super::MysqlFact;
use crate::{
    capture_dataset::MysqlCaptureDataset,
    replication_trends::{RecordedReplicationMember, ReplicationCaptureScope},
    resource_discovery::InstanceRead,
};
use culprit_model::Result;
use culprit_protocol::{
    ActivitySnapshotDescription, CollectionSubject, DatasetFields, NativeReadContext, ObservedSample,
    StateSnapshotDescription, TelemetryCollection,
    activity::{
        ActivityBlockingFocusResult, ActivityFocusSource, ActivityLock, ActivityRequestFocus, RequestPoint,
        RequestSession,
    },
    collection_selection::Selected,
    source_observation::{
        ActivityScope, CollectionSource, PublishedScope, ScopeProof, ScopedRead, SnapshotProof, published,
    },
};
use serde::Serialize;
use serde_json::Value;

type Snapshot<D> = StateSnapshotDescription<DatasetFields<D>>;

impl<D: From<MysqlCaptureDataset> + Copy + PartialEq, Row, Read, Focus> SnapshotProof<DatasetFields<D>>
    for MysqlFact<Row, Read, Focus>
{
    fn scope_database_writable(&self) -> Option<bool> {
        match self {
            Self::MysqlEventsScope { metadata } => Some(metadata.database_writable),
            _ => None,
        }
    }

    fn investigation_database_writable(&self, _: bool) -> Option<Option<bool>> {
        None
    }

    fn snapshot_collection(&self, snapshot: &Snapshot<D>) -> TelemetryCollection<DatasetFields<D>> {
        TelemetryCollection::Snapshot(match self {
            Self::MysqlEventsScope { .. } => DatasetFields::Jobs,
            Self::GroupReplicationScope { .. } => InstanceRead::GroupReplication.dataset(),
            Self::GaleraScope { .. } => InstanceRead::Galera.dataset(),
            _ => snapshot.dataset,
        })
    }

    fn scope_focus_key(&self) -> Result<Option<String>> {
        Ok(None)
    }

    fn snapshot_scope_covers_request(&self, snapshot: &Snapshot<D>) -> bool {
        match self {
            Self::MysqlEventsScope { metadata } => metadata.matches_snapshot(snapshot),
            _ => self.replication_scope(snapshot).is_some_and(|scope| scope.covers_snapshot(snapshot)),
        }
    }
}

impl<D, Source, Row, Read, Request> ScopeProof<DatasetFields<D>, Source, Request>
    for MysqlFact<Row, Read, ActivityBlockingFocusResult<Request>>
where
    D: From<MysqlCaptureDataset> + PartialEq,
    Source: CollectionSource,
{
    fn scope_partition_is_consistent(&self, source: &Source, snapshot: &Snapshot<D>) -> bool {
        match self {
            Self::MysqlEventsScope { metadata } => metadata.source_context(source, snapshot).is_some(),
            _ => self.replication_capture(source, snapshot).is_some(),
        }
    }

    fn matches_selection_scope(
        &self,
        source: &Source,
        snapshot: &Snapshot<D>,
        _: &CollectionSubject,
        selected: Selected<'_, Request, Self>,
    ) -> bool {
        matches!(selected, Selected::Everything) && self.scope_partition_is_consistent(source, snapshot)
    }

    fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus<Request>> {
        self.metadata_lock_context().map(|context| &context.request.focus)
    }
}

/// Only a read of everybody who waits for the same metadata lock records whom it asked about.
impl<N: RequestSession, L: ActivityLock, Row, Read> ActivityScope<ActivityBlockingFocusResult<RequestPoint<N, L>>>
    for MysqlFact<Row, Read, ActivityBlockingFocusResult<RequestPoint<N, L>>>
{
    type Row = RequestPoint<N, L>;

    fn accepts_activity_row(&self, row: &Self::Row) -> bool {
        self.metadata_lock_context().is_some_and(|context| context.accepts_row(row))
    }

    fn is_valid_activity_source_read_header(&self, snapshot: &ActivitySnapshotDescription) -> bool {
        self.metadata_lock_context().is_some_and(|context| context.is_valid_header(snapshot))
    }

    fn accepts_activity_source(
        &self,
        source: &impl ActivityFocusSource,
        snapshot: &ActivitySnapshotDescription,
    ) -> bool {
        self.metadata_lock_context().is_some_and(|context| context.is_valid_source(source, snapshot))
    }

    fn is_valid_focused_blocking_scope(
        &self,
        _: &ActivitySnapshotDescription,
        _: &ActivityBlockingFocusResult<Self::Row>,
    ) -> bool {
        false
    }
}

impl<Row, Read, Focus> MysqlFact<Row, Read, Focus> {
    fn replication_scope<'a, D>(&'a self, snapshot: &'a Snapshot<D>) -> Option<ReplicationCaptureScope<'a>> {
        Some(match self {
            Self::GroupReplicationScope { metadata } => ReplicationCaptureScope::Group(metadata, &snapshot.sources),
            Self::GaleraScope { metadata } => ReplicationCaptureScope::Galera(metadata, snapshot.sources.first()?),
            _ => return None,
        })
    }

    pub fn replication_capture<'a, D: From<MysqlCaptureDataset> + PartialEq>(
        &'a self,
        source: &impl CollectionSource,
        snapshot: &'a Snapshot<D>,
    ) -> Option<(ReplicationCaptureScope<'a>, NativeReadContext)> {
        let scope = self.replication_scope(snapshot)?;
        let (target, partition) = source.target_partition();
        let context = scope.bind(target, partition, source.source_name(), source.continuity(), snapshot)?;
        Some((scope, context))
    }

    /// What a row of the capture with this scope says about the member that it's about.
    pub fn recorded_member<'row, D: From<MysqlCaptureDataset> + PartialEq>(
        &self,
        source: &impl CollectionSource,
        snapshot: &Snapshot<D>,
        sample: ObservedSample<'_>,
        row: &'row Self,
    ) -> Option<RecordedReplicationMember<'row>> {
        let (scope, context) = self.replication_capture(source, snapshot)?;
        match row {
            Self::MysqlGroupReplication(point) => scope.group(&context, point, sample.source, sample.key),
            Self::MariadbGalera(point) => scope.galera(&context, point, sample.source, sample.key),
            _ => None,
        }
    }

    /// A named native scope must refuse a different row, even when both scans had the same population.
    pub fn accepts_scoped_sample<D: From<MysqlCaptureDataset> + PartialEq>(
        &self,
        source: &impl CollectionSource,
        snapshot: &Snapshot<D>,
        row: Option<&Self>,
    ) -> bool {
        match self {
            Self::MysqlEventsScope { metadata } => {
                let Some(Self::MysqlScheduledEvent(event)) = row else { return false };
                metadata.source_context(source, snapshot).is_some_and(|context| metadata.admits_event(&context, event))
            }
            Self::GroupReplicationScope { .. } | Self::GaleraScope { .. } => {
                self.replication_capture(source, snapshot).is_some_and(|(scope, context)| match row {
                    Some(Self::MysqlGroupReplication(point)) => scope.accepts_group_point(&context, point),
                    Some(Self::MariadbGalera(point)) => scope.accepts_galera_point(&context, point),
                    _ => false,
                })
            }
            // Its rows are requests and locks, which have a stream of their own.
            Self::MetadataLockContextScope(_) => false,
            // It says what a read was asked. Its row is judged as the answer to that.
            Self::SourceQuestion(_) => false,
            // Rows and parts of a scan, which no read records about itself. A new scope doesn't compile without a rule.
            Self::ClusterHealth(_)
            | Self::SessionMemorySnapshot(_)
            | Self::GroupReplication(_)
            | Self::Galera(_)
            | Self::ScheduledEvents { .. }
            | Self::ErrorLog(_)
            | Self::MysqlErrorLog(_)
            | Self::MysqlScheduledEvent(_)
            | Self::MysqlGroupReplication(_)
            | Self::MariadbGalera(_)
            | Self::GroupMemberLog(_)
            | Self::ReplicaWriters(_)
            | Self::ConflictLosers(_)
            | Self::ThreadGroupSession(_)
            | Self::SessionMemory(_)
            | Self::CurrentRequestWork(_) => false,
        }
    }
}

impl<D: Serialize, N: RequestSession, L: ActivityLock, Row, Read>
    PublishedScope<D, ActivityBlockingFocusResult<RequestPoint<N, L>>>
    for MysqlFact<Row, Read, ActivityBlockingFocusResult<RequestPoint<N, L>>>
{
    fn published_scope(
        &self,
        read: ScopedRead<'_, D, ActivityBlockingFocusResult<RequestPoint<N, L>>>,
    ) -> Result<Option<Value>> {
        match read {
            ScopedRead::Snapshot(snapshot) => self.published_snapshot(snapshot).map(published).transpose(),
            ScopedRead::Activity { snapshot, keys } => {
                let Some(context) = self.metadata_lock_context() else { return Ok(None) };
                published(context.published_context(snapshot, keys)?).map(Some)
            }
            ScopedRead::Blocking { .. } | ScopedRead::History(_) => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests;
