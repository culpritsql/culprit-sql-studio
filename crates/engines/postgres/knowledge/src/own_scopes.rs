//! What a saved capture of PostgreSQL recorded about its read. Only a read of TimescaleDB's jobs does so in a snapshot.

use crate::{
    facts::PostgresFact, family::activity_point::BackendSample, timescale::jobs::evidence::TimescaleJobsMetadata,
};
use culprit_model::Result;
use culprit_protocol::{
    ActivitySnapshotDescription, CollectionSubject, DatasetFields, StateSnapshotDescription, TelemetryCollection,
    activity::{
        ActivityBlockingFocusResult, ActivityFocusSource, ActivityLock, ActivityRequestFocus, RequestPoint,
        RequestSession,
    },
    collection_selection::Selected,
    own_rows::Lends,
    scheduler::SchedulerOriginal,
    source_observation::{
        ActivityScope, CollectionSource, PublishedScope, ScopeProof, ScopedRead, SnapshotProof, published,
    },
};
use serde::Serialize;
use serde_json::Value;

type Snapshot<D> = StateSnapshotDescription<DatasetFields<D>>;

impl<Row, Focused, Activity, Focus, Counters, Replica> PostgresFact<Row, Focused, Activity, Focus, Counters, Replica> {
    fn jobs_scope(&self) -> Option<&TimescaleJobsMetadata> {
        if let Self::TimescaleJobsScope { metadata } = self { Some(metadata) } else { None }
    }
}

impl<D: Copy, Row, Focused, Activity, Focus, Counters, Replica> SnapshotProof<DatasetFields<D>>
    for PostgresFact<Row, Focused, Activity, Focus, Counters, Replica>
{
    fn scope_database_writable(&self) -> Option<bool> {
        self.jobs_scope()?.database_writable
    }

    fn investigation_database_writable(&self, _: bool) -> Option<Option<bool>> {
        None
    }

    fn snapshot_collection(&self, snapshot: &Snapshot<D>) -> TelemetryCollection<DatasetFields<D>> {
        TelemetryCollection::Snapshot(self.jobs_scope().map_or(snapshot.dataset, |_| DatasetFields::Jobs))
    }

    fn scope_focus_key(&self) -> Result<Option<String>> {
        Ok(None)
    }

    fn snapshot_scope_covers_request(&self, snapshot: &Snapshot<D>) -> bool {
        snapshot.is_valid()
            && matches!(snapshot.dataset, DatasetFields::Jobs)
            && self.jobs_scope().is_some_and(|metadata| {
                metadata.matches_population(&snapshot.observed_from, snapshot.records, &snapshot.sources)
            })
    }
}

impl<D, Source, Row, Focused, Activity, Focus, Counters, Replica> ScopeProof<DatasetFields<D>, Source, Activity>
    for PostgresFact<Row, Focused, Activity, Focus, Counters, Replica>
where
    Source: CollectionSource,
{
    fn scope_partition_is_consistent(&self, source: &Source, snapshot: &Snapshot<D>) -> bool {
        self.jobs_scope()
            .zip(SchedulerOriginal::of(source, snapshot))
            .and_then(|(jobs, read)| jobs.original(read))
            .is_some()
    }

    fn matches_selection_scope(
        &self,
        source: &Source,
        snapshot: &Snapshot<D>,
        _: &CollectionSubject,
        selected: Selected<'_, Activity, Self>,
    ) -> bool {
        matches!(selected, Selected::Everything) && self.scope_partition_is_consistent(source, snapshot)
    }

    fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus<Activity>> {
        None
    }
}

/// What is known about a session that others wait for says how far its maintenance job was.
impl<N, L, Row, Focused, Focus, Counters, Replica> ActivityScope<ActivityBlockingFocusResult<RequestPoint<N, L>>>
    for PostgresFact<Row, Focused, RequestPoint<N, L>, Focus, Counters, Replica>
where
    N: RequestSession + Lends<BackendSample>,
    L: ActivityLock,
{
    type Row = RequestPoint<N, L>;

    fn accepts_activity_row(&self, _: &Self::Row) -> bool {
        false
    }

    fn is_valid_activity_source_read_header(&self, _: &ActivitySnapshotDescription) -> bool {
        false
    }

    fn accepts_activity_source(&self, _: &impl ActivityFocusSource, _: &ActivitySnapshotDescription) -> bool {
        false
    }

    fn is_valid_focused_blocking_scope(
        &self,
        snapshot: &ActivitySnapshotDescription,
        result: &ActivityBlockingFocusResult<Self::Row>,
    ) -> bool {
        let Self::BlockingMaintenanceProgress(point) = self else { return false };
        let original = &result.focus.original;
        let backend: Option<&BackendSample> =
            original.session_context.as_ref().and_then(|context| context.native.as_deref()?.lend());
        result.focus.statement_identity.as_ref().is_some_and(|statement| {
            point.matches_focused_blocking_waiter(
                &snapshot.at,
                &snapshot.observed_until,
                result.binding,
                result.membership,
                result.request_end,
                &result.focus.target.engine(),
                &original.key,
                statement,
                backend.and_then(BackendSample::client_database_oid),
            )
        })
    }
}

impl<D: Serialize, N: RequestSession, L: ActivityLock, Row, Focused, Focus, Counters, Replica>
    PublishedScope<D, ActivityBlockingFocusResult<RequestPoint<N, L>>>
    for PostgresFact<Row, Focused, RequestPoint<N, L>, Focus, Counters, Replica>
where
    RequestPoint<N, L>: Serialize,
{
    fn published_scope(
        &self,
        read: ScopedRead<'_, D, ActivityBlockingFocusResult<RequestPoint<N, L>>>,
    ) -> Result<Option<Value>> {
        match (self, read) {
            (_, ScopedRead::Snapshot(snapshot)) => self.published_snapshot(snapshot).map(published).transpose(),
            // The readers learn about the request only. How far its maintenance job was stays private.
            (Self::BlockingMaintenanceProgress(_), ScopedRead::Blocking { snapshot, result }) => {
                published(result.published_context(snapshot)?).map(Some)
            }
            (_, ScopedRead::Blocking { .. } | ScopedRead::Activity { .. } | ScopedRead::History(_)) => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests;
