//! What a saved capture of ClickHouse recorded about its read, and what a request selects: always one investigation.

use crate::evidence::{ClickHouseInvestigation, ClickhouseFact};
use culprit_model::Result;
use culprit_protocol::{
    CollectionSubject, DatasetFields, StateSnapshotDescription, TelemetryCollection,
    activity::ActivityRequestFocus,
    collection_selection::{Selected, SelectionTarget},
    source_observation::{CollectionSource, PublishedScope, ScopeProof, ScopedRead, SnapshotProof, published},
};
use serde::Serialize;
use serde_json::Value;

type Snapshot<D> = StateSnapshotDescription<DatasetFields<D>>;

impl<D: Copy> SnapshotProof<DatasetFields<D>> for ClickhouseFact {
    fn scope_database_writable(&self) -> Option<bool> {
        None
    }

    fn investigation_database_writable(&self, _: bool) -> Option<Option<bool>> {
        None
    }

    fn snapshot_collection(&self, snapshot: &Snapshot<D>) -> TelemetryCollection<DatasetFields<D>> {
        TelemetryCollection::Snapshot(self.investigation().map_or(snapshot.dataset, |_| DatasetFields::Operational))
    }

    fn scope_focus_key(&self) -> Result<Option<String>> {
        self.investigation_key()
    }

    fn snapshot_scope_covers_request(&self, snapshot: &Snapshot<D>) -> bool {
        matches!(snapshot.dataset, DatasetFields::Operational)
            && snapshot.is_valid()
            && self.investigation().is_some_and(ClickHouseInvestigation::is_valid)
    }
}

impl<D: Copy, Source: CollectionSource, Request> ScopeProof<DatasetFields<D>, Source, Request> for ClickhouseFact {
    fn scope_partition_is_consistent(&self, source: &Source, snapshot: &Snapshot<D>) -> bool {
        let (target, partition) = source.target_partition();
        matches!(snapshot.dataset, DatasetFields::Operational)
            && self.investigation().is_some_and(|focus| focus.matches_capture(source.source_name(), target, partition))
    }

    fn matches_selection_scope(
        &self,
        source: &Source,
        snapshot: &Snapshot<D>,
        _: &CollectionSubject,
        selected: Selected<'_, Request, Self>,
    ) -> bool {
        matches!(selected, Selected::Target(requested) if requested.investigation() == self.investigation())
            && ScopeProof::<_, _, Request>::scope_partition_is_consistent(self, source, snapshot)
            && self.snapshot_scope_covers_request(snapshot)
    }

    fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus<Request>> {
        None
    }
}

/// ClickHouse's one recipe for a selected target: it reads what one recorded request did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordedExecutionRecipe;

impl<D, Request> SelectionTarget<D, Request> for ClickhouseFact {
    type Recipe = RecordedExecutionRecipe;

    fn selection_recipe_kind(&self, dataset: DatasetFields<D>) -> Option<RecordedExecutionRecipe> {
        (matches!(dataset, DatasetFields::Operational) && self.investigation().is_some())
            .then_some(RecordedExecutionRecipe)
    }

    fn is_valid_snapshot_selection(&self, subject: &CollectionSubject, dataset: DatasetFields<D>) -> bool {
        matches!((subject, dataset), (CollectionSubject::Database, DatasetFields::Operational))
            && self.investigation().is_some_and(ClickHouseInvestigation::is_valid)
    }

    fn selection_activity_focus(&self) -> Option<&ActivityRequestFocus<Request>> {
        None
    }

    fn selection_requires_authenticated_parent(&self) -> bool {
        false
    }
}

impl<D: Serialize, Blocking> PublishedScope<D, Blocking> for ClickhouseFact {
    fn published_scope(&self, read: ScopedRead<'_, D, Blocking>) -> Result<Option<Value>> {
        match read {
            ScopedRead::Snapshot(snapshot) => self.published_investigation(snapshot)?.map(published).transpose(),
            ScopedRead::History(_) | ScopedRead::Blocking { .. } | ScopedRead::Activity { .. } => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests;
