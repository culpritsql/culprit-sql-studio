//! Select the native proof carried by a recorded scope. Shared framing lives in Protocol.
use super::{EngineFact, ask};
use crate::telemetry::{
    ActivityBlockingFocusResult, ActivityObservation, ActivityRequestFocus, CollectionDescription, FocusedRecipeKind,
    NativeDataset, SnapshotDataset, SourceReadQuestion, StateSnapshotDescription, TelemetryCollection,
};
use culprit_protocol::collection_selection::{Selected, SelectionTarget};
use culprit_protocol::source_observation::{
    ActivityScope, ReadScope, SampleProof, SampleScope, ScopeProof, SnapshotProof,
};
use culprit_protocol::{
    ActivitySnapshotDescription, CollectionSubject, SampleHistoryHeader, activity::ActivityFocusSource,
};

impl ReadScope for EngineFact {
    type Question = SourceReadQuestion;
    fn for_question(question: SourceReadQuestion, owner: culprit_model::EngineId) -> Option<Self> {
        question.snapshot_scope(owner)
    }
    fn question_for(&self, owner: culprit_model::EngineId) -> Option<crate::telemetry::SourceReadQuestion> {
        if self.engine() != owner {
            return None;
        }
        self.asked()
    }
}
#[cfg_attr(
    not(engine_answers = "investigations"),
    expect(unused_variables, reason = "Only selected engines consume these arguments.")
)]
impl SampleScope for EngineFact {
    fn sample_proof(&self, header: &SampleHistoryHeader) -> Option<&dyn SampleProof> {
        ask!(investigations, self, |own| own.sample_proof(header), None)
    }
}
/// An engine without the group `activity_scopes` records nothing in such a read. So a capture that says so is refused.
#[cfg_attr(
    not(engine_answers = "activity_scopes"),
    expect(unused_variables, reason = "Only selected engines consume these arguments.")
)]
impl ActivityScope<ActivityBlockingFocusResult> for EngineFact {
    type Row = ActivityObservation;

    fn accepts_activity_row(&self, row: &ActivityObservation) -> bool {
        ask!(activity_scopes, self, |own| ActivityScope::accepts_activity_row(own, row), false)
    }

    fn is_valid_activity_source_read_header(&self, snapshot: &ActivitySnapshotDescription) -> bool {
        ask!(
            activity_scopes,
            self,
            |own| ActivityScope::<ActivityBlockingFocusResult>::is_valid_activity_source_read_header(own, snapshot),
            false
        )
    }

    fn accepts_activity_source(
        &self,
        source: &impl ActivityFocusSource,
        snapshot: &ActivitySnapshotDescription,
    ) -> bool {
        ask!(
            activity_scopes,
            self,
            |own| ActivityScope::<ActivityBlockingFocusResult>::accepts_activity_source(own, source, snapshot),
            false
        )
    }

    fn is_valid_focused_blocking_scope(
        &self,
        snapshot: &ActivitySnapshotDescription,
        result: &ActivityBlockingFocusResult,
    ) -> bool {
        ask!(activity_scopes, self, |own| own.is_valid_focused_blocking_scope(snapshot, result), false)
    }
}

// An engine without the group `scopes` has no capture that records anything about itself. So every answer for it refuses.
#[cfg_attr(
    not(engine_answers = "scopes"),
    expect(unused_variables, reason = "Only selected engines consume these arguments.")
)]
impl SnapshotProof<SnapshotDataset> for EngineFact {
    fn scope_database_writable(&self) -> Option<bool> {
        ask!(scopes, self, |own| SnapshotProof::<SnapshotDataset>::scope_database_writable(own), None)
    }

    fn investigation_database_writable(&self, is_shared_target: bool) -> Option<Option<bool>> {
        ask!(
            scopes,
            self,
            |own| SnapshotProof::<SnapshotDataset>::investigation_database_writable(own, is_shared_target),
            None
        )
    }

    fn snapshot_collection(&self, snapshot: &StateSnapshotDescription) -> TelemetryCollection {
        let dataset = TelemetryCollection::Snapshot(snapshot.dataset);
        ask!(scopes, self, |own| SnapshotProof::snapshot_collection(own, snapshot), dataset)
    }

    fn scope_focus_key(&self) -> culprit_model::Result<Option<String>> {
        ask!(scopes, self, |own| SnapshotProof::<SnapshotDataset>::scope_focus_key(own), Ok(None))
    }

    fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription) -> bool {
        ask!(scopes, self, |own| SnapshotProof::snapshot_scope_covers_request(own, snapshot), false)
    }
}

#[cfg_attr(
    not(engine_answers = "scopes"),
    expect(unused_variables, reason = "Only selected engines consume these arguments.")
)]
impl ScopeProof<SnapshotDataset, CollectionDescription, ActivityObservation> for EngineFact {
    fn scope_partition_is_consistent(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> bool {
        ask!(
            scopes,
            self,
            |own| ScopeProof::<_, _, ActivityObservation>::scope_partition_is_consistent(own, source, snapshot),
            false
        )
    }

    fn matches_selection_scope(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        subject: &CollectionSubject,
        selected: Selected<'_, ActivityObservation, Self>,
    ) -> bool {
        ask!(
            scopes,
            self,
            |own| selected
                .lend()
                .is_some_and(|selected| ScopeProof::matches_selection_scope(own, source, snapshot, subject, selected)),
            false
        )
    }

    fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus> {
        ask!(
            scopes,
            self,
            |own| ScopeProof::<SnapshotDataset, CollectionDescription, _>::scope_activity_focus(own),
            None
        )
    }
}

/// An engine without the group `selections` has nothing to select, so a request for its target is refused.
#[cfg_attr(
    not(engine_answers = "selections"),
    expect(unused_variables, reason = "Only selected engines consume these arguments.")
)]
impl SelectionTarget<NativeDataset, ActivityObservation> for EngineFact {
    type Recipe = FocusedRecipeKind;

    fn selection_recipe_kind(&self, dataset: SnapshotDataset) -> Option<FocusedRecipeKind> {
        ask!(
            selections,
            self,
            |own| SelectionTarget::<_, ActivityObservation>::selection_recipe_kind(own, dataset).map(Into::into),
            None
        )
    }

    fn is_valid_snapshot_selection(&self, subject: &CollectionSubject, dataset: SnapshotDataset) -> bool {
        ask!(
            selections,
            self,
            |own| SelectionTarget::<_, ActivityObservation>::is_valid_snapshot_selection(own, subject, dataset),
            false
        )
    }

    fn selection_activity_focus(&self) -> Option<&ActivityRequestFocus> {
        ask!(selections, self, |own| SelectionTarget::<NativeDataset, _>::selection_activity_focus(own), None)
    }

    fn selection_requires_authenticated_parent(&self) -> bool {
        ask!(
            selections,
            self,
            |own| SelectionTarget::<NativeDataset, ActivityObservation>::selection_requires_authenticated_parent(own),
            false
        )
    }
}
