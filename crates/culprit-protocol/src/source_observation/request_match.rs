//! Match each observation to the selection and budget that authorized it.
//! These checks run after the outer request, subject and partition have been admitted.
mod history;
mod reads;

use super::{
    AcquisitionPolicy, ActivityScope, BlockingReceipt, ReadScope, RequestReceipt, SampleScope, SnapshotProof,
    SourceObservation,
};
use crate::{
    ActivityCaptureHeader, CollectionRequestFields, CollectionSubject, FocusedSnapshotHeader, SnapshotCaptureHeader,
    SourcePartition,
    activity::{
        ActivityBlockingFocusResult, ActivityFocusSource, ActivityLock, ActivityRequestFocus, RequestPoint,
        RequestSession, SnapshotSelectionFocus,
    },
    collection_selection::{CollectionSelection, SnapshotInput},
    request_work::{FocusedRequestResult, RequestCapture},
};
use crate::{
    ActivitySnapshotDescription, CollectionBudget, CollectionStop, DatasetFields, DiagnosticCaptureDescription,
    DiagnosticCaptureRef, DiagnosticScopeKey, NativeDatasetRules, PagedSnapshotDescription,
    derived_diagnosis::DerivedDiagnosisDescription, invalid_page, source_read::ReadQuestion,
};
use culprit_model::{Result, SourceState, locate_error};

impl ActivitySnapshotDescription {
    /// A collector may read one extra row to establish that it stopped at the limit.
    /// The extra row is never part of the observed population.
    pub fn matches_census(&self, source: &impl super::CollectionSource, budget: &CollectionBudget) -> Result<()> {
        if !self.is_valid() {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_snapshot_valid"));
        }
        if self.coverage.source != source.source_name() {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_coverage_source_matches"));
        }
        if self.observations > budget.max_snapshot_rows {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_observation_limit"));
        }
        let stopped_at_limit = self.native_rows == budget.max_snapshot_rows.saturating_add(1)
            && self.coverage.state == SourceState::Partial
            && self.coverage.stopped == Some(CollectionStop::RowLimit);
        if self.native_rows > budget.max_snapshot_rows && !stopped_at_limit {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_native_row_limit"));
        }
        Ok(())
    }
}

impl DerivedDiagnosisDescription {
    pub fn matches_analysis(&self, analysis_id: &str, budget: &CollectionBudget) -> Result<()> {
        if !self.is_valid() {
            return Err(locate_error!(invalid_page(), "telemetry.request.derived_description_valid"));
        }
        if self.analysis_id != analysis_id {
            return Err(locate_error!(invalid_page(), "telemetry.request.derived_analysis_matches"));
        }
        if self.counts.total().is_none_or(|rows| rows > budget.max_snapshot_rows) {
            return Err(locate_error!(invalid_page(), "telemetry.request.derived_row_limit"));
        }
        Ok(())
    }
}

impl<Scope: DiagnosticScopeKey> DiagnosticCaptureDescription<Scope> {
    pub fn matches_step(
        &self,
        parent: &DiagnosticCaptureRef,
        controller_version: u32,
        step_id: &str,
        budget: &CollectionBudget,
    ) -> Result<()> {
        if !self.is_valid() {
            return Err(locate_error!(invalid_page(), "telemetry.request.diagnostics_description_valid"));
        }
        if &self.parent != parent {
            return Err(locate_error!(invalid_page(), "telemetry.request.diagnostics_parent_matches"));
        }
        if self.controller_version != controller_version {
            return Err(locate_error!(invalid_page(), "telemetry.request.diagnostics_controller_matches"));
        }
        if self.step_id != step_id {
            return Err(locate_error!(invalid_page(), "telemetry.request.diagnostics_step_matches"));
        }
        if self.records.saturating_add(self.checkpoint_records) > budget.max_snapshot_rows {
            return Err(locate_error!(invalid_page(), "telemetry.request.diagnostics_row_limit"));
        }
        Ok(())
    }
}

impl<D: PartialEq> PagedSnapshotDescription<D> {
    pub fn matches_dataset(&self, dataset: D) -> Result<()> {
        if !self.is_valid() {
            return Err(locate_error!(invalid_page(), "telemetry.request.paged_snapshot_valid"));
        }
        if self.dataset != dataset {
            return Err(locate_error!(invalid_page(), "telemetry.request.paged_snapshot_dataset_matches"));
        }
        Ok(())
    }
}

impl<D, Settings, Profile, N, L, Scope, Fact>
    SourceObservation<
        DatasetFields<D>,
        Settings,
        Profile,
        FocusedRequestResult<RequestPoint<N, L>>,
        ActivityBlockingFocusResult<RequestPoint<N, L>>,
        Scope,
        Fact,
    >
where
    D: NativeDatasetRules + PartialEq + AcquisitionPolicy<Settings>,
    Fact: ReadScope
        + SnapshotProof<DatasetFields<D>>
        + SampleScope
        + ActivityScope<ActivityBlockingFocusResult<RequestPoint<N, L>>>,
    Fact::Question: ReadQuestion<Dataset = DatasetFields<D>>,
    N: RequestSession,
    L: ActivityLock,
    ActivityBlockingFocusResult<RequestPoint<N, L>>: BlockingReceipt,
    FocusedRequestResult<RequestPoint<N, L>>: RequestReceipt<DatasetFields<D>, Profile>,
    Scope: DiagnosticScopeKey,
{
    /// A focused result cannot supply a different partition, generation or native role.
    pub fn focused_partition(&self, source: &impl RequestCapture<D, RequestPoint<N, L>>) -> Option<bool> {
        let (target, partition) = source.target_partition();
        match self {
            Self::Activity { snapshot, header: Some(ActivityCaptureHeader::SourceRead(header)), scope } => Some(
                self.covers_request()
                    && self.matches_read_source(source)
                    && scope.as_ref().is_some_and(|scope| scope.accepts_activity_source(source, snapshot))
                    && &header.execution.target == target
                    && &header.execution.partition == partition
                    && header.execution.database_writable == snapshot.database_writable,
            ),
            Self::Activity { snapshot, header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => Some(
                self.covers_request()
                    && result.is_valid_source(source, snapshot)
                    && matches!(partition,SourcePartition::InstanceLocal { epoch, .. } if epoch==&snapshot.epoch),
            ),
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { result, .. })),
                scope: None,
            } => Some(self.covers_request() && result.is_valid_source(source, snapshot)),
            _ => None,
        }
    }

    pub fn matches_focused_blocking<Target, Focus, Execution>(
        &self,
        source: &impl ActivityFocusSource,
        request: &CollectionRequestFields<CollectionSelection<D, RequestPoint<N, L>, Target, Focus, Execution>>,
    ) -> Result<()>
    where
        RequestPoint<N, L>: PartialEq,
    {
        let Some((snapshot, result)) = self.focused_blocking_result().filter(|_| self.covers_request()) else {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_blocking_covers_request"));
        };
        if !result.is_valid_source(source, snapshot) {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_blocking_source_valid"));
        }
        if !matches!(
            &request.selection,
            CollectionSelection::Activity { focus: Some(focus) } if focus.as_ref() == &result.focus
        ) {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_blocking_focus_matches"));
        }
        if request.subject != CollectionSubject::Database {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_blocking_database_subject"));
        }
        if snapshot.coverage.source != source.source_name() {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_blocking_coverage_source_matches"));
        }
        if snapshot.observations > request.budget.max_snapshot_rows {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_blocking_observation_limit"));
        }
        Ok(())
    }

    pub fn matches_focused_snapshot<Target, Focus, Execution>(
        &self,
        source: &impl RequestCapture<D, RequestPoint<N, L>>,
        request: &CollectionRequestFields<CollectionSelection<D, RequestPoint<N, L>, Target, Focus, Execution>>,
    ) -> Result<()>
    where
        RequestPoint<N, L>: PartialEq,
    {
        let (snapshot, result) = match self {
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { result, .. })),
                ..
            } if self.covers_request() => (snapshot, result),
            _ => return Err(locate_error!(invalid_page(), "telemetry.request.focused_snapshot_covers_request")),
        };
        if !result.is_valid_source(source, snapshot) {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_snapshot_source_valid"));
        }
        let focus = match &request.selection {
            CollectionSelection::Snapshot {
                dataset,
                input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(focus), partition: None }),
            } if *dataset == snapshot.dataset && result.focus.as_ref() == Some(focus) => focus,
            _ => return Err(locate_error!(invalid_page(), "telemetry.request.focused_snapshot_focus_matches")),
        };
        if request.subject != CollectionSubject::Database {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_snapshot_database_subject"));
        }
        focus.validate_snapshot_target(source)?;
        if snapshot.records > request.budget.max_snapshot_rows {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_snapshot_row_limit"));
        }
        Ok(())
    }

    pub fn matches_completed_snapshot(&self, dataset: DatasetFields<D>, budget: &CollectionBudget) -> Result<()> {
        let Some(snapshot) = self.snapshot().filter(|_| self.covers_request()) else {
            return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_covers_request"));
        };
        if snapshot.dataset != dataset {
            return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_dataset_matches"));
        }
        if snapshot.records > budget.max_snapshot_rows {
            return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_row_limit"));
        }
        Ok(())
    }
}

impl<Row> ActivityRequestFocus<Row> {
    /// Database-local results must preserve the identity of the originally selected target.
    pub fn validate_snapshot_target(&self, source: &impl super::CollectionSource) -> Result<()> {
        if !self.target.same_resource(source.target_partition().0) {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_snapshot_target_matches"));
        }
        Ok(())
    }
}
