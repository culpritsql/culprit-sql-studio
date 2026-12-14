//! Match each observation to the selection and budget that authorized it.
//! These checks run after the outer request, subject and partition have been admitted.
use super::{
    AcquisitionPolicy, ActivityScope, BlockingReceipt, ReadScope, RequestReceipt, SampleScope, SnapshotProof,
    SourceObservation,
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

impl<D, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<DatasetFields<D>, Settings, Profile, Request, Blocking, Scope, Fact>
where
    D: NativeDatasetRules + PartialEq + AcquisitionPolicy<Settings>,
    Fact: ReadScope + SnapshotProof<DatasetFields<D>> + SampleScope + ActivityScope<Blocking>,
    Fact::Question: ReadQuestion<Dataset = DatasetFields<D>>,
    Blocking: BlockingReceipt,
    Request: RequestReceipt<DatasetFields<D>, Profile>,
    Scope: DiagnosticScopeKey,
{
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
