//! Bind the protocol's native admission rules to the installed capture types.
use crate::telemetry::{
    ActivityRequestFocus, CurrentRequestWorkProfile, FocusedRequestResult, NativeDataset, NativeSettingsContext,
    SnapshotDataset, SourceReadExecutionScope, SourceReadQuestion, StateSnapshotDescription,
};
use culprit_model::Result;
use culprit_protocol::{
    NativeReadContext,
    source_observation::{AcquisitionPolicy, ReadQuestion, RequestReceipt},
};

impl AcquisitionPolicy<NativeSettingsContext> for NativeDataset {
    fn accepts_local_resource(snapshot: &StateSnapshotDescription) -> bool {
        super::super::state::local_resource_read(snapshot).is_some()
    }
    fn accepts_acquisition(
        snapshot: &StateSnapshotDescription,
        execution: &NativeReadContext,
        settings: Option<&NativeSettingsContext>,
    ) -> bool {
        super::super::snapshot_acquisition::completed_header_is_valid(snapshot, execution, settings)
    }
}

impl ReadQuestion<SnapshotDataset> for SourceReadQuestion {
    fn accepts_execution(self, dataset: Option<SnapshotDataset>, execution: &NativeReadContext) -> bool {
        dataset.is_none_or(|dataset| self.accepts_dataset(dataset))
            && SourceReadExecutionScope::from_context(self, execution).is_ok()
    }
}

impl RequestReceipt<SnapshotDataset, CurrentRequestWorkProfile> for FocusedRequestResult {
    fn focus_key(&self) -> Result<Option<String>> {
        self.focus.as_deref().map(ActivityRequestFocus::key).transpose()
    }
    fn accepts_header(&self, snapshot: &StateSnapshotDescription, profile: Option<&CurrentRequestWorkProfile>) -> bool {
        self.is_valid_header(snapshot)
            && profile.is_none_or(|profile| self.focus.as_deref().is_none_or(|focus| profile.accepts_focus(focus)))
    }
}
