//! Bind the protocol's native admission rules to the installed capture types.
use super::*;
use culprit_protocol::{
    ActivitySnapshotDescription, NativeReadContext,
    source_observation::{AcquisitionPolicy, BlockingReceipt, ReadQuestion, RequestReceipt},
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

impl BlockingReceipt for ActivityBlockingFocusResult {
    fn focus_key(&self) -> Result<String> {
        self.focus.key()
    }
    fn accepts_header(&self, snapshot: &ActivitySnapshotDescription) -> bool {
        self.is_valid_header(snapshot)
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
