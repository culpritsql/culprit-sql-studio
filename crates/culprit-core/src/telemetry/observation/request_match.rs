//! Bind the installed native request and observation to the shared admission rules.
use super::{CollectionDescription, CollectionSelection, Result, SnapshotDataset, SnapshotInput, SourceObservation};
use crate::telemetry::CollectionRequest;
use culprit_model::error_detail::CollectionStop;
use culprit_model::locate_error;

impl CollectionDescription {
    pub fn matches_request(&self, request: &CollectionRequest) -> Result<()> {
        if let CollectionSelection::Snapshot {
            dataset: SnapshotDataset::Settings,
            input: Some(SnapshotInput::Source(source)),
        } = &request.selection
            && !crate::engines::native_spec_for_id(&self.target.engine())
                .settings()
                .is_some_and(|policy| policy.permits_source(source, &request.subject))
        {
            return Err(locate_error!(
                CollectionStop::InvalidPage.error(),
                "telemetry.request.settings_source_matches_owner"
            ));
        }
        if let Some(history) = self.query_history()
            && !crate::engines::native_spec_for_id(&self.target.engine()).query_history().accepts_properties(history)
        {
            return Err(locate_error!(
                CollectionStop::InvalidPage.error(),
                "telemetry.request.query_history_properties_match_owner"
            ));
        }
        SourceObservation::matches_request(self, request)
    }
}

#[cfg(test)]
mod tests;
