//! Ordered admission rules for a source description and its collection request.
use super::{
    ActivityCaptureHeader, CollectionDescription, CollectionSelection, FocusedSnapshotHeader, PagedCaptureHeader,
    Result, SnapshotCaptureHeader, SnapshotDataset, SnapshotSelectionFocus, SourceObservation,
};
use crate::telemetry::SnapshotInput;
use crate::telemetry::{CollectionRequest, invalid_page, require_rule};
use culprit_model::{CaptureIdentity, locate_error};
use culprit_protocol::connection_control::CollectorConnectionDescription;

impl CollectionDescription {
    pub fn matches_request(&self, request: &CollectionRequest) -> Result<()> {
        request.validate_source(self)?;
        if matches!(&request.selection, CollectionSelection::SourceRead { .. }) {
            return self.observation.matches_source_read_request(self, request);
        }
        match (&self.observation, &request.selection) {
            (
                SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { .. }), .. },
                CollectionSelection::Activity { focus: Some(_) },
            ) => self.observation.matches_focused_blocking(self, request),
            (
                SourceObservation::Activity { snapshot, header: None, scope: None },
                CollectionSelection::Activity { focus: None },
            ) => snapshot.matches_census(self, &request.budget),
            (
                SourceObservation::CollectorConnection(description),
                CollectionSelection::CollectorConnection { attempt },
            ) => self.matches_connection_attempt(description, attempt),
            (
                SourceObservation::DerivedDiagnosis(description),
                CollectionSelection::DerivedDiagnosis { analysis_id },
            ) => description.matches_analysis(analysis_id, &request.budget),
            (
                SourceObservation::Diagnostics(description),
                CollectionSelection::Diagnostics { parent, controller_version, step_id },
            ) => description.matches_step(parent, *controller_version, step_id, &request.budget),
            (SourceObservation::Snapshot { snapshot, header: None, scope: Some(scope) }, _) => {
                if !scope.matches_selection_scope(self, snapshot, request) {
                    return Err(locate_error!(invalid_page(), "telemetry.request.scoped_snapshot_matches"));
                }
                Ok(())
            }
            (
                SourceObservation::Snapshot {
                    header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile, .. })),
                    scope: None,
                    ..
                },
                CollectionSelection::Snapshot {
                    dataset,
                    input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(_), partition: None }),
                },
            ) if (*dataset == SnapshotDataset::MaintenanceProgress && profile.is_none())
                || (*dataset == SnapshotDataset::CurrentRequestWork && profile.is_some()) =>
            {
                self.observation.matches_focused_snapshot(self, request)
            }
            (
                SourceObservation::Snapshot {
                    header:
                        None
                        | Some(
                            SnapshotCaptureHeader::Acquisition { .. }
                            | SnapshotCaptureHeader::LocalResource { .. }
                            | SnapshotCaptureHeader::FileFeed(_),
                        ),
                    scope: None,
                    ..
                },
                CollectionSelection::Snapshot { dataset, input: None },
            ) => self.observation.matches_completed_snapshot(*dataset, &request.budget),
            (
                SourceObservation::PagedSnapshot {
                    snapshot,
                    header: None | Some(PagedCaptureHeader::Acquisition { .. }),
                    scope: None,
                },
                CollectionSelection::Snapshot { dataset, input: None },
            ) => snapshot.matches_dataset(*dataset),
            _ => self.observation.matches_history_request(self, request),
        }
    }

    fn matches_connection_attempt(
        &self,
        description: &CollectorConnectionDescription,
        attempt: &CaptureIdentity,
    ) -> Result<()> {
        require_rule(self.connection_attempt_header() == Some(description), || {
            locate_error!(invalid_page(), "telemetry.request.connection_source_matches")
        })?;
        require_rule(&description.attempt == attempt, || {
            locate_error!(invalid_page(), "telemetry.request.connection_attempt_matches")
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
