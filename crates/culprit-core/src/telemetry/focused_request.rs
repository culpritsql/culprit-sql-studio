//! Bind each focused receipt to the selected source's actual header and request profile.
use super::{ActivityObservation, CollectionDescription, NativeDataset, SnapshotDataset, StateSnapshotDescription};

pub type FocusedRequestResult = culprit_protocol::request_work::FocusedRequestResult<ActivityObservation>;

impl culprit_protocol::request_work::RequestCapture<NativeDataset, ActivityObservation> for CollectionDescription {
    fn matches_recorded_request(&self, snapshot: &StateSnapshotDescription, result: &FocusedRequestResult) -> bool {
        match snapshot.dataset {
            SnapshotDataset::MaintenanceProgress => {
                super::maintenance_progress::supports_target(&self.target)
                    && self.observation.maintenance_progress_result() == Some((snapshot, result))
            }
            SnapshotDataset::CurrentRequestWork => {
                let Some((profile, header, recorded)) = self.observation.current_request_work_result() else {
                    return false;
                };
                header == snapshot
                    && recorded == result
                    && profile.accepts_receipt(self.target.engine(), &self.source, &header.sources, recorded)
            }
            _ => false,
        }
    }
}
