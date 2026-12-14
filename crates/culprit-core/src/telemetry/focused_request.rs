//! Bind each focused receipt to the selected source's actual header and request profile.
use super::{
    ActivityObservation, CollectionDescription, CurrentRequestWorkProfile, NativeDataset, SnapshotDataset,
    StateSnapshotDescription,
};
use culprit_protocol::NativeReadContext;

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

impl crate::Observation {
    pub(crate) fn fits_current_request_work_source(&self, source: &CollectionDescription) -> bool {
        let Some((profile, snapshot, result)) = source.observation.current_request_work_result() else {
            return false;
        };
        result.verified_context(source, snapshot).is_some_and(|context| {
            self.matches_request_point(&context, &snapshot.sources[0].source, Some(profile), result)
        })
    }

    pub(crate) fn maintenance_progress_fits(&self, source: &CollectionDescription) -> bool {
        let Some((snapshot, result)) = source.observation.maintenance_progress_result() else {
            return false;
        };
        result
            .verified_context(source, snapshot)
            .is_some_and(|context| self.matches_request_point(&context, &snapshot.sources[0].source, None, result))
    }

    /// Whole snapshots and individual rows on the wire must prove the same source, scope and native point.
    pub(super) fn matches_request_point(
        &self,
        context: &NativeReadContext,
        source: &str,
        profile: Option<CurrentRequestWorkProfile>,
        result: &FocusedRequestResult,
    ) -> bool {
        if !result.accepts_sample(source, self.observed_sample(), self.scope) || !self.is_valid() {
            return false;
        }
        let Some(fact) = self.body.engine_fact() else { return false };
        match profile {
            Some(profile) => fact.matches_current_request_work_snapshot(profile, context, result),
            None => fact.matches_maintenance_progress_snapshot(context, result),
        }
    }
}
