//! Bind each focused receipt to the selected source's actual header and to what its dataset asks.
use super::{ActivityObservation, CollectionDescription, NativeDataset, SnapshotDataset, StateSnapshotDescription};
use culprit_protocol::NativeReadContext;

pub type FocusedRequestResult = culprit_protocol::request_work::FocusedRequestResult<ActivityObservation>;

impl culprit_protocol::request_work::RequestCapture<NativeDataset, ActivityObservation> for CollectionDescription {
    fn matches_recorded_request(&self, snapshot: &StateSnapshotDescription, result: &FocusedRequestResult) -> bool {
        self.observation.request_result() == Some((snapshot, result))
            && match snapshot.dataset {
                SnapshotDataset::MaintenanceProgress => {
                    super::maintenance_progress::accepts_header(&self.target, &self.source, &snapshot.sources)
                }
                SnapshotDataset::CurrentRequestWork => super::current_request_work::accepts_receipt(
                    &self.target.engine(),
                    &self.source,
                    &snapshot.sources,
                    result,
                ),
                _ => false,
            }
    }
}

impl crate::Observation {
    /// Whether the source is a read of one request and found this row.
    pub(crate) fn fits_request_read(&self, source: &CollectionDescription) -> bool {
        let Some((snapshot, result)) = source.observation.request_result() else { return false };
        result.verified_context(source, snapshot).is_some_and(|context| {
            self.matches_request_point(&context, snapshot.dataset, &snapshot.sources[0].source, result)
        })
    }

    /// Whole snapshots and individual rows on the wire must prove the same source, scope and native point.
    pub(super) fn matches_request_point(
        &self,
        context: &NativeReadContext,
        dataset: SnapshotDataset,
        source: &str,
        result: &FocusedRequestResult,
    ) -> bool {
        if !result.accepts_sample(source, self.observed_sample()) || !self.is_valid() {
            return false;
        }
        let Some(fact) = self.body.engine_fact() else { return false };
        fact.matches_request_point(context, dataset, source, result)
    }
}
