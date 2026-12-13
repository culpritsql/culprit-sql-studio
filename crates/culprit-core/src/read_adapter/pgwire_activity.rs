//! Bind the two pgwire owners' metadata-only activity frames to the host record stream.

use super::FrozenObservation;
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_postgres_knowledge::family::activity_point::BackendPoint;
use culprit_protocol::activity::ActivityFrame;

pub fn bind_yugabyte_activity(frame: ActivityFrame<BackendPoint>, _: &CollectionRequest) -> Result<FrozenObservation> {
    Ok(bind_frame(frame))
}
pub fn bind_postgres_activity(
    frame: ActivityFrame<BackendPoint>,
    request: &CollectionRequest,
) -> Result<FrozenObservation> {
    let frozen = bind_frame(frame);
    if let Err(mismatch) = frozen.description.matches_request(request) {
        return Err(CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch));
    }
    Ok(frozen)
}
fn bind_frame(frame: ActivityFrame<BackendPoint>) -> FrozenObservation {
    let description = CollectionDescription {
        target: frame.context.target,
        partition: frame.context.partition,
        source: frame.snapshot.coverage.source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(frame.snapshot),
    };
    let records = frame.rows.into_iter().map(family_activity::bind_point).map(TelemetryRecord::from).collect();
    FrozenObservation { description, records }
}
