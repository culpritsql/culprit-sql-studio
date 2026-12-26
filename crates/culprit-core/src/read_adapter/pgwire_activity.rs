//! Bind the two pgwire owners' metadata-only activity frames to the host record stream.

use super::FrozenObservation;
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_postgres_knowledge::family::activity_point::BackendPoint;
use culprit_protocol::activity::ActivityFrame;

pub fn bind_yugabyte_activity(
    frame: ActivityFrame<BackendPoint>,
    request: &CollectionRequest,
) -> Result<FrozenObservation> {
    let source = frame.snapshot.coverage.source.clone();
    crate::adapter_capture::activity_frame(frame, culprit_yugabyte_portable::ID, source, family_activity::bind_point)?
        .for_request(request)
}

pub fn bind_postgres_activity(
    frame: ActivityFrame<BackendPoint>,
    request: &CollectionRequest,
) -> Result<FrozenObservation> {
    crate::adapter_capture::activity_frame(
        frame,
        culprit_postgres_knowledge::ID,
        culprit_postgres_knowledge::reads::activity::SOURCE,
        family_activity::bind_point,
    )?
    .for_request(request)
}
