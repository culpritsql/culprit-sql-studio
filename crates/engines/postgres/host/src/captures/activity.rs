//! Bind PostgreSQL's metadata-only activity frame to the host record stream.

use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_postgres_knowledge::{
    backend_activity,
    family::activity_point::{BackendPoint, bind_backend},
};
use culprit_protocol::activity::ActivityFrame;

pub fn bind_postgres_activity(
    frame: ActivityFrame<BackendPoint>,
    request: &CollectionRequest,
) -> Result<FrozenObservation> {
    culprit_core::adapter_capture::activity_frame(
        frame,
        culprit_postgres_knowledge::ID,
        culprit_postgres_knowledge::reads::activity::SOURCE,
        |point| bind_backend(point, SessionNativeContext::Postgres, |never| match never {}),
    )?
    .for_request(request)
}

/// A participant that a focused read has asked for its locks as well.
pub fn bind_locked_point(point: backend_activity::BackendPoint) -> ActivityObservation {
    bind_backend(point, SessionNativeContext::Postgres, |lock| {
        culprit_core::blocking::NativeLockEvidence::Postgres(Box::new(lock))
    })
}
