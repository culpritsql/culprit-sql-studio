//! Compose original pgwire participants with the authenticated host session and lock types.
use super::{ActivityObservation, SessionNativeContext};
use culprit_postgres_knowledge::family::activity_point::bind_backend;
pub fn bind_point(point: culprit_postgres_knowledge::family::activity_point::BackendPoint) -> ActivityObservation {
    bind_backend(point, SessionNativeContext::Postgres, |never| match never {})
}

pub fn bind_locked_point(point: culprit_postgres_knowledge::backend_activity::BackendPoint) -> ActivityObservation {
    bind_backend(point, SessionNativeContext::Postgres, |point| {
        crate::blocking::NativeLockEvidence::Postgres(Box::new(point))
    })
}
