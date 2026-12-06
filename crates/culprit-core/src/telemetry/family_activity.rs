//! Compose original pgwire participants with the authenticated host session and lock types.
use super::{ActivityObservation, ActivitySessionContext, PostgresSessionContext, SessionNativeContext};
pub fn bind_point(point: culprit_postgres_knowledge::family::activity_point::BackendPoint) -> ActivityObservation {
    bind_backend(point, |never| match never {})
}

pub fn bind_locked_point(point: culprit_postgres_knowledge::backend_activity::BackendPoint) -> ActivityObservation {
    bind_backend(point, |point| crate::blocking::NativeLockEvidence::Postgres(Box::new(point)))
}

fn bind_backend<L>(
    point: culprit_protocol::activity::ActivityPoint<
        culprit_postgres_knowledge::family::activity_point::BackendSample,
        L,
    >,
    lock: impl FnMut(L) -> crate::blocking::NativeLockEvidence,
) -> ActivityObservation {
    let lifecycle = PostgresSessionContext::lifecycle(point.idle);
    ActivityObservation::from_point(
        point,
        |backend| {
            Some(Box::new(ActivitySessionContext {
                lifecycle,
                login_age_ms: None,
                last_request_end_age_ms: None,
                client_library: None,
                client_process_id: None,
                native: Some(Box::new(SessionNativeContext::Postgres(PostgresSessionContext {
                    database_oid: backend.database_oid,
                    database_name: backend.database_name,
                    backend_type: backend.backend_type,
                }))),
            }))
        },
        lock,
    )
}
