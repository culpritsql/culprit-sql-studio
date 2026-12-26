//! Project a checked PostgreSQL maintenance or COPY frame into interactive progress.
use super::{BoundPostgresProgress, PostgresProgressRead};
use culprit_core::QueryProgress;
use culprit_postgres_knowledge::request_work::progress::{CapturedPostgresPhase, build_query_progress};

pub fn project_postgres_progress(session: &str, captured: PostgresProgressRead) -> QueryProgress {
    let context = captured.progress.context();
    let observed_until = context.observed_until.clone();
    let request_key = captured.actor.as_ref().and_then(|actor| {
        actor.statement_identity.as_ref().and_then(|identity| context.request_key(&actor.key, identity))
    });
    let sql = captured.sql;
    let actor_info = captured.actor.map(|actor| {
        (
            actor.key.request.is_some(),
            actor.idle,
            actor.state,
            sql,
            actor.elapsed_ms,
            actor.wait.and_then(|wait| wait.native_type),
        )
    });
    match captured.progress {
        BoundPostgresProgress::Maintenance(ref snapshot) => {
            let point = match snapshot.observations.first() {
                Some(culprit_core::Observation {
                    body:
                        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                            culprit_postgres_knowledge::facts::PostgresFact::MaintenanceProgress(point),
                        )),
                    ..
                }) => Some(point.as_ref()),
                _ => None,
            };
            build_query_progress(
                session,
                observed_until,
                request_key,
                actor_info,
                CapturedPostgresPhase::Maintenance { source: &snapshot.source, point },
            )
        }
        BoundPostgresProgress::CurrentWork(snapshot) => {
            let point = match snapshot.observations.first() {
                Some(culprit_core::Observation {
                    body:
                        culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                            culprit_postgres_knowledge::facts::PostgresFact::CurrentRequestWork(point),
                        )),
                    ..
                }) => Some((point.observed_at.clone(), (*point.progress).clone())),
                _ => None,
            };
            build_query_progress(
                session,
                observed_until,
                request_key,
                actor_info,
                CapturedPostgresPhase::CurrentWork {
                    point: point.as_ref().map(|(at, copy)| (at.as_str(), copy)),
                    snapshot: Box::new(snapshot),
                },
            )
        }
    }
}
