//! Project a checked PostgreSQL maintenance or COPY frame into interactive progress.
use crate::QueryProgress;
use crate::read_adapter::{BoundPostgresProgress, PostgresProgressRead};
use culprit_postgres_knowledge::request_work::progress::{
    actor_elapsed_ms, actor_running, copy_text, fallback_note, maintenance_phase,
};
pub fn project_postgres_progress(session: &str, captured: PostgresProgressRead) -> QueryProgress {
    let context = captured.progress.context();
    let request_key = captured.actor.as_ref().and_then(|actor| {
        actor.statement_identity.as_ref().and_then(|identity| context.request_key(&actor.key, identity))
    });
    let mut progress = QueryProgress::unobserved(
        session,
        culprit_portable_roster::engine_ids::POSTGRES,
        context.observed_until.clone(),
    );
    progress.request_key = request_key;
    if let Some(actor) = captured.actor {
        progress.running = actor_running(actor.key.request.is_some(), actor.idle);
        progress.state = Some(actor.state);
        progress.statement = captured.sql;
        progress.elapsed_ms = actor_elapsed_ms(actor.elapsed_ms.as_deref());
        progress.wait = actor.wait.and_then(|wait| wait.native_type);
    }
    match captured.progress {
        BoundPostgresProgress::Maintenance(snapshot) => {
            if let Some(crate::Observation {
                body:
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                        crate::facts::PostgresFact::MaintenanceProgress(point),
                    )),
                ..
            }) = snapshot.observations.first()
            {
                let (label, fraction, basis) = maintenance_phase(point, &snapshot.source);
                progress.phase = Some(label);
                progress.phase_percent = fraction;
                progress.phase_percent_basis = basis;
            }
        }
        BoundPostgresProgress::CurrentWork(snapshot) => {
            if let Some(crate::Observation {
                body:
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                        crate::facts::PostgresFact::CurrentRequestWork(point),
                    )),
                ..
            }) = snapshot.observations.first()
            {
                progress.taken_at = point.observed_at.clone();
                progress.note = Some(copy_text(&point.progress));
            }
            progress.current_work = Some(Box::new(snapshot));
        }
    }
    progress.note = fallback_note(progress.phase.as_deref(), progress.note);
    progress
}
