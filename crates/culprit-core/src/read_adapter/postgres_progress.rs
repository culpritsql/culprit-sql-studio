//! Bind the selected PostgreSQL reading to the original investigation or independent Live request.
use crate::{Result, telemetry::*};
use culprit_postgres_knowledge::{
    family::activity_point::BackendPoint,
    request_work::acquisition::{PostgresProgressFrame, ProgressRead},
};
use culprit_protocol::request_work::FocusedRequestOutcome;

pub struct PostgresProgressRead {
    pub progress: BoundPostgresProgress,
    pub actor: Option<BackendPoint>,
    pub sql: Option<String>,
}
pub enum BoundPostgresProgress {
    Maintenance(MaintenanceProgressSnapshot),
    CurrentWork(CurrentRequestWorkSnapshot),
}
impl BoundPostgresProgress {
    pub fn context(&self) -> &NativeReadContext {
        match self {
            Self::Maintenance(read) => &read.context,
            Self::CurrentWork(read) => &read.context,
        }
    }
}
pub fn bind_postgres_progress(
    read: ProgressRead,
    original: Option<&ActivityRequestFocus>,
) -> Result<PostgresProgressRead> {
    let attach = |context: &NativeReadContext, outcome: FocusedRequestOutcome| FocusedRequestResult {
        focus: original.cloned().map(Box::new),
        database_writable: context.database_writable,
        binding: outcome.binding,
        membership: outcome.membership,
    };
    let progress = match read.progress {
        PostgresProgressFrame::Maintenance(frame) => {
            let result = attach(&frame.context, frame.outcome);
            let source = frame.coverage.source.clone();
            let observations = frame
                .observations
                .into_iter()
                .map(|row| bind_postgres_maintenance(row, source.as_str()))
                .collect::<Result<_>>()?;
            let snapshot = MaintenanceProgressSnapshot {
                source,
                context: frame.context,
                coverage: frame.coverage,
                result,
                observations,
            };
            if !snapshot.is_valid() {
                return Err(CollectionStop::InvalidPage.error());
            }
            BoundPostgresProgress::Maintenance(snapshot)
        }
        PostgresProgressFrame::CurrentWork(frame) => {
            let result = attach(&frame.context, frame.outcome);
            let source = frame.coverage.source.clone();
            let observations = frame
                .observations
                .into_iter()
                .map(|row| bind_postgres_copy(row, source.as_str()))
                .collect::<Result<_>>()?;
            let snapshot = CurrentRequestWorkSnapshot {
                profile: CurrentRequestWorkProfile::PostgresCopy,
                source,
                context: frame.context,
                coverage: frame.coverage,
                result,
                observations,
            };
            if !snapshot.is_valid() {
                return Err(CollectionStop::InvalidPage.error());
            }
            BoundPostgresProgress::CurrentWork(snapshot)
        }
    };
    Ok(PostgresProgressRead { progress, actor: read.actor, sql: read.sql })
}

use crate::{QueryProgress, t};
use culprit_postgres_knowledge::request_work::progress::{copy_text, no_operator_progress, phase_fraction};
pub fn project_postgres_progress(session: &str, captured: PostgresProgressRead) -> QueryProgress {
    let context = captured.progress.context();
    let request_key = captured.actor.as_ref().and_then(|actor| {
        actor.statement_identity.as_ref().and_then(|identity| context.request_key(&actor.key, identity))
    });
    let mut progress = QueryProgress::unobserved(session, crate::engine_ids::POSTGRES, context.observed_until.clone());
    progress.request_key = request_key;
    if let Some(actor) = captured.actor {
        progress.running = actor.key.request.as_ref().map(|_| true).or_else(|| actor.idle.then_some(false));
        progress.state = Some(actor.state);
        progress.statement = captured.sql;
        progress.elapsed_ms = actor.elapsed_ms.and_then(|value| value.parse().ok());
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
                let fraction = phase_fraction(point);
                progress.phase = Some(format!("{}: {}", point.command.as_native(), point.phase));
                progress.phase_percent = fraction;
                progress.phase_percent_basis =
                    fraction.map(|_| t!("provider.postgres.progress.basis", view = &snapshot.source));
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
    if progress.phase.is_none() && progress.note.is_none() {
        progress.note = Some(no_operator_progress());
    }
    progress
}
