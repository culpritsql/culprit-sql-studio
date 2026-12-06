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
                .map(|row| crate::Observation::checked_engine_sample(source.as_str(), row.key()?, row))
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
                .map(|row| crate::Observation::checked_engine_sample(source.as_str(), row.key()?, row))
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

use culprit_postgres_knowledge::request_work::{
    acquisition::{FocusedProgress, MAINTENANCE_SOURCE},
    copy::COPY_SOURCE,
};
pub fn postgres_progress_focus(request: &CollectionRequest) -> Result<(FocusedProgress, &ActivityRequestFocus)> {
    let (mode, focus) = match &request.selection {
        CollectionSelection::Snapshot {
            dataset: SnapshotDataset::MaintenanceProgress,
            source: None,
            focus: Some(SnapshotSelectionFocus::Request(focus)),
            target: None,
            partition: None,
        } => (FocusedProgress::Maintenance, focus),
        CollectionSelection::Snapshot {
            dataset: SnapshotDataset::CurrentRequestWork,
            source: None,
            focus: Some(SnapshotSelectionFocus::Request(focus)),
            target: None,
            partition: None,
        } if focus.is_current_request_work_focus() => (FocusedProgress::CurrentWork, focus),
        _ => return Err(CollectionStop::InvalidPage.error()),
    };
    if !focus.is_valid() || focus.target.engine() != crate::engine_ids::POSTGRES {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok((mode, focus))
}

pub fn bind_postgres_focused_frame(
    read: ProgressRead,
    request: &CollectionRequest,
) -> Result<super::FrozenObservation> {
    let (_, focus) = postgres_progress_focus(request)?;
    let captured = bind_postgres_progress(read, Some(focus))?.progress;
    let (context, coverage, result, logical_source, dataset, observations) = match captured {
        BoundPostgresProgress::Maintenance(snapshot) => (
            snapshot.context,
            snapshot.coverage,
            snapshot.result,
            MAINTENANCE_SOURCE,
            SnapshotDataset::MaintenanceProgress,
            snapshot.observations,
        ),
        BoundPostgresProgress::CurrentWork(snapshot) => (
            snapshot.context,
            snapshot.coverage,
            snapshot.result,
            COPY_SOURCE,
            SnapshotDataset::CurrentRequestWork,
            snapshot.observations,
        ),
    };
    let records = observations.into_iter().map(TelemetryRecord::Operational).collect::<Vec<_>>();
    let snapshot = StateSnapshotDescription {
        dataset,
        observed_from: context.observed_from,
        observed_until: context.observed_until,
        records: records.len() as u32,
        sources: vec![coverage],
    };
    let observation = match dataset {
        SnapshotDataset::CurrentRequestWork => {
            SourceObservation::current_request_work(CurrentRequestWorkProfile::PostgresCopy, snapshot, Box::new(result))
        }
        SnapshotDataset::MaintenanceProgress => SourceObservation::maintenance_progress(snapshot, Box::new(result)),
        _ => return Err(CollectionStop::InvalidPage.error()),
    };
    let description = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: logical_source.into(),
        continuity: SourceContinuity::Unverified,
        observation,
    };
    if let Err(mismatch) = description.matches_request(request) {
        return Err(CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch));
    }
    Ok(super::FrozenObservation { description, records })
}
