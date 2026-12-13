//! Bind the selected PostgreSQL reading to the original investigation or independent Live request.

use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_postgres_knowledge::{
    family::activity_point::BackendPoint,
    request_work::acquisition::{PostgresProgressFrame, ProgressRead},
};
use culprit_protocol::NativeReadContext;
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
    if !focus.is_valid() || focus.target.engine() != culprit_portable_roster::engine_ids::POSTGRES {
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
