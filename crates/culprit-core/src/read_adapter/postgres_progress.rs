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
