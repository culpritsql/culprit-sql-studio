//! Bind the selected PostgreSQL reading to the original investigation or independent Live request.

use crate::read_adapter::{FrozenObservation, request_work::bind_maintenance_read};
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_postgres_knowledge::{
    family::activity_point::BackendPoint,
    request_work::acquisition::{PostgresProgressFrame, ProgressRead},
};
use culprit_protocol::NativeReadContext;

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
    let focus = original.cloned().map(Box::new);
    let progress = match read.progress {
        PostgresProgressFrame::Maintenance(frame) => {
            BoundPostgresProgress::Maintenance(bind_maintenance_read(frame, focus, bind_postgres_maintenance)?)
        }
        PostgresProgressFrame::CurrentWork(frame) => {
            BoundPostgresProgress::CurrentWork(CurrentRequestWorkSnapshot::from_read(
                CurrentRequestWorkProfile::PostgresCopy,
                frame,
                focus,
                bind_postgres_copy,
            )?)
        }
    };
    Ok(PostgresProgressRead { progress, actor: read.actor, sql: read.sql })
}

use culprit_postgres_knowledge::request_work::acquisition::{FocusedProgress, MAINTENANCE_SOURCE};
pub fn postgres_progress_focus(request: &CollectionRequest) -> Result<(FocusedProgress, &ActivityRequestFocus)> {
    let (mode, focus) =
        if let Some(focus) = request.selection.database_request_focus(SnapshotDataset::MaintenanceProgress) {
            (FocusedProgress::Maintenance, focus)
        } else if let Some(focus) = request.selection.database_request_focus(SnapshotDataset::CurrentRequestWork)
            && focus.is_current_request_work_focus()
        {
            (FocusedProgress::CurrentWork, focus)
        } else {
            return Err(CollectionStop::InvalidPage.error());
        };
    if !focus.is_valid() || focus.target.engine() != culprit_portable_roster::engine_ids::POSTGRES {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok((mode, focus))
}

pub fn bind_postgres_focused_frame(read: ProgressRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let (_, focus) = postgres_progress_focus(request)?;
    let captured = bind_postgres_progress(read, Some(focus))?.progress;
    let frame = match captured {
        BoundPostgresProgress::Maintenance(snapshot) => {
            crate::read_adapter::request_work::maintenance_frame(MAINTENANCE_SOURCE, snapshot)
        }
        BoundPostgresProgress::CurrentWork(snapshot) => crate::read_adapter::current_work_frame(snapshot),
    };
    frame.for_request(request)
}
