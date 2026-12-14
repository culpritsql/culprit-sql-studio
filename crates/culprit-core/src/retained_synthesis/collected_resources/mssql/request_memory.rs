//! Request-memory investigation consumes only one authenticated database observation and its native generations.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::operational_reports::SingleSource;
use crate::telemetry::NativeDataset;
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn request_memory_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedResourceAnalysis<MemoryParticipantsReport>> {
    let original = CapturedState::database_original(
        capture,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory)),
    )?;
    let owner = roster.require(&capture.source().target.engine())?;
    let report = SingleSource::original(&original, owner, roster)?.request_memory()?;
    Ok(capture.with_report(report))
}
