//! Authenticated task counters reuse the same explanation as an explicit scan, without a synthetic workload.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::operational_reports::SingleSource;
use crate::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::task_space::TaskSpaceReport;

pub fn task_space_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedResourceAnalysis<TaskSpaceReport>> {
    let original = CapturedState::database_original(
        capture,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TaskSpace)),
    )?;
    let owner = roster.require(&capture.source().target.engine())?;
    let report = SingleSource::original(&original, owner, roster)?.task_space()?;
    Ok(capture.with_report(report))
}
