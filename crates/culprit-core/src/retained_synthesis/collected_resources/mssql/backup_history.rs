//! Original database backup metadata enters one canonical interpretation without consulting recovery media.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedBackupHistoryAnalysis;
use crate::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn backup_history(capture: &EvidenceCapture) -> Result<CollectedBackupHistoryAnalysis> {
    let input =
        CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::BackupHistory)))?;
    let rows = input.rows();
    let report = culprit_core::analysis::backup_history::explain(
        culprit_core::analysis::backup_history::BackupHistoryEvidence {
            source: capture.source(),
            observations: rows,
            read_complete: capture.is_read_complete(),
        },
    )?;
    Ok(CollectedBackupHistoryAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
