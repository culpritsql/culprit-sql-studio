//! Exact original rows enter the same pure interpretation; no native reader or extra recovery work.
use super::super::*;
use culprit_core::collected_resource_analysis::CollectedColumnstoreRowgroupAnalysis;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::telemetry::MssqlDataset;

pub fn columnstore_rowgroups(capture: &EvidenceCapture) -> Result<CollectedColumnstoreRowgroupAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mssql(MssqlDataset::ColumnstoreRowgroups))?;
    let rows = input.rows()?;
    let report = culprit_checks::columnstore_rowgroups::explain(
        culprit_checks::columnstore_rowgroups::ColumnstoreRowgroupEvidence {
            source: capture.source(),
            observations: &rows,
            read_complete: capture.is_read_complete(),
        },
    )?;
    Ok(CollectedColumnstoreRowgroupAnalysis {
        context: crate::collected_context::from_capture(capture),
        report: Box::new(report),
    })
}
