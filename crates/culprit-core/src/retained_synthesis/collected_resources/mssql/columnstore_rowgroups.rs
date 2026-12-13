//! Exact original rows enter the same pure interpretation; no native reader or extra recovery work.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedColumnstoreRowgroupAnalysis;
use crate::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn columnstore_rowgroups(capture: &EvidenceCapture) -> Result<CollectedColumnstoreRowgroupAnalysis> {
    let input =
        CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ColumnstoreRowgroups)))?;
    let rows = input.rows();
    let report = culprit_core::analysis::columnstore_rowgroups::explain(
        culprit_core::analysis::columnstore_rowgroups::ColumnstoreRowgroupEvidence {
            source: capture.source(),
            observations: rows,
            read_complete: capture.is_read_complete(),
        },
    )?;
    Ok(CollectedColumnstoreRowgroupAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
