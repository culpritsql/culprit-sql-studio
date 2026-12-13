//! Reuse the original OperationalSamples read and pure interpreter; never query current catalog metadata.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedGroupReplicationAnalysis;
use crate::telemetry::NativeDataset;
use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
pub fn group_replication(capture: &EvidenceCapture) -> Result<CollectedGroupReplicationAnalysis> {
    let inputs =
        CapturedState::sources(capture, SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::GroupReplication)))?;
    let mut rows = Vec::new();
    for input in inputs {
        rows.extend(input.into_rows());
    }
    let report = culprit_core::analysis::group_replication::explain(
        culprit_core::analysis::group_replication::GroupReplicationEvidence {
            source: capture.source(),
            observations: &rows,
            read_complete: capture.is_read_complete(),
        },
    )?;
    Ok(CollectedGroupReplicationAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
