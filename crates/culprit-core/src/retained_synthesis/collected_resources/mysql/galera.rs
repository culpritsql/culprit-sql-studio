//! Reuse the original OperationalSamples read and pure interpreter; never query current catalog metadata.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedGaleraAnalysis;
use crate::telemetry::NativeDataset;
use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
pub fn galera(capture: &EvidenceCapture) -> Result<CollectedGaleraAnalysis> {
    let inputs = CapturedState::sources(capture, SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::Galera)))?;
    let mut rows = Vec::new();
    for input in inputs {
        rows.extend(input.into_rows());
    }
    let report = culprit_core::analysis::galera::explain(culprit_core::analysis::galera::GaleraEvidence {
        source: capture.source(),
        observations: &rows,
        read_complete: capture.is_read_complete(),
    })?;
    Ok(CollectedGaleraAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
