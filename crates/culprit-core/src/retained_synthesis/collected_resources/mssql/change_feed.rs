//! Authenticated original change-feed rows reuse the same pure explanation as local Outbox replay.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedChangeFeedAnalysis;
use crate::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;
pub fn change_feed(capture: &EvidenceCapture) -> Result<CollectedChangeFeedAnalysis> {
    let mut rows = Vec::new();
    for source in
        CapturedState::sources(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ChangeFeed)))?
    {
        rows.extend(source.into_rows());
    }
    let report =
        culprit_core::telemetry::change_feed_from_original(capture.source(), &rows, capture.is_read_complete())?;
    Ok(CollectedChangeFeedAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
