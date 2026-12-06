//! Authenticated original change-feed rows reuse the same pure explanation as local Outbox replay.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedChangeFeedAnalysis;
use crate::telemetry::MssqlDataset;
pub fn change_feed(capture: &EvidenceCapture) -> Result<CollectedChangeFeedAnalysis> {
    let mut rows = Vec::new();
    for source in CapturedState::sources(capture, SnapshotDataset::Mssql(MssqlDataset::ChangeFeed))? {
        rows.extend(source.rows()?);
    }
    let report =
        culprit_core::analysis::change_feed::explain(culprit_core::analysis::change_feed::ChangeFeedEvidence {
            source: capture.source(),
            observations: &rows,
            read_complete: capture.is_read_complete(),
        })?;
    Ok(CollectedChangeFeedAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report: Box::new(report),
    })
}
