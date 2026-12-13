//! Authenticated original change-feed rows reuse the same pure explanation as local Outbox replay.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::telemetry::NativeDataset;
use culprit_mssql::operations::change_feed::ChangeFeedReport;
use culprit_mssql_portable::capture::MssqlDataset;
pub fn change_feed(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<Box<ChangeFeedReport>>> {
    let rows =
        CapturedState::sources(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ChangeFeed)))?
            .into_iter()
            .flat_map(CapturedState::into_rows);
    let report =
        culprit_core::telemetry::change_feed_from_original(capture.source(), rows, capture.is_read_complete())?;
    Ok(capture.with_report(Box::new(report)))
}
