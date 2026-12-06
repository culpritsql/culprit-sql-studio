//! The native wait family delegates to the same authenticated history converter as runtime fragments.
use super::{EvidenceCapture, Result, TelemetryStream};
use crate::query_wait_report::QueryWaitFragmentReport;
pub fn query_wait_fragments(capture: &EvidenceCapture) -> Result<QueryWaitFragmentReport> {
    culprit_core::analysis::query_wait_fragments::explain(&super::query_history_fragments::original(
        capture,
        TelemetryStream::QueryWaits,
    )?)
}
