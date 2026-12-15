//! The native wait family delegates to the same authenticated history converter as runtime fragments.
use super::{EvidenceCapture, Result};
use crate::query_wait_report::QueryWaitFragmentReport;
use culprit_protocol::TelemetryStream;
pub fn query_wait_fragments_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<QueryWaitFragmentReport> {
    roster.require(&capture.source().target.engine())?;
    super::admit_selected(capture, roster)?;
    query_wait_fragments(capture)
}

pub fn query_wait_fragments(capture: &EvidenceCapture) -> Result<QueryWaitFragmentReport> {
    culprit_core::analysis::query_wait_fragments::explain(
        &capture.query_history_fragments(TelemetryStream::QueryWaits)?,
    )
}
