use super::{EvidenceCapture, Result};
use crate::query_runtime_report::QueryRuntimeFragmentReport;
use culprit_protocol::TelemetryStream;
pub fn query_runtime_fragments_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<QueryRuntimeFragmentReport> {
    roster.require(&capture.source().target.engine())?;
    super::admit_selected(capture, roster)?;
    query_runtime_fragments(capture)
}

pub fn query_runtime_fragments(capture: &EvidenceCapture) -> Result<QueryRuntimeFragmentReport> {
    culprit_core::analysis::query_runtime_fragments::explain(
        &capture.query_history_fragments(TelemetryStream::QueryRuntime)?,
    )
}
