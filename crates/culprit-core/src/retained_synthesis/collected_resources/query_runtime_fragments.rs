use super::{EvidenceCapture, Result, TelemetryStream, query_history_fragments};
use crate::query_runtime_report::QueryRuntimeFragmentReport;
pub fn query_runtime_fragments(capture: &EvidenceCapture) -> Result<QueryRuntimeFragmentReport> {
    culprit_core::analysis::query_runtime_fragments::explain(&super::query_history_fragments::original(
        capture,
        TelemetryStream::QueryRuntime,
    )?)
}
