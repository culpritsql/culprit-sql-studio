//! Portable metadata for the selected retained evidence.
use culprit_evidence::analytical::evidence::EvidenceReadMetrics;
pub use culprit_protocol::{CollectedAnalysisRecord, CollectedEvidenceContext, CollectedEvidenceMetrics};

pub fn read_metrics(metrics: &EvidenceReadMetrics) -> CollectedEvidenceMetrics {
    CollectedEvidenceMetrics {
        selected_rows: metrics.selected_rows,
        queries: metrics.queries,
        pages: metrics.pages,
        returned_rows: metrics.returned_rows,
        response_bytes: metrics.response_bytes,
        proof_bytes: metrics.proof_bytes,
        recovery_objects: metrics.recovery_objects,
        recovery_bytes: metrics.recovery_bytes,
    }
}
