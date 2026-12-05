//! Both archived-analysis views retain the same authenticated capture and native-row identity.
use crate::evidence::EvidenceCapture;
use crate::evidence::NativeProjection;
use crate::evidence::VerifiedOriginal;
use culprit_evidence::analytical::evidence::EvidenceReadMetrics;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_evidence::original_projection::OriginalProjectionTypes;
use culprit_evidence::original_projection::admit_records_in;
use culprit_evidence::original_projection::validate_native_records;
use culprit_model::{Result, Roster};
use culprit_protocol::{CollectedAnalysisRecord, CollectedEvidenceContext, CollectedEvidenceMetrics};

type Context = CollectedEvidenceContext<
    <NativeProjection as OriginalProjectionTypes>::Source,
    <NativeProjection as OriginalProjectionTypes>::Row,
>;

/// Use the same verified original for context and native interpretation. A read gap stays in the context
/// even if the native projection has no rows to report.
pub(crate) fn verified_in<'a>(
    capture: &'a EvidenceCapture,
    roster: &Roster,
) -> Result<(Context, VerifiedOriginal<'a>)> {
    let original = capture.verified_original()?;
    let records = || original.records().iter().map(|record| record.row());
    validate_native_records(original.source(), records())?;
    admit_records_in(original.source(), records(), roster)?;
    Ok((from_capture(capture), original))
}

pub fn from_capture(capture: &EvidenceCapture) -> Context {
    CollectedEvidenceContext {
        range_id: capture.range_id().into(),
        recovery_manifest_sha256: capture.recovery_manifest_sha256().into(),
        capture_manifest_sha256: capture.capture_manifest_sha256().into(),
        source: capture.source().clone(),
        capture: capture.capture().clone(),
        collected_from: capture.collected_from().into(),
        collected_until: capture.collected_until().into(),
        selected_streams: capture.families().iter().map(|family| family.stream()).collect(),
        read_gaps: capture.gaps().to_vec(),
        metrics: read_metrics(capture.metrics()),
        records: capture
            .records()
            .iter()
            .map(|record| CollectedAnalysisRecord {
                batch_id: record.batch_id().into(),
                row_ordinal: record.row_ordinal(),
                native_payload_sha256: record.native_payload_sha256().into(),
                row: record.row().clone(),
            })
            .collect(),
    }
}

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
