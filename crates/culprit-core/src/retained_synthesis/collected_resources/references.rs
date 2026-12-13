//! Original archive receipts share one validation path across native point and Activity explanations.
use super::{CapturedOperationalRead, CapturedState, EvidenceCapture, Result, SnapshotDataset, invalid};
use culprit_model::locate_error;
use culprit_protocol::captured_snapshot::{
    CapturedReadBinding, CapturedReadRef, CapturedRecordReference, CapturedStreamRows,
};

use culprit_evidence::original_projection::references::validate_capture;

pub(super) fn captured_read(capture: &EvidenceCapture) -> Result<CapturedReadRef> {
    validate_capture(capture)?;
    let streams = capture
        .families()
        .iter()
        .map(|family| {
            let stream = family.stream();
            let rows = capture.captured_rows(stream).ok_or_else(|| locate_error!(invalid()))?;
            Ok(CapturedStreamRows { stream, rows })
        })
        .collect::<Result<Vec<_>>>()?;
    CapturedReadRef::new(capture.source(), capture.capture().clone(), capture.capture_manifest_sha256().into(), streams)
}

pub fn analysis_reference(
    original: &CapturedReadBinding<'_, crate::telemetry::CollectionDescription>,
    record: &crate::collected_analysis::CollectedAnalysisRecord,
) -> Result<CapturedRecordReference> {
    let ordinal = record.row_ordinal.checked_sub(1).ok_or_else(|| locate_error!(invalid()))?;
    if record.batch_id != record.row.batch_id || record.native_payload_sha256 != record.row.payload_sha256()? {
        return Err(locate_error!(invalid()));
    }
    original.reference(&record.row, ordinal)
}

pub(super) fn operational_read(capture: &EvidenceCapture, dataset: SnapshotDataset) -> Result<CapturedOperationalRead> {
    validate_capture(capture)?;
    CapturedState::sources(capture, dataset)?;
    crate::retained_synthesis::original_projection::operational_read(&capture.verified_original()?)
}
