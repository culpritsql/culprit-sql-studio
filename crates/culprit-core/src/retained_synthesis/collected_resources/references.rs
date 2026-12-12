//! Original archive receipts share one validation path across native point and Activity explanations.
use super::{
    CapturedOperationalRead, CapturedReadBinding, CapturedReadRef, CapturedRecordReference, CapturedSnapshotPosition,
    CapturedState, CapturedStreamRows, DiagnosticCaptureRef, EvidenceCapture, Result, SnapshotDataset, TelemetryRecord,
    invalid,
};
use culprit_model::locate_error;

pub use culprit_evidence::original_projection::references::{
    from_record, selected_record, validate_capture, validate_capture_reference,
};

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
    original: &CapturedReadBinding<'_>,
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
    let mut selected = capture.records().iter().collect::<Vec<_>>();
    selected.sort_by_key(|record| record.row_ordinal());
    let mut positions = Vec::new();
    let mut observations = Vec::new();
    for record in selected {
        let reference = from_record(capture, record)?;
        reference.validate_canonical_record(capture.source(), &record.row().record)?;
        let TelemetryRecord::Operational(row) = &record.row().record else { return Err(locate_error!(invalid())) };
        positions.push(CapturedSnapshotPosition::from_export(record.row(), reference.row_ordinal)?);
        observations.push(row.clone());
    }
    CapturedOperationalRead::captured(
        capture.source().clone(),
        DiagnosticCaptureRef {
            capture: capture.capture().clone(),
            manifest_sha256: capture.capture_manifest_sha256().into(),
            source_scope_id: capture.source().captured_range()?.scope_id,
        },
        positions,
        observations,
        capture.is_read_complete(),
    )
}
