//! Receipt validation binds an exact historical position to its authenticated capture.
use super::{ExportProjection, OriginalProjection, OriginalProjectionRecord, invalid};
use crate::analytical::evidence::{EvidenceCapture, EvidenceDomain, VerifiedEvidenceRecord};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error, time::ObservationBounds, valid_digest};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, ExportedRecord, RetainedRecord, TelemetryStream};

pub fn validate_capture<D: EvidenceDomain>(capture: &EvidenceCapture<D>) -> Result<()> {
    if !valid_digest(capture.range_id())
        || !valid_digest(capture.recovery_manifest_sha256())
        || !valid_digest(capture.capture_manifest_sha256())
        || ObservationBounds::new(capture.collected_from(), capture.collected_until()).is_none()
    {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

/// An authenticated whole-capture pointer uses the original scope even after a partial selection.
pub fn from_capture<D: EvidenceDomain>(capture: &EvidenceCapture<D>) -> Result<DiagnosticCaptureRef> {
    validate_capture(capture)?;
    Ok(DiagnosticCaptureRef {
        capture: capture.capture().clone(),
        manifest_sha256: capture.capture_manifest_sha256().into(),
        source_scope_id: D::captured_range(capture.source())?.scope_id,
    })
}
pub fn from_record<D: EvidenceDomain>(
    capture: &EvidenceCapture<D>,
    record: &VerifiedEvidenceRecord<D::Row>,
) -> Result<DiagnosticEvidenceRef> {
    if record.row().capture != *capture.capture() {
        return Err(locate_error!(invalid()));
    }
    record.reference(capture.source(), capture.capture_manifest_sha256())
}

/// An exact historical pointer must match the independently authenticated original, never a latest same-name source.
pub fn validate_capture_reference<D: EvidenceDomain>(
    capture: &EvidenceCapture<D>,
    reference: &DiagnosticCaptureRef,
) -> Result<()> {
    validate_capture(capture)?;
    if !reference.is_valid()
        || capture.capture() != &reference.capture
        || capture.capture_manifest_sha256() != reference.manifest_sha256
        || D::captured_range(capture.source())?.scope_id != reference.source_scope_id
    {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

/// A read gap may withhold this row; an actually returned different row at its original position is an integrity error.
pub fn selected_record<'a, D: EvidenceDomain>(
    capture: &'a EvidenceCapture<D>,
    reference: &DiagnosticEvidenceRef,
) -> Result<Option<&'a VerifiedEvidenceRecord<D::Row>>> {
    if !reference.is_valid() {
        return Err(locate_error!(invalid()));
    }
    validate_capture_reference(capture, &reference.capture_ref())?;
    if capture.captured_rows(reference.stream).is_none_or(|count| reference.row_ordinal >= count) {
        return Err(locate_error!(invalid()));
    }
    for record in capture.records() {
        if record.batch_id() == reference.batch_id && record.row_ordinal().checked_sub(1) == Some(reference.row_ordinal)
        {
            if from_record(capture, record)? != *reference {
                return Err(locate_error!(invalid()));
            }
            return Ok(Some(record));
        }
    }
    Ok(None)
}

type SelectedRows<'a, Row> = Vec<&'a OriginalProjectionRecord<'a, ExportedRecord<Row>>>;

/// Order one selected stream by the original zero-based ordinal. A gap can withhold positions,
/// but cannot renumber them, supply another capture's row, or turn a missing stream into an empty one.
pub fn ordered_stream<Row: RetainedRecord>(
    original: &dyn OriginalProjection<ExportProjection<Row>>,
    stream: TelemetryStream,
) -> Result<SelectedRows<'_, Row>> {
    if !original.selected_streams().any(|selected| selected == stream) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let count = original.captured_rows(stream).ok_or_else(|| locate_error!(invalid()))?;
    let mut selected = original.records().iter().filter(|row| row.row().record.stream() == stream).collect::<Vec<_>>();
    selected.sort_unstable_by_key(|row| row.row_ordinal());
    if (original.is_read_complete() && selected.len() != count as usize)
        || selected.windows(2).any(|pair| pair[0].row_ordinal() == pair[1].row_ordinal())
    {
        return Err(locate_error!(invalid()));
    }
    for row in &selected {
        let export = row.row();
        if row.row_ordinal() >= count
            || export.capture != *original.capture()
            || export.payload_sha256()? != row.native_payload_sha256()
        {
            return Err(locate_error!(invalid()));
        }
    }
    Ok(selected)
}
