//! Receipt validation binds an exact historical position to its authenticated capture.
use super::invalid;
use crate::analytical::evidence::{EvidenceCapture, EvidenceDomain, VerifiedEvidenceRecord};
use culprit_model::{Result, locate_error, time::ObservationBounds, valid_digest};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef};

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
