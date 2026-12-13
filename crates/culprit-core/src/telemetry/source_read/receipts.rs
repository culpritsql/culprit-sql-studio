//! A canonical record alone cannot authenticate a separately supplied export envelope.
use super::{
    ActivityRequestFocus, CollectionDescription, DiagnosticEvidenceRef, ExportedRecord, Result, TelemetryRecord,
    invalid,
};
use crate::telemetry::DiagnosticEpisode;

fn verify_envelope(receipt: &DiagnosticEvidenceRef, row: &ExportedRecord) -> Result<()> {
    if row.capture != receipt.capture
        || row.batch_id != receipt.batch_id
        || row.payload_sha256()? != receipt.payload_sha256
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    Ok(())
}

pub(super) fn verify_export(
    source: &CollectionDescription,
    receipt: &DiagnosticEvidenceRef,
    row: &ExportedRecord,
) -> Result<()> {
    receipt.validate_canonical_record(source, &row.record)?;
    verify_envelope(receipt, row)
}

impl DiagnosticEpisode {
    pub(super) fn request_from_activity_export(
        &self,
        source: &CollectionDescription,
        receipt: &DiagnosticEvidenceRef,
        row: &ExportedRecord,
    ) -> Result<Option<ActivityRequestFocus>> {
        let TelemetryRecord::Activity(observation) = &row.record else { return Ok(None) };
        verify_envelope(receipt, row)?;
        // The episode verifies the canonical activity record and its scope together.
        self.original_request_focus(source, observation, receipt)
    }
}
