//! A source answer needs a fresh result capture for this exact question and original.
//! Individual readers still prove their native payload, admissible rows and timing.
use crate::telemetry::source_read::{SourceReadExecutionScope, SourceReadFocus, SourceReadQuestion, invalid};
use crate::telemetry::{
    CollectionDescription, ExportedRecord, SnapshotCaptureHeader, SourceObservation, StateSnapshotDescription,
    TelemetryRecord,
};
use culprit_model::Result;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext};

pub(in crate::telemetry::source_read) struct SourceReadSnapshot<'a> {
    pub snapshot: &'a StateSnapshotDescription,
    pub context: &'a NativeReadContext,
    source: &'a CollectionDescription,
    capture: &'a DiagnosticCaptureRef,
}

impl SourceReadFocus {
    pub(in crate::telemetry::source_read) fn snapshot_result<'a>(
        &self,
        expected: SourceReadQuestion,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &'a CollectionDescription,
        capture: &'a DiagnosticCaptureRef,
    ) -> Result<SourceReadSnapshot<'a>> {
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(header)),
            scope: Some(_),
        } = &source.observation
        else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        if self.question != expected || source.observation.source_read_question() != Some(expected) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let execution = SourceReadExecutionScope::from_context(expected, &header.execution)?;
        if !self.matches_basis(original_source, original, &execution)
            || !source.partition_is_consistent()
            || !source.observation.covers_request()
            || header.focus_key != self.key()?
            || !capture.is_valid()
            || capture.capture == self.basis.capture
            || source.captured_range()?.scope_id != capture.source_scope_id
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(SourceReadSnapshot { snapshot, context: &header.execution, source, capture })
    }
}

impl SourceReadSnapshot<'_> {
    /// Canonical validation reconstructs an export. Also verify the actual supplied envelope.
    pub fn record<'r>(&self, receipt: &DiagnosticEvidenceRef, row: &'r ExportedRecord) -> Result<&'r TelemetryRecord> {
        if receipt.capture_ref() != *self.capture || row.capture != receipt.capture || row.batch_id != receipt.batch_id
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        receipt.validate_canonical_record(self.source, &row.record)?;
        if row.payload_sha256()? != receipt.payload_sha256 {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(&row.record)
    }

    pub fn point<'r>(
        &self,
        receipt: &DiagnosticEvidenceRef,
        row: &'r ExportedRecord,
    ) -> Result<&'r crate::Observation> {
        let TelemetryRecord::Operational(point) = self.record(receipt, row)? else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        Ok(point)
    }
}
