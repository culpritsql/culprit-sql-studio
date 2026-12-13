//! One structural receipt for an unchanged original. The source owner reconstructs
//! its native export. Capture and manifest authentication stay with the caller.
use super::{DiagnosticEvidenceRef, ExportedRecord, RetainedRecord, invalid};
use culprit_model::{CaptureIdentity, Result, plan::digest};

/// Only a record checked against its exact original bytes can issue a diagnostic receipt.
pub(crate) struct CanonicalRecord<Row> {
    row: ExportedRecord<Row>,
    payload_sha256: String,
}

impl<Row: RetainedRecord> CanonicalRecord<Row> {
    pub(crate) fn from_export(source: &Row::Source, supplied: &ExportedRecord<Row>) -> Result<Self> {
        let canonical = Self::reconstruct(source, &supplied.capture, &supplied.record)?;
        if canonical.row != *supplied {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(canonical)
    }

    pub(crate) fn reconstruct(source: &Row::Source, capture: &CaptureIdentity, record: &Row) -> Result<Self> {
        if !record.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let row = Row::reconstruct_export(source, capture, record.clone())?;
        if row.capture != *capture || row.record != *record {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let bytes = serde_json::to_vec(&row).map_err(|_| culprit_model::locate_error!(invalid()))?;
        let original = serde_json::to_vec(record).map_err(|_| culprit_model::locate_error!(invalid()))?;
        // Numeric equality alone cannot establish that the exported bytes were left intact.
        if !exported_bytes_end_with_record(&bytes, &original) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(Self { row, payload_sha256: digest(&bytes) })
    }

    pub(crate) fn payload_sha256(&self) -> &str {
        &self.payload_sha256
    }

    pub(crate) fn is_informational(&self) -> bool {
        self.row.record_id.is_none() && self.row.record.measurement_references_resolved() == Some(false)
    }

    pub(crate) fn reference(
        self,
        source: &Row::Source,
        scope_id: &str,
        manifest_sha256: &str,
        row_ordinal: u32,
    ) -> Result<DiagnosticEvidenceRef> {
        if Row::declared_population(source).is_some_and(|population| row_ordinal >= population.rows) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let row = self.row;
        let reference = DiagnosticEvidenceRef {
            capture: row.capture,
            manifest_sha256: manifest_sha256.into(),
            source_scope_id: scope_id.into(),
            stream: row.record.stream(),
            native_key: row.record.native_identity(),
            batch_id: row.batch_id,
            record_id: row.record_id.ok_or_else(|| culprit_model::locate_error!(invalid()))?,
            payload_sha256: self.payload_sha256,
            representation_version: row.representation_version,
            row_ordinal,
        };
        reference.is_valid().then_some(reference).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }
}

impl DiagnosticEvidenceRef {
    pub fn from_export<Row: RetainedRecord>(
        source: &Row::Source,
        manifest_sha256: &str,
        row: &ExportedRecord<Row>,
        row_ordinal: u32,
    ) -> Result<Self> {
        CanonicalRecord::from_export(source, row)?.reference(
            source,
            &Row::receipt_scope_id(source)?,
            manifest_sha256,
            row_ordinal,
        )
    }

    /// Check the canonical binding without repairing the caller's record. Authentication
    /// of the capture and manifest remains the caller's responsibility.
    pub fn validate_canonical_record<Row: RetainedRecord>(&self, source: &Row::Source, record: &Row) -> Result<()> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let canonical = CanonicalRecord::reconstruct(source, &self.capture, record)?;
        if canonical.payload_sha256() != self.payload_sha256
            || canonical.reference(source, &Row::receipt_scope_id(source)?, &self.manifest_sha256, self.row_ordinal)?
                != *self
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(())
    }
}

fn exported_bytes_end_with_record(exported_bytes: &[u8], record_bytes: &[u8]) -> bool {
    const FIELD_PREFIX: &[u8] = b",\"record\":";
    let suffix_len = FIELD_PREFIX.len() + record_bytes.len() + 1;
    exported_bytes.len() > suffix_len
        && exported_bytes.last() == Some(&b'}')
        && &exported_bytes[exported_bytes.len() - suffix_len..exported_bytes.len() - record_bytes.len() - 1]
            == FIELD_PREFIX
        && &exported_bytes[exported_bytes.len() - record_bytes.len() - 1..exported_bytes.len() - 1] == record_bytes
}
