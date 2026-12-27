//! One structural receipt for an unchanged original. The source owner reconstructs
//! its native export. Capture and manifest authentication stay with the caller.
use super::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, ExportedRecord, RetainedRecord, invalid,
    original_receipts::OriginalReceipts, require_capture_owner,
};
use culprit_model::{CaptureIdentity, Result, advice_sql::for_the_store};
use serde::Serialize;
use std::io::{self, Write};

/// A caller-supplied receipt and its original, kept together before choosing a native view.
/// The caller authenticates the manifest. This proof checks the declared input and exact record bytes.
pub struct DiagnosticOriginalRow<'a, Row> {
    pub reference: &'a DiagnosticEvidenceRef,
    pub record: &'a Row,
}

/// A complete diagnostic input from a single authenticated capture. History streams may have
/// no declared row count. The caller still authenticates their manifest and stream lengths.
pub struct DiagnosticOriginals<'a, Row: RetainedRecord> {
    source: &'a Row::Source,
    input: &'a DiagnosticCaptureRef,
    rows: &'a [DiagnosticOriginalRow<'a, Row>],
}

impl<'a, Row: RetainedRecord> DiagnosticOriginals<'a, Row> {
    pub fn new(
        source: &'a Row::Source,
        input: &'a DiagnosticCaptureRef,
        rows: &'a [DiagnosticOriginalRow<'a, Row>],
    ) -> Result<Self> {
        let population = Row::declared_population(source);
        if !input.is_valid()
            || population.as_ref().is_some_and(|declared| declared.rows as usize != rows.len())
            || Row::receipt_scope_id(source)? != input.source_scope_id
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        if rows.is_empty() {
            require_capture_owner(source, &Row::source_owner(source))?;
        }
        let mut receipts = OriginalReceipts::default();
        for (index, row) in rows.iter().enumerate() {
            let reference = row.reference;
            if !reference.belongs_to(input)
                || population.as_ref().is_some_and(|declared| !reference.is_for_stream(declared.stream))
                || receipts.record(reference) != Some(index)
            {
                return Err(culprit_model::locate_error!(invalid()));
            }
            reference.validate_reference(
                source,
                &input.source_scope_id,
                CanonicalRecord::reconstruct(source, &input.capture, row.record)?,
            )?;
        }
        Ok(Self { source, input, rows })
    }

    pub fn input(&self) -> &'a DiagnosticCaptureRef {
        self.input
    }

    pub fn source(&self) -> &'a Row::Source {
        self.source
    }
    pub fn rows(&self) -> &'a [DiagnosticOriginalRow<'a, Row>] {
        self.rows
    }
}

impl<'a, Row: RetainedRecord> DiagnosticOriginalRow<'a, Row> {
    /// A zero-or-one point is empty only when the original stream declared no records.
    /// A present point must be the sole original, in its own stream at position zero.
    pub fn point<'r>(source: &Row::Source, input: &DiagnosticCaptureRef, rows: &'r [Self]) -> Result<Option<&'r Self>> {
        if rows.len() > 1 || Row::declared_population(source).is_none() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        DiagnosticOriginals::new(source, input, rows)?;
        Ok(rows.first())
    }

    pub fn verify(&self, source: &Row::Source, input: &DiagnosticCaptureRef) -> Result<&'a Row> {
        if !self.reference.belongs_to(input) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.reference.validate_canonical_record(source, self.record)?;
        Ok(self.record)
    }
}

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
        let row = Row::export(source, capture, record.clone())?;
        if row.capture != *capture {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Self::checked_payload(row, record)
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
        let reference = self.place(source, scope_id, manifest_sha256, row_ordinal)?;
        reference.is_valid().then_some(reference).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }

    /// For a row of a copy without digests. The ones that could be made here would cover the row as the copy shows it.
    pub(crate) fn reference_without_digests(
        self,
        source: &Row::Source,
        scope_id: &str,
        row_ordinal: u32,
    ) -> Result<DiagnosticEvidenceRef> {
        let reference = self.place(source, scope_id, "", row_ordinal)?.without_digests();
        reference.can_be_opened().then_some(reference).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }

    fn place(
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
        Ok(DiagnosticEvidenceRef {
            origin: Default::default(),
            capture: row.capture,
            manifest_sha256: manifest_sha256.into(),
            source_scope_id: scope_id.into(),
            stream: row.record.stream(),
            native_key: row.record.native_identity(),
            batch_id: row.batch_id,
            record_id: row.record_id.ok_or_else(|| culprit_model::locate_error!(invalid()))?,
            payload_sha256: self.payload_sha256.into(),
            representation_version: row.representation_version,
            row_ordinal,
        })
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

    /// The caller supplied an envelope as well as a record. Compare both against
    /// the same native reconstruction without serializing the supplied row again.
    pub fn validate_export<Row: RetainedRecord>(&self, source: &Row::Source, row: &ExportedRecord<Row>) -> Result<()> {
        self.validate_export_in_scope(source, &Row::receipt_scope_id(source)?, row)
    }

    pub(super) fn validate_export_in_scope<Row: RetainedRecord>(
        &self,
        source: &Row::Source,
        scope_id: &str,
        row: &ExportedRecord<Row>,
    ) -> Result<()> {
        if row.capture != self.capture || !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.validate_reference(source, scope_id, CanonicalRecord::from_export(source, row)?)
    }

    /// Check the canonical binding without repairing the caller's record. Authentication
    /// of the capture and manifest remains the caller's responsibility.
    pub fn validate_canonical_record<Row: RetainedRecord>(&self, source: &Row::Source, record: &Row) -> Result<()> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.validate_reference(
            source,
            &Row::receipt_scope_id(source)?,
            CanonicalRecord::reconstruct(source, &self.capture, record)?,
        )
    }

    fn validate_reference<Row: RetainedRecord>(
        &self,
        source: &Row::Source,
        scope_id: &str,
        canonical: CanonicalRecord<Row>,
    ) -> Result<()> {
        if canonical.payload_sha256() != self.payload_sha256
            || canonical.reference(source, scope_id, &self.manifest_sha256, self.row_ordinal)? != *self
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(())
    }
}

impl<Row: Serialize + PartialEq> CanonicalRecord<Row> {
    /// Compare the record itself before hashing its envelope. A numeric comparison loses
    /// the sign of zero, and record position within the envelope is not part of this check.
    fn checked_payload(row: ExportedRecord<Row>, supplied: &Row) -> Result<Self> {
        if row.record != *supplied {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let encoded = for_the_store(|| serde_json::value::to_raw_value(&row.record))
            .map_err(|_| culprit_model::locate_error!(invalid()))?;
        ExactBytes(encoded.get().as_bytes()).verify(supplied)?;
        // The envelope borrows the exact validated encoding. Its metadata and native row
        // move back into the receipt without cloning or re-encoding the native payload.
        let (envelope, record) = row.replace_record(encoded.as_ref());
        let payload_sha256 = envelope.payload_sha256()?;
        let (row, _) = envelope.replace_record(record);
        Ok(Self { row, payload_sha256 })
    }
}

impl<Row> ExportedRecord<Row> {
    fn replace_record<Other>(self, record: Other) -> (ExportedRecord<Other>, Row) {
        let Self { format_version, representation_version, capture, batch_id, record_id, record: original } = self;
        (ExportedRecord { format_version, representation_version, capture, batch_id, record_id, record }, original)
    }
}

/// Compare the supplied serialization incrementally. Never retain the second representation or an error payload.
struct ExactBytes<'a>(&'a [u8]);

impl ExactBytes<'_> {
    fn verify(mut self, value: &impl Serialize) -> Result<()> {
        for_the_store(|| serde_json::to_writer(&mut self, value))
            .map_err(|_| culprit_model::locate_error!(invalid()))?;
        if !self.0.is_empty() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(())
    }
}

impl Write for ExactBytes<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self.0.strip_prefix(bytes).ok_or(io::ErrorKind::InvalidData)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope<Row>(record: Row) -> ExportedRecord<Row> {
        ExportedRecord {
            format_version: crate::EXPORT_FORMAT_VERSION,
            representation_version: crate::REPRESENTATION_VERSION,
            capture: CaptureIdentity { observation_id: "source".into(), revision: None },
            batch_id: "batch".into(),
            record_id: Some("record".into()),
            record,
        }
    }

    #[test]
    fn exact_record_proof_checks_signed_zero_and_both_length_mismatches() {
        assert_eq!(0.0, -0.0);
        assert!(CanonicalRecord::checked_payload(envelope(-0.0), &0.0).is_err());
        assert!(CanonicalRecord::checked_payload(envelope(0.0), &-0.0).is_err());
        assert!(ExactBytes(b"123").verify(&12).is_err());
        assert!(ExactBytes(b"12").verify(&123).is_err());
    }

    #[test]
    fn verified_payload_preserves_the_original_encoding_and_digest_of_nested_rows() {
        let value = (["é", "日本語", "line\n\"\\", &"x".repeat(8193)], -0.0, 9_007_199_254_740_993_u64);
        let row = envelope(value);
        let expected = culprit_model::Digest::sha256(&serde_json::to_vec(&row).unwrap());
        let canonical = CanonicalRecord::checked_payload(row, &value).unwrap();
        assert_eq!(canonical.payload_sha256, expected.as_str());
        assert_eq!(canonical.row.record, value);
    }
}
