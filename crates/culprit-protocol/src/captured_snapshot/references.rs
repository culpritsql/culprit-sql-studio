//! Selected manifest rows remain distinguishable from omitted streams and empty streams.
//! An unresolved statement has a physical position but cannot become a diagnostic receipt.
use super::{CapturedSource, CapturedStreamRows};
use crate::{
    DiagnosticEvidenceRef, ExportedRecord, RetainedRecord, TelemetryStream, capture_digest,
    custody::canonical::CanonicalRecord, invalid_page as invalid,
};
use culprit_model::{CaptureIdentity, OriginalDigest, Result};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// One original capture/source binding shared by compact positions. Structural validity does not authenticate it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CapturedReadRef {
    pub capture: CaptureIdentity,
    pub manifest_sha256: OriginalDigest,
    pub source_sha256: OriginalDigest,
    pub streams: Vec<CapturedStreamRows>,
}
impl CapturedReadRef {
    /// The owner supplies original manifest counts, never counts inferred from a partial body.
    pub fn new(
        source: &impl CapturedSource,
        capture: CaptureIdentity,
        manifest_sha256: impl Into<OriginalDigest>,
        streams: Vec<CapturedStreamRows>,
    ) -> Result<Self> {
        let source_sha256 = capture_digest(source)?.into();
        let value = Self { capture, manifest_sha256: manifest_sha256.into(), source_sha256, streams };
        value.validate_source(source)?;
        Ok(value)
    }

    pub fn is_valid(&self) -> bool {
        self.capture.is_valid()
            && self.manifest_sha256.is_valid()
            && self.source_sha256.is_valid()
            && !self.streams.is_empty()
            && self.streams.len() <= TelemetryStream::ALL.len()
            && self
                .streams
                .iter()
                .enumerate()
                .all(|(index, stream)| !self.streams[..index].iter().any(|earlier| earlier.stream == stream.stream))
    }

    pub fn captured_rows(&self, stream: TelemetryStream) -> Option<u32> {
        self.streams.iter().find(|selected| selected.stream == stream).map(|selected| selected.rows)
    }

    pub fn validate_source(&self, source: &impl CapturedSource) -> Result<()> {
        self.bind(source).map(|_| ())
    }

    /// Check the descriptor and bind its scope once for all selected original positions.
    pub fn bind<'a, S: CapturedSource>(&'a self, source: &'a S) -> Result<CapturedReadBinding<'a, S>> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let streams = source.selected_streams()?;
        let scope_id = S::Record::receipt_scope_id(source)?;
        let population = S::Record::declared_population(source);
        if capture_digest(source)? != self.source_sha256
            || self.streams.iter().any(|selected| !streams.contains(&selected.stream))
            || population.is_some_and(|native| !native.agrees_with(self.streams.iter().map(|s| (s.stream, s.rows))))
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(CapturedReadBinding { parent: self, source, scope_id })
    }
}

/// A zero-based original stream position. Its batch is derived from the parent capture and this stream.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CapturedPosition {
    pub stream: TelemetryStream,
    pub row_ordinal: u32,
    pub payload_sha256: OriginalDigest,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum CapturedRecordReference {
    Diagnostic {
        reference: Box<DiagnosticEvidenceRef>,
    },
    /// Informational only: the original native row has no resolved semantic record ID.
    Informational {
        position: CapturedPosition,
    },
}
impl CapturedRecordReference {
    /// The caller authenticates the capture and original membership independently. A resolved record never
    /// falls back to an informational position when its diagnostic reference is invalid.
    pub fn from_export<S: CapturedSource>(
        parent: &CapturedReadRef,
        source: &S,
        row: &ExportedRecord<S::Record>,
        row_ordinal: u32,
    ) -> Result<Self> {
        parent.bind(source)?.reference(row, row_ordinal)
    }

    /// Match unchanged original bytes, not a repaired canonical body. This grants no storage authentication,
    /// query totals, native continuity, dispatch permission or incident ownership.
    pub fn validate_canonical_record<S: CapturedSource>(
        &self,
        parent: &CapturedReadRef,
        source: &S,
        record: &S::Record,
    ) -> Result<()> {
        parent.bind(source)?.validate_canonical_record(self, record)
    }

    pub fn stream(&self) -> TelemetryStream {
        match self {
            Self::Diagnostic { reference } => reference.stream,
            Self::Informational { position } => position.stream,
        }
    }

    pub fn row_ordinal(&self) -> u32 {
        match self {
            Self::Diagnostic { reference } => reference.row_ordinal,
            Self::Informational { position } => position.row_ordinal,
        }
    }

    pub fn is_informational(&self) -> bool {
        matches!(self, Self::Informational { .. })
    }
}

/// Borrowing both inputs prevents changing a stream or the manifest while traversing its rows.
pub struct CapturedReadBinding<'a, S> {
    parent: &'a CapturedReadRef,
    source: &'a S,
    scope_id: String,
}

impl<Row: RetainedRecord> ExportedRecord<Row> {
    /// Archive ordinals are one-based. Convert only after matching the stored batch and exact bytes.
    pub fn verified_ordinal(&self, batch_id: &str, one_based: u32, payload_sha256: &str) -> Result<u32> {
        use culprit_model::error_detail::DeliveryProblem;
        let ordinal =
            one_based.checked_sub(1).ok_or_else(|| culprit_model::locate_error!(DeliveryProblem::Integrity.error()))?;
        if batch_id != self.batch_id || self.payload_sha256()? != payload_sha256 {
            return Err(culprit_model::locate_error!(DeliveryProblem::Integrity.error()));
        }
        Ok(ordinal)
    }
}

impl<S: CapturedSource> CapturedReadBinding<'_, S> {
    pub fn analysis_reference(
        &self,
        record: &crate::CollectedAnalysisRecord<ExportedRecord<S::Record>>,
    ) -> Result<CapturedRecordReference> {
        let ordinal =
            record.row.verified_ordinal(&record.batch_id, record.row_ordinal, &record.native_payload_sha256)?;
        self.reference(&record.row, ordinal)
    }

    pub fn reference(&self, row: &ExportedRecord<S::Record>, row_ordinal: u32) -> Result<CapturedRecordReference> {
        let stream = row.record.stream();
        self.validate_position(stream, row_ordinal)?;
        if row.capture != self.parent.capture {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.canonical_reference(CanonicalRecord::from_export(self.source, row)?, stream, row_ordinal)
    }

    pub fn validate_canonical_record(&self, reference: &CapturedRecordReference, record: &S::Record) -> Result<()> {
        if self.expected_reference(record, reference.stream(), reference.row_ordinal())? != *reference {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(())
    }

    pub(super) fn validate_diagnostic(&self, reference: &DiagnosticEvidenceRef, record: &S::Record) -> Result<()> {
        let expected = self.expected_reference(record, reference.stream, reference.row_ordinal)?;
        if !matches!(expected, CapturedRecordReference::Diagnostic { reference: original } if *original == *reference) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(())
    }

    fn expected_reference(
        &self,
        record: &S::Record,
        stream: TelemetryStream,
        ordinal: u32,
    ) -> Result<CapturedRecordReference> {
        self.validate_position(stream, ordinal)?;
        if stream != record.stream() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let canonical = CanonicalRecord::reconstruct(self.source, &self.parent.capture, record)?;
        self.canonical_reference(canonical, stream, ordinal)
    }

    fn validate_position(&self, stream: TelemetryStream, ordinal: u32) -> Result<()> {
        if self.parent.captured_rows(stream).is_none_or(|rows| ordinal >= rows) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(())
    }

    fn canonical_reference(
        &self,
        canonical: CanonicalRecord<S::Record>,
        stream: TelemetryStream,
        row_ordinal: u32,
    ) -> Result<CapturedRecordReference> {
        if canonical.is_informational() {
            return Ok(CapturedRecordReference::Informational {
                position: CapturedPosition { stream, row_ordinal, payload_sha256: canonical.payload_sha256().into() },
            });
        }
        let reference = canonical.reference(self.source, &self.scope_id, &self.parent.manifest_sha256, row_ordinal)?;
        Ok(CapturedRecordReference::Diagnostic { reference: Box::new(reference) })
    }
}
