//! Original positions bind exact exported bytes. A partial reconstruction cannot
//! change the declared population or invent an identity for an unresolved row.
use crate::{
    CollectionBudget, DiagnosticCaptureRef, DiagnosticEvidenceRef, ExportedRecord, RetainedRecord, TelemetryStream,
    capture_digest, custody::canonical::CanonicalRecord, invalid_page as invalid,
};
use culprit_model::{OriginalDigest, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

pub mod history;
pub mod population;
mod read;
pub use read::{
    CapturedPopulation, CapturedSnapshotRead, HeaderSource, OperationalSource, VerifiedPopulation, VerifiedSnapshotRead,
};
mod references;
pub use references::{CapturedPosition, CapturedReadBinding, CapturedReadRef, CapturedRecordReference};

/// The host interprets the source's native collection and the admitted capture envelope.
/// Single-stream snapshots and multi-stream reads use the same canonical record contract.
pub trait CapturedSource: Serialize + culprit_model::EngineOwners<culprit_model::EngineId> {
    type Record: RetainedRecord<Source = Self>;
    fn selected_streams(&self) -> Result<&[TelemetryStream]>;
    fn snapshot_population(&self) -> Result<CapturedStreamRows>;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CapturedStreamRows {
    pub stream: TelemetryStream,
    /// Original selected manifest population, independent of how many rows were reconstructed.
    pub rows: u32,
}

impl CapturedStreamRows {
    /// Omitted streams supply no evidence. A selected stream must occur once
    /// with its native population, even if a body or an entire batch is missing.
    pub fn agrees_with(&self, selected: impl IntoIterator<Item = (TelemetryStream, u32)>) -> bool {
        let mut matching = selected.into_iter().filter(|(stream, _)| *stream == self.stream);
        matching.next().is_none_or(|(_, rows)| rows == self.rows && matching.next().is_none())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CapturedSnapshotPosition {
    pub row_ordinal: u32,
    pub payload_sha256: OriginalDigest,
}
impl CapturedSnapshotPosition {
    pub fn from_export<Row: Serialize>(row: &ExportedRecord<Row>, row_ordinal: u32) -> Result<Self> {
        Ok(Self { row_ordinal, payload_sha256: row.payload_sha256()?.into() })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CapturedSnapshotOrigin {
    pub capture: DiagnosticCaptureRef,
    pub source_sha256: OriginalDigest,
    pub positions: Vec<CapturedSnapshotPosition>,
    /// Sharing hid a field of some rows. Their digests are those of the copy, and `capture` names the original.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(optional, as = "Option<bool>")]
    pub shared_copy: bool,
}
impl CapturedSnapshotOrigin {
    /// Compute a structural descriptor binding. This does not authenticate the manifest or original positions.
    pub fn captured(
        source: &impl CapturedSource,
        capture: DiagnosticCaptureRef,
        positions: Vec<CapturedSnapshotPosition>,
    ) -> Result<Self> {
        Ok(Self { capture, source_sha256: capture_digest(source)?.into(), positions, shared_copy: false })
    }

    pub fn validate<S: CapturedSource>(
        &self,
        source: &S,
        rows: impl IntoIterator<Item = S::Record>,
        read_complete: bool,
    ) -> Result<()> {
        self.visit_rows(source, rows, read_complete, |_| {})
    }

    pub fn references<S: CapturedSource>(
        &self,
        source: &S,
        rows: impl IntoIterator<Item = S::Record>,
        read_complete: bool,
    ) -> Result<Vec<DiagnosticEvidenceRef>> {
        let mut result = Vec::new();
        self.visit_rows(source, rows, read_complete, |reference| result.push(reference))?;
        Ok(result)
    }

    fn visit_rows<S: CapturedSource>(
        &self,
        source: &S,
        rows: impl IntoIterator<Item = S::Record>,
        read_complete: bool,
        mut visit: impl FnMut(DiagnosticEvidenceRef),
    ) -> Result<()> {
        let stream = self.validate_positions(source, read_complete)?;
        let is_a_copy = self.are_digests_withheld();
        let mut rows = rows.into_iter();
        for position in &self.positions {
            let row = rows.next().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
            if row.stream() != stream {
                return Err(culprit_model::locate_error!(invalid()));
            }
            let canonical = CanonicalRecord::reconstruct(source, &self.capture.capture, &row)?;
            if is_a_copy {
                let scope = &self.capture.source_scope_id;
                visit(canonical.reference_without_digests(source, scope, position.row_ordinal)?);
                continue;
            }
            if canonical.payload_sha256() != position.payload_sha256 {
                return Err(culprit_model::locate_error!(invalid(), "telemetry.captured_snapshot.payload_digest"));
            }
            visit(canonical.reference(
                source,
                &self.capture.source_scope_id,
                &self.capture.manifest_sha256,
                position.row_ordinal,
            )?);
        }
        if rows.next().is_some() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(())
    }

    /// Whether this is from the copy of a reader without the originals. All digests are withheld there, never only some. So
    /// nothing shows that its rows are the ones that were read. They still have to fit the capture that they name.
    fn are_digests_withheld(&self) -> bool {
        self.capture.manifest_sha256.is_withheld()
            && self.source_sha256.is_withheld()
            && self.positions.iter().all(|position| position.payload_sha256.is_withheld())
    }

    fn has_its_digests(&self, source: &impl CapturedSource) -> Result<bool> {
        Ok(self.capture.is_valid()
            && self.source_sha256.is_valid()
            && self.positions.iter().all(|position| position.payload_sha256.is_valid())
            && capture_digest(source)? == self.source_sha256)
    }

    fn validate_positions<S: CapturedSource>(&self, source: &S, read_complete: bool) -> Result<TelemetryStream> {
        let CapturedStreamRows { stream, rows: records } = source.snapshot_population()?;
        let mut ordinals = BTreeSet::new();
        if !self.capture.can_be_opened()
            || !(self.are_digests_withheld() || self.has_its_digests(source)?)
            || S::Record::receipt_scope_id(source)? != self.capture.source_scope_id
            || self.positions.len() > CollectionBudget::upper_limits().max_snapshot_rows as usize
            || self
                .positions
                .iter()
                .any(|position| position.row_ordinal >= records || !ordinals.insert(position.row_ordinal))
            || read_complete && self.positions.len() != records as usize
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(stream)
    }
}
