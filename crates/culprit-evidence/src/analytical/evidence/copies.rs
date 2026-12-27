//! What the archive shows of rows whose originals are private. The archive's digest proves such a copy, as it proves every
//! row. It proves nothing about the original.
use super::{ArchivedCopy, EvidenceDomain, VerifiedEvidenceRecord, decode};
use crate::delivery::{
    evidence::{BatchManifest, RowReceipt},
    recovery::CommittedRange,
};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::DiagnosticEvidenceRef;
use serde_json::{Map, Value};

/// The copies of one read, each with the original that the manifest has at its place.
#[derive(Clone, Debug)]
pub(super) struct ArchivedCopies<Copy>(Vec<(DiagnosticEvidenceRef, Copy)>);

impl<Copy> Default for ArchivedCopies<Copy> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<Copy> ArchivedCopies<Copy> {
    fn at(&self, batch_id: &str, row_ordinal: u32) -> Option<&(DiagnosticEvidenceRef, Copy)> {
        self.0.iter().find(|(original, _)| original.batch_id == batch_id && original.row_ordinal == row_ordinal)
    }

    pub(super) fn of(&self, original: &DiagnosticEvidenceRef) -> Result<Option<&Copy>> {
        match self.at(&original.batch_id, original.row_ordinal) {
            Some((known, _)) if !original.means(known) => Err(locate_error!(invalid())),
            found => Ok(found.map(|(_, copy)| copy)),
        }
    }

    /// False if the archive's row had no room for its copy.
    pub(super) fn read<D: EvidenceDomain<PublicCopy = Copy>>(
        &mut self,
        range: &CommittedRange<D>,
        batch: &BatchManifest,
        values: &Map<String, Value>,
        expected: &RowReceipt,
    ) -> Result<bool> {
        decode::check_header(range, values, expected)?;
        match D::archived_copy(&range.manifest().source, batch.stream, values)? {
            ArchivedCopy::None => {}
            ArchivedCopy::TooLarge => return Ok(false),
            ArchivedCopy::Whole(copy) => self.0.push((original_of(range, batch, expected)?, copy)),
        }
        Ok(true)
    }

    /// A row that came from its original instead has the same copy.
    pub(super) fn add_from<D: EvidenceDomain<PublicCopy = Copy>>(
        &mut self,
        range: &CommittedRange<D>,
        originals: &[VerifiedEvidenceRecord<D::Row>],
    ) -> Result<()> {
        let manifest = range.manifest();
        for original in originals {
            let place = original.row_ordinal().checked_sub(1).ok_or_else(|| locate_error!(invalid()))?;
            if self.at(original.batch_id(), place).is_none()
                && let Some(copy) = D::public_copy(&original.row().record)?
            {
                self.0.push((original.reference(&manifest.source, &manifest.capture_manifest_sha256)?, copy));
            }
        }
        Ok(())
    }
}

/// The manifest knows the original without opening it.
fn original_of<D: EvidenceDomain>(
    range: &CommittedRange<D>,
    batch: &BatchManifest,
    expected: &RowReceipt,
) -> Result<DiagnosticEvidenceRef> {
    let manifest = range.manifest();
    let original = DiagnosticEvidenceRef {
        origin: Default::default(),
        capture: manifest.capture.clone(),
        manifest_sha256: manifest.capture_manifest_sha256.clone().into(),
        source_scope_id: D::captured_range(&manifest.source)?.scope_id,
        stream: batch.stream,
        native_key: expected.native_key.clone(),
        batch_id: batch.batch_id.clone(),
        record_id: expected.record_id.clone().ok_or_else(|| locate_error!(invalid()))?.into(),
        payload_sha256: expected.payload_digest.clone().into(),
        representation_version: expected.key.representation_version,
        row_ordinal: expected.key.row_ordinal.checked_sub(1).ok_or_else(|| locate_error!(invalid()))?,
    };
    original.is_valid().then_some(original).ok_or_else(|| locate_error!(invalid()))
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
