//! Within a capture, each stream position and record ID denotes exactly one original.
//! An independent stream or a later capture may legitimately repeat a record.
use super::{CaptureIdentity, DiagnosticCaptureRef, DiagnosticEvidenceRef};
use std::collections::{HashMap, HashSet};

#[derive(Default)]
pub(crate) struct OriginalReceipts<'a> {
    captures: HashMap<&'a CaptureIdentity, (usize, &'a str, &'a str)>,
    positions: HashMap<(&'a CaptureIdentity, &'a str, u32), (usize, &'a DiagnosticEvidenceRef)>,
    records: HashSet<(&'a CaptureIdentity, &'a str, &'a str)>,
}

impl<'a> OriginalReceipts<'a> {
    /// Indices are local to this walk and follow first occurrence. An exact alias
    /// keeps its original index so different roles can cite the same receipt.
    pub(crate) fn record(&mut self, reference: &'a DiagnosticEvidenceRef) -> Option<usize> {
        let capture = &reference.capture;
        let batch = reference.batch_id.as_str();
        let position = (capture, batch, reference.row_ordinal);
        if let Some((index, prior)) = self.positions.get(&position) {
            return (*prior == reference).then_some(*index);
        }
        if !reference.is_valid() {
            return None;
        }
        self.owner(capture, &reference.manifest_sha256, &reference.source_scope_id)?;
        if !self.records.insert((capture, batch, &reference.record_id)) {
            return None;
        }
        let index = self.positions.len();
        self.positions.insert(position, (index, reference));
        Some(index)
    }

    pub(crate) fn capture(&mut self, receipt: &'a DiagnosticCaptureRef) -> Option<usize> {
        if !receipt.is_valid() {
            return None;
        }
        self.owner(&receipt.capture, &receipt.manifest_sha256, &receipt.source_scope_id)
    }

    fn owner(&mut self, capture: &'a CaptureIdentity, manifest: &'a str, scope: &'a str) -> Option<usize> {
        let next = self.captures.len();
        let (index, saved_manifest, saved_scope) = *self.captures.entry(capture).or_insert((next, manifest, scope));
        (manifest == saved_manifest && scope == saved_scope).then_some(index)
    }
}

impl DiagnosticEvidenceRef {
    /// One manifest and scope per capture, one receipt per stream position and record.
    pub fn are_distinct<'a>(references: impl IntoIterator<Item = &'a Self>) -> bool {
        let mut receipts = OriginalReceipts::default();
        references.into_iter().enumerate().all(|(index, receipt)| receipts.record(receipt) == Some(index))
    }
}
