//! One validated manifest snapshot yields locators only for exact source-owned native definition references.
use super::*;
use crate::delivery::{evidence::BatchManifest, recovery::CommittedRange};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::{DefinitionContentKind, DiagnosticEvidenceRef, NativeRecordIdentity, TelemetryStream};
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub struct EvidenceDefinitionLink<D: EvidenceDomain> {
    from: DiagnosticEvidenceRef,
    kind: DefinitionContentKind,
    reference: Option<DiagnosticEvidenceRef>,
    expected: D::DefinitionBinding,
}
impl<D: EvidenceDomain> EvidenceDefinitionLink<D> {
    pub fn from(&self) -> &DiagnosticEvidenceRef {
        &self.from
    }
    pub fn kind(&self) -> DefinitionContentKind {
        self.kind
    }
    pub fn reference(&self) -> Option<&DiagnosticEvidenceRef> {
        self.reference.as_ref()
    }
    /// The caller first pays/authenticates the selected linked body through the SAME ordinary row reader.
    /// No equal ID, warehouse row, pointer or cache entry substitutes for the original native namespace.
    pub fn validate_selected(&self, selected: &SelectedEvidenceRecords<D>) -> Result<bool> {
        let reference = self.reference.as_ref().ok_or_else(|| locate_error!(invalid()))?;
        let Some(row) = selected.selected(reference)? else { return Ok(false) };
        let source = selected.metadata().source();
        D::definition_matches(&self.expected, self.kind, source, &row.row().record)
    }
}

pub(super) fn from_selected<D: EvidenceDomain>(
    range: &CommittedRange<D>,
    selected: &SelectedEvidenceRecords<D>,
) -> Result<Vec<EvidenceDefinitionLink<D>>> {
    let mut wanted = Vec::new();
    for from in selected.references() {
        let Some(row) = selected.selected(from)? else { continue };
        wanted.extend(
            D::definition_requests(&range.manifest().source, &row.row().record)?
                .into_iter()
                .map(|request| (from, request)),
        );
    }
    if wanted.is_empty() {
        return Ok(vec![]);
    }
    // At most two links per requested native measurement; never scan the full manifest once per selected row.
    let mut positions = BTreeMap::new();
    for batch in &range.manifest().batches {
        if !batch.delivery_required
            || !matches!(batch.stream, TelemetryStream::QueryDefinitions | TelemetryStream::PlanDefinitions)
        {
            continue;
        }
        for (ordinal, row) in batch.rows.iter().enumerate() {
            let key = match &row.native_key {
                NativeRecordIdentity::QueryDefinition(id) if batch.stream == TelemetryStream::QueryDefinitions => {
                    (false, id.clone())
                }
                NativeRecordIdentity::PlanDefinition(id) if batch.stream == TelemetryStream::PlanDefinitions => {
                    (true, id.clone())
                }
                _ => return Err(locate_error!(invalid())),
            };
            if positions.insert(key, (batch, ordinal)).is_some() {
                return Err(locate_error!(invalid()));
            }
        }
    }
    wanted
        .into_iter()
        .map(|(from, request)| {
            let key = (request.kind == DefinitionContentKind::Plan, request.id.unwrap_or_default());
            let reference = positions.get(&key).map(|&(batch, ordinal)| locator(range, batch, ordinal)).transpose()?;
            Ok(EvidenceDefinitionLink { from: from.clone(), kind: request.kind, reference, expected: request.binding })
        })
        .collect()
}
fn locator<D: EvidenceDomain>(
    range: &CommittedRange<D>,
    batch: &BatchManifest,
    ordinal: usize,
) -> Result<DiagnosticEvidenceRef> {
    let manifest = range.manifest();
    let row = batch.rows.get(ordinal).ok_or_else(|| locate_error!(invalid()))?;
    let reference = DiagnosticEvidenceRef {
        origin: Default::default(),
        capture: manifest.capture.clone(),
        manifest_sha256: manifest.capture_manifest_sha256.clone().into(),
        source_scope_id: D::captured_range(&manifest.source)?.scope_id,
        stream: batch.stream,
        native_key: row.native_key.clone(),
        batch_id: batch.batch_id.clone(),
        record_id: row.record_id.clone().ok_or_else(|| locate_error!(invalid()))?.into(),
        payload_sha256: row.payload_digest.clone().into(),
        representation_version: row.key.representation_version,
        row_ordinal: u32::try_from(ordinal).map_err(|_| locate_error!(invalid()))?,
    };
    if !reference.is_valid() {
        return Err(locate_error!(invalid()));
    }
    Ok(reference)
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
