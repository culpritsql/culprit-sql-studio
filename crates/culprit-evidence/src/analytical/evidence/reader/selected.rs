//! Exact native receipt positions use the SAME publication/membership/index/page/decoder/EOF owners.
//! The result deliberately cannot impersonate a complete EvidenceCapture or OriginalProjection.
use super::*;
use crate::analytical::evidence::hydration::{self, Originals};
use culprit_model::locate_error;
use std::collections::BTreeMap;

impl EvidenceReader {
    /// Exactly these rows, each with its public copy. `originals` says which of them get their private part too.
    pub async fn read_records<D: EvidenceDomain>(
        &self,
        range: &CommittedRange<D>,
        references: &[DiagnosticEvidenceRef],
        originals: Originals,
        budget: EvidenceReadBudget,
        recovery: Option<&dyn RecoveryRead<D>>,
    ) -> Result<SelectedEvidenceRecords<D>> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(u64::from(budget.timeout_ms));
        budget.validate()?;
        if budget.recovery_payloads.is_some() {
            let recovery = recovery.ok_or_else(|| locate_error!(DeliveryProblem::InvalidContract.error()))?;
            if recovery.id() != range.store_id() {
                return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
            }
        }
        let catalog = self.admit(range)?;
        let requested = requested(range, references, budget)?;
        let reading = self.selected(range, requested, budget, catalog, recovery, originals);
        let result = tokio::time::timeout_at(deadline, reading)
            .await
            .map_err(|_| locate_error!(CollectionStop::TimedOut.error()))??;
        if tokio::time::Instant::now() >= deadline {
            return Err(locate_error!(CollectionStop::TimedOut.error()));
        }
        Ok(result)
    }

    async fn selected<D: EvidenceDomain>(
        &self,
        range: &CommittedRange<D>,
        requested: BTreeMap<(String, u32), DiagnosticEvidenceRef>,
        budget: EvidenceReadBudget,
        catalog: Arc<dyn ProjectionCatalog>,
        recovery: Option<&dyn RecoveryRead<D>>,
        originals: Originals,
    ) -> Result<SelectedEvidenceRecords<D>> {
        let metadata = self.metadata(range, budget, catalog.clone()).await?;
        let metrics = CollectedEvidenceMetrics {
            selected_rows: requested.len().try_into().map_err(|_| locate_error!(capacity()))?,
            ..metadata.metrics().clone()
        };
        let mut selected = SelectedEvidenceRecords {
            gaps: metadata.gaps().to_vec(),
            metadata,
            requested,
            records: vec![],
            copies: ArchivedCopies::default(),
            metrics,
            definition_links: vec![],
        };
        if !selected.metadata.is_published() {
            return Ok(selected);
        }
        let mut state = ReadState::new(budget, &mut selected.metrics);
        self.audit(range, &mut state, &mut selected.gaps).await?;
        let mut batches = BTreeMap::<&str, BTreeSet<usize>>::new();
        for reference in selected.requested.values() {
            batches.entry(&reference.batch_id).or_default().insert(reference.row_ordinal as usize + 1);
        }
        for (id, wanted) in batches {
            let batch = range
                .manifest()
                .batches
                .iter()
                .find(|batch| batch.batch_id == id)
                .ok_or_else(|| locate_error!(invalid()))?;
            self.batch(
                range,
                batch,
                catalog.as_ref(),
                &mut state,
                BatchSelection::Ordinals(&wanted),
                ReadRows { records: &mut selected.records, copies: &mut selected.copies, gaps: &mut selected.gaps },
            )
            .await?;
        }
        if let Some(budget) = budget.recovery_payloads {
            let recovery = recovery.ok_or_else(|| locate_error!(DeliveryProblem::InvalidContract.error()))?;
            let (records, gaps, metrics) = (&mut selected.records, &mut selected.gaps, &mut selected.metrics);
            hydration::restore(range, recovery, originals, budget, records, gaps, metrics).await?;
            selected.copies.add_from(range, &selected.records)?;
        }
        selected.records.sort_by(|a, b| (a.batch_id(), a.row_ordinal()).cmp(&(b.batch_id(), b.row_ordinal())));
        for reference in selected.requested.values() {
            selected.selected(reference)?;
        }
        selected.definition_links = super::super::definition_links::from_selected(range, &selected)?;
        Ok(selected)
    }
}

fn requested<D: EvidenceDomain>(
    range: &CommittedRange<D>,
    references: &[DiagnosticEvidenceRef],
    budget: EvidenceReadBudget,
) -> Result<BTreeMap<(String, u32), DiagnosticEvidenceRef>> {
    if references.is_empty() || references.len() > budget.max_rows as usize {
        return Err(locate_error!(capacity()));
    }
    // Local request admission only; this does not spend/refill native-response, proof or recovery-body allowances.
    super::super::response_bytes::measure(&references, culprit_protocol::MAX_DERIVED_OUTPUT_BYTES).map_err(
        |error| {
            use super::super::response_bytes::MeasureError;
            match error {
                MeasureError::LimitExceeded => locate_error!(capacity()),
                MeasureError::Serialization => locate_error!(invalid()),
            }
        },
    )?;
    let manifest = range.manifest();
    let capture = DiagnosticCaptureRef {
        capture: manifest.capture.clone(),
        manifest_sha256: manifest.capture_manifest_sha256.clone().into(),
        source_scope_id: D::captured_range(&manifest.source)?.scope_id,
    };
    let mut wanted = BTreeMap::new();
    for reference in references {
        if !reference.can_be_opened() || !reference.capture_ref().means(&capture) {
            return Err(locate_error!(invalid()));
        }
        let batch = manifest
            .batches
            .iter()
            .find(|batch| batch.batch_id == reference.batch_id && batch.stream == reference.stream)
            .ok_or_else(|| locate_error!(invalid()))?;
        // An answer can rest on a row of every table, also of one that nobody can select as a whole.
        if !batch.delivery_required {
            return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()));
        }
        let expected = batch.rows.get(reference.row_ordinal as usize).ok_or_else(|| locate_error!(invalid()))?;
        // The reader can have the reference without its digests. The manifest has them, and the row is checked against it.
        let original = DiagnosticEvidenceRef {
            manifest_sha256: capture.manifest_sha256.clone(),
            record_id: expected.record_id.clone().ok_or_else(|| locate_error!(invalid()))?.into(),
            payload_sha256: expected.payload_digest.clone().into(),
            ..reference.clone()
        };
        if expected.native_key != reference.native_key
            || expected.key.representation_version != reference.representation_version
            || !reference.means(&original)
        {
            return Err(locate_error!(invalid()));
        }
        let key = (reference.batch_id.clone(), reference.row_ordinal);
        if wanted.get(&key).is_some_and(|previous| *previous != original) {
            return Err(locate_error!(invalid()));
        }
        wanted.insert(key, original);
    }
    Ok(wanted)
}
