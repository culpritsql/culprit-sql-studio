//! Recover only rows whose warehouse projection was authenticated but cannot carry the full native representation.
use super::*;
use crate::delivery::{
    evidence::BatchManifest,
    recovery::{CommittedRange, RecoveryRead, TypedRecoveryRecords},
};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use std::collections::{BTreeMap, BTreeSet};

struct SelectedBatch<'a> {
    batch: &'a BatchManifest,
    ordinals: BTreeSet<usize>,
}

pub(super) async fn restore<D: EvidenceDomain>(
    range: &CommittedRange<D>,
    recovery: &dyn RecoveryRead<D>,
    budget: RecoveryPayloadBudget,
    records: &mut Vec<VerifiedEvidenceRecord<D::Row>>,
    gaps: &mut Vec<EvidenceGap>,
    metrics: &mut EvidenceReadMetrics,
) -> Result<()> {
    budget.validate()?;
    if recovery.id() != range.store_id() {
        return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
    }
    let selected = selected_batches(range, gaps)?;
    preflight(&selected, budget)?;
    let mut recovered = Vec::new();
    let mut repaired = BTreeSet::new();
    for selected in selected {
        metrics.recovery_objects = metrics.recovery_objects.checked_add(1).ok_or_else(|| locate_error!(capacity()))?;
        let rows = read_batch(range, recovery, &selected).await?;
        // Only a verified EOF permits any row from this object to leave read_batch. Keep all objects staged until
        // the complete request succeeds, so a corrupt later object cannot install a partial repair either.
        metrics.recovery_bytes =
            metrics.recovery_bytes.checked_add(selected.batch.bytes).ok_or_else(|| locate_error!(capacity()))?;
        for row in rows {
            repaired.insert((row.batch_id.clone(), row.row_ordinal));
            recovered.push(row);
        }
    }
    if records.iter().any(|row| repaired.contains(&(row.batch_id.clone(), row.row_ordinal))) {
        return Err(locate_error!(invalid()));
    }
    tokio::task::yield_now().await;
    records.extend(recovered);
    gaps.retain(|gap| {
        !eligible(gap.reason)
            || !gap
                .batch_id
                .as_ref()
                .zip(gap.row_ordinal)
                .is_some_and(|(batch, ordinal)| repaired.contains(&(batch.clone(), ordinal)))
    });
    Ok(())
}

fn selected_batches<'a, D: EvidenceDomain>(
    range: &'a CommittedRange<D>,
    gaps: &[EvidenceGap],
) -> Result<Vec<SelectedBatch<'a>>> {
    let mut selected = BTreeMap::<&str, SelectedBatch<'_>>::new();
    for gap in gaps.iter().filter(|gap| eligible(gap.reason)) {
        let id = gap.batch_id.as_deref().ok_or_else(|| locate_error!(invalid()))?;
        let batch = range
            .manifest()
            .batches
            .iter()
            .find(|batch| batch.batch_id == id)
            .ok_or_else(|| locate_error!(invalid()))?;
        let ordinal = gap.row_ordinal.ok_or_else(|| locate_error!(invalid()))? as usize;
        if gap.stream != Some(batch.stream)
            || !batch.delivery_required
            || !batch.stream.delivery_required()
            || ordinal == 0
            || ordinal > batch.rows.len()
        {
            return Err(locate_error!(invalid()));
        }
        selected
            .entry(&batch.batch_id)
            .or_insert_with(|| SelectedBatch { batch, ordinals: BTreeSet::new() })
            .ordinals
            .insert(ordinal);
    }
    Ok(selected.into_values().collect())
}

fn preflight(selected: &[SelectedBatch<'_>], budget: RecoveryPayloadBudget) -> Result<()> {
    if selected.len() > budget.max_objects as usize {
        return Err(locate_error!(capacity()));
    }
    selected.iter().try_fold(0u64, |total, selected| {
        total
            .checked_add(selected.batch.bytes)
            .filter(|bytes| *bytes <= budget.max_bytes)
            .ok_or_else(|| locate_error!(capacity()))
    })?;
    Ok(())
}

async fn read_batch<D: EvidenceDomain>(
    range: &CommittedRange<D>,
    recovery: &dyn RecoveryRead<D>,
    selected: &SelectedBatch<'_>,
) -> Result<Vec<VerifiedEvidenceRecord<D::Row>>> {
    let manifest = range.manifest();
    let batch = selected.batch;
    let mut stream = TypedRecoveryRecords::<culprit_protocol::ExportedRecord<D::Row>>::open(recovery, batch).await?;
    let mut ordinal = 0usize;
    let mut wanted = Vec::with_capacity(selected.ordinals.len());
    while let Some(row) = stream.next().await? {
        ordinal += 1;
        batch.validate_row(&manifest.source, &manifest.capture, ordinal, &row)?;
        // Buffered AsyncRead implementations may otherwise parse the entire object without returning Pending.
        // Yield at a bounded native-row boundary so the one read deadline and caller cancellation can progress.
        tokio::task::yield_now().await;
        if selected.ordinals.contains(&ordinal) {
            wanted.push(VerifiedEvidenceRecord {
                batch_id: batch.batch_id.clone(),
                row_ordinal: ordinal as u32,
                native_payload_sha256: batch.rows[ordinal - 1].payload_digest.clone(),
                row,
            });
        }
    }
    if ordinal != batch.rows.len() || wanted.len() != selected.ordinals.len() {
        return Err(locate_error!(invalid()));
    }
    Ok(wanted)
}

fn eligible(reason: EvidenceGapReason) -> bool {
    matches!(reason, EvidenceGapReason::DetailInRecovery | EvidenceGapReason::NativeRepresentationRequired)
}
fn capacity() -> culprit_model::Error {
    DeliveryProblem::Capacity.error()
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
