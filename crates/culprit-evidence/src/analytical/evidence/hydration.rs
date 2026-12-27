//! Rows that the archive can't show in full, or that are damaged there, come from their original in the recovery store.
use super::*;
use crate::delivery::{
    evidence::BatchManifest,
    recovery::{CommittedRange, RecoveryRead, TypedRecoveryRecords},
};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::{ErrorDetail, Result};
use std::collections::{BTreeMap, BTreeSet};

struct SelectedBatch<'a> {
    batch: &'a BatchManifest,
    ordinals: BTreeSet<usize>,
}

/// Which private originals a read opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Originals {
    /// Each one that has more than the archive. Without room for them the read fails.
    Every,
    /// Those that there is room for and that the store hands out. The rest stays what the archive shows of it.
    WithinRoom,
    /// Only in place of a row that the archive can't show, because it is damaged there or was too large for it. Also only if
    /// there is room for it.
    ForUnshownRows,
}

#[doc(hidden)]
pub async fn restore<D: EvidenceDomain>(
    range: &CommittedRange<D>,
    recovery: &dyn RecoveryRead<D>,
    originals: Originals,
    budget: RecoveryPayloadBudget,
    records: &mut Vec<VerifiedEvidenceRecord<D::Row>>,
    gaps: &mut Vec<EvidenceGap>,
    metrics: &mut CollectedEvidenceMetrics,
) -> Result<()> {
    require_store(range, recovery, budget)?;
    let is_private = |gap: &EvidenceGap| gap.reason.is_only_private();
    let is_unshown = |gap: &EvidenceGap| is_in_original(gap) && !gap.reason.is_only_private();
    let every = || selected_batches(range, gaps, is_in_original);
    // A damaged row costs only itself. Without room for its original, it stays a gap.
    let selected = match originals {
        Originals::Every => match fitting(every()?, budget) {
            Some(every) => every,
            None => {
                fitting(selected_batches(range, gaps, is_private)?, budget).ok_or_else(|| locate_error!(capacity()))?
            }
        },
        Originals::WithinRoom => match fitting(every()?, budget) {
            Some(every) => every,
            None => fitting(selected_batches(range, gaps, is_unshown)?, budget).unwrap_or_default(),
        },
        Originals::ForUnshownRows => fitting(selected_batches(range, gaps, is_unshown)?, budget).unwrap_or_default(),
    };
    open(range, recovery, originals, selected, records, gaps, metrics).await
}

fn require_store<D: EvidenceDomain>(
    range: &CommittedRange<D>,
    recovery: &dyn RecoveryRead<D>,
    budget: RecoveryPayloadBudget,
) -> Result<()> {
    budget.validate()?;
    if recovery.id() != range.store_id() {
        return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
    }
    Ok(())
}

async fn open<D: EvidenceDomain>(
    range: &CommittedRange<D>,
    recovery: &dyn RecoveryRead<D>,
    originals: Originals,
    selected: Vec<SelectedBatch<'_>>,
    records: &mut Vec<VerifiedEvidenceRecord<D::Row>>,
    gaps: &mut Vec<EvidenceGap>,
    metrics: &mut CollectedEvidenceMetrics,
) -> Result<()> {
    let mut recovered = Vec::new();
    let mut repaired = BTreeSet::new();
    let mut failed = BTreeMap::new();
    let mut is_refused = false;
    for selected in selected {
        let id = selected.batch.batch_id.as_str();
        // A store that hands out one original and not the next is rare. Asking for each would cost the answer its time.
        if is_refused {
            failed.insert(id, EvidenceGapReason::OriginalUnavailable);
            continue;
        }
        metrics.recovery_objects = metrics.recovery_objects.checked_add(1).ok_or_else(|| locate_error!(capacity()))?;
        // Only a verified EOF permits any row from this object to leave read_batch.
        let rows = match intact(read_batch(range, recovery, &selected).await) {
            Ok(rows) => rows.ok_or(EvidenceGapReason::OriginalDamaged),
            Err(error) if originals == Originals::Every || stops_the_read(&error) => return Err(error),
            Err(_) => Err(EvidenceGapReason::OriginalUnavailable),
        };
        metrics.recovery_bytes =
            metrics.recovery_bytes.checked_add(selected.batch.bytes).ok_or_else(|| locate_error!(capacity()))?;
        match rows {
            Ok(rows) => {
                for row in rows {
                    repaired.insert((row.batch_id.clone(), row.row_ordinal));
                    recovered.push(row);
                }
            }
            Err(reason) => {
                is_refused = reason == EvidenceGapReason::OriginalUnavailable;
                failed.insert(id, reason);
            }
        }
    }
    if records.iter().any(|row| repaired.contains(&(row.batch_id.clone(), row.row_ordinal))) {
        return Err(locate_error!(invalid()));
    }
    tokio::task::yield_now().await;
    records.extend(recovered);
    for gap in gaps.iter_mut().filter(|gap| is_in_original(gap)) {
        if let Some(reason) = gap.batch_id.as_deref().and_then(|batch| failed.get(batch)) {
            gap.reason = match gap.reason {
                EvidenceGapReason::TooLargeForArchive => EvidenceGapReason::TooLargeForArchive,
                shown if originals != Originals::Every && shown.is_only_private() => *reason,
                _ => EvidenceGapReason::Damaged,
            };
        }
    }
    gaps.retain(|gap| {
        !is_in_original(gap)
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
    is_wanted: impl Fn(&EvidenceGap) -> bool,
) -> Result<Vec<SelectedBatch<'a>>> {
    let mut selected = BTreeMap::<&str, SelectedBatch<'_>>::new();
    for gap in gaps.iter().filter(|gap| is_wanted(gap)) {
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

/// These, if the allowance has room for all of them.
fn fitting(selected: Vec<SelectedBatch<'_>>, budget: RecoveryPayloadBudget) -> Option<Vec<SelectedBatch<'_>>> {
    let bytes = selected.iter().try_fold(0u64, |total, selected| total.checked_add(selected.batch.bytes));
    let fits = selected.len() <= budget.max_objects as usize && bytes.is_some_and(|bytes| bytes <= budget.max_bytes);
    fits.then_some(selected)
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
                native_payload_sha256: batch.rows[ordinal - 1].payload_digest.clone().into(),
                row,
            });
        }
    }
    if ordinal != batch.rows.len() || wanted.len() != selected.ordinals.len() {
        return Err(locate_error!(invalid()));
    }
    Ok(wanted)
}

/// The caller cancelled the read, or its time is over. Any other failure is one of the store.
fn stops_the_read(error: &culprit_model::Error) -> bool {
    matches!(error.detail, Some(ErrorDetail::CollectionStopped(_)))
}

/// Whether the recovery store has this row. It has none for a damaged proof or for what describes a capture.
fn is_in_original(gap: &EvidenceGap) -> bool {
    match gap.reason {
        EvidenceGapReason::TooLargeForArchive => true,
        EvidenceGapReason::Damaged => gap.row_ordinal.is_some(),
        reason => reason.is_only_private(),
    }
}
fn capacity() -> culprit_model::Error {
    DeliveryProblem::Capacity.error()
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
