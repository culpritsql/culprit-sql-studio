//! Recovery scheduling and publication obligations, separate from shared read and mutation capabilities.
use crate::delivery::evidence::PreparedRange;
use async_trait::async_trait;
use culprit_core::evidence::NativeRange;
pub use culprit_core::evidence::{CommittedRange, NativeRecoveryRead, RangeManifest, RecoveryPage};
use culprit_evidence::delivery::heads::DiagnosticHeadPage;
use culprit_evidence::delivery::range::{RangeDomain, RangeManifest as TypedRangeManifest};
use culprit_evidence::delivery::recovery::CommittedRange as TypedCommittedRange;
use culprit_evidence::delivery::{mutations::*, recovery::*};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::{ExportedRecord, RetainedRecord, TelemetryStream};
use serde::de::DeserializeOwned;
#[cfg(test)]
mod tests;
#[async_trait]
pub trait RecoveryStore: RecoveryWrite<NativeRange> {
    async fn checkpoint_head(&self) -> Result<Option<String>>;
    /// A complete committed capture of this exact native range. Never inferred from a latest-N scan.
    async fn captured_range(
        &self,
        range: &culprit_protocol::CapturedRange,
    ) -> Result<Option<culprit_model::CaptureIdentity>>;

    async fn recover(&self, cursor: Option<&str>, limit: u32) -> Result<RecoveryPage>;
    /// Cold recovery enumerates unpublished work, rather than replaying the entire retained history.
    async fn pending_ranges(&self, cursor: Option<&str>, limit: u32, order: RecoveryOrder) -> Result<RecoveryPage>;
    /// Native inputs still lacking their initial diagnostic checkpoint, including already-published captures.
    async fn pending_diagnostic_inputs(&self, cursor: Option<&str>, limit: u32) -> Result<RecoveryPage>;
    /// Exact current obligation membership for an authenticated native capture. Sequence maxima prove no absence.
    async fn diagnostic_input_pending(
        &self,
        input: &culprit_protocol::DiagnosticCaptureRef,
        controller_version: u32,
    ) -> Result<bool>;
    async fn retire(&self, fence: &Fence, publication: &super::sink::PublishedRange) -> Result<()>;
    /// Latest full diagnostic working set per target and controller scope.
    async fn diagnostic_heads(&self, cursor: Option<&str>, limit: u32) -> Result<DiagnosticHeadPage>;
    /// Complete membership in this store's committed original-group index, independent of capture identity.
    /// Every selected key has an explicit present/absent result from one validated root snapshot. Pointers remain
    /// hints: their immutable bodies and exact receipt positions must be authenticated before reuse.
    async fn diagnostic_original_groups(
        &self,
        keys: &[String],
    ) -> Result<culprit_evidence::delivery::originals::OriginalHistoryLookup>;

    /// One-key convenience uses the same complete selected lookup; it never falls back to a history walk.
    async fn diagnostic_original_group(
        &self,
        key: &str,
    ) -> Result<Option<culprit_evidence::delivery::originals::OriginalHistoryPointer>> {
        let keys = [key.to_owned()];
        self.diagnostic_original_groups(&keys).await?.into_one(key)
    }
}
pub async fn stage_and_commit<D: RangeDomain>(
    store: &dyn RecoveryWrite<D>,
    fence: &Fence,
    expected_head: Option<&str>,
    prepared: &PreparedRange<D>,
) -> Result<TypedCommittedRange<D>> {
    let manifest = prepared.manifest();
    manifest.validate()?;
    if store.id() != fence.store_id() {
        return Err(locate_error!(DeliveryProblem::Fenced.error()));
    }
    let mut staged = Vec::with_capacity(manifest.batches.len());
    for batch in &manifest.batches {
        staged.push(stage_batch(store, batch, &prepared.batch_path(batch)).await?);
    }
    commit_staged(store, fence, expected_head, prepared.manifest.clone(), &staged).await
}

pub(super) struct PositionBudget {
    pub bytes: u64,
    pub rows: usize,
}

/// Authenticate every selected stream through EOF, including rows the host does not retain.
pub(super) async fn read_positions<D, Row>(
    store: &dyn RecoveryRead<D>,
    manifest: &TypedRangeManifest<D>,
    only: Option<TelemetryStream>,
    budget: PositionBudget,
    retain: impl Fn(&Row) -> bool,
    mut observe: impl FnMut(&Row),
) -> Result<Vec<(u32, ExportedRecord<Row>)>>
where
    D: RangeDomain,
    Row: RetainedRecord<Source = D::Source> + DeserializeOwned,
{
    let batches =
        manifest.batches.iter().filter(|batch| only.is_none_or(|stream| stream == batch.stream)).collect::<Vec<_>>();
    if batches.iter().map(|batch| batch.bytes).sum::<u64>() > budget.bytes
        || batches.iter().map(|batch| batch.rows.len()).sum::<usize>() > budget.rows
    {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    let mut output = vec![];
    for batch in batches {
        let mut records = TypedRecoveryRecords::<ExportedRecord<Row>>::open(store, batch).await?;
        let mut ordinal = 0;
        while let Some(row) = records.next().await? {
            batch.validate_row(&manifest.source, &manifest.capture, ordinal + 1, &row)?;
            observe(&row.record);
            if retain(&row.record) {
                output.push((
                    u32::try_from(ordinal).map_err(|_| {
                        locate_error!(
                            DeliveryProblem::Integrity.error(),
                            "delivery.diagnostic_recovery.positions.ordinal_fits"
                        )
                    })?,
                    row,
                ));
            }
            ordinal += 1;
        }
        if ordinal != batch.rows.len() {
            return Err(locate_error!(
                DeliveryProblem::Integrity.error(),
                "delivery.diagnostic_recovery.positions.row_count_matches"
            ));
        }
    }
    Ok(output)
}
