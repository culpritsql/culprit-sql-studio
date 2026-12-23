//! Native recovery advances independently of analytical credentials, requests and local target queue capacity.
use super::driver::DeliveryPolicy;
use super::journal::DeliveryJournal;
use super::journal::PendingRange;
use super::operation;
use super::recovery::RecoveryStore;
use culprit_evidence::delivery::mutations::Fence;
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::RangeDomain;
use culprit_protocol::{DeliveryEntry, DeliveryPhase};
use std::time::Duration;

pub(super) enum ArchiveProgress {
    Advanced,
    Waiting,
}
pub(super) struct ArchiveStep<D: RangeDomain> {
    pub entry: DeliveryEntry,
    pub progress: ArchiveProgress,
    /// What the store acknowledged in this step.
    pub committed: Option<CommittedRange<D>>,
}

pub(super) struct ArchiveDriver<'a, D: RangeDomain + PartialEq> {
    journal: &'a mut DeliveryJournal,
    store: &'a dyn RecoveryStore<D>,
    policy: DeliveryPolicy,
}
impl<'a, D: RangeDomain + PartialEq> ArchiveDriver<'a, D> {
    pub fn new(
        journal: &'a mut DeliveryJournal,
        store: &'a dyn RecoveryStore<D>,
        policy: DeliveryPolicy,
    ) -> Result<Self> {
        policy.validate()?;
        Ok(Self { journal, store, policy })
    }
    pub async fn step(&mut self, id: &str, fence: &Fence, now: i64) -> Result<ArchiveStep<D>> {
        self.journal.bind_store(self.store.id()).await?;
        let mut entry = self.journal.load::<D>(id).await?;
        if entry.state.phase != DeliveryPhase::Captured || entry.state.retry_at_ms > now {
            return Ok(ArchiveStep { entry: entry.status(), progress: ArchiveProgress::Waiting, committed: None });
        }
        let started = tokio::time::Instant::now();
        let mut committed = None;
        let result = tokio::time::timeout(Duration::from_millis(u64::from(self.policy.request_timeout_ms)), async {
            committed = advance(self.journal, self.store, &mut entry, fence, now).await?;
            Ok(())
        })
        .await;
        let entry = operation::finish(
            self.journal,
            id,
            entry,
            result,
            super::operation::after_elapsed(now, started),
            self.policy,
        )
        .await?;
        Ok(ArchiveStep { entry, progress: ArchiveProgress::Advanced, committed })
    }
}

/// Returns the range once the store has it. Committing a range that is already there is safe, so only the first step
/// asks whether an earlier process got that far.
pub(super) async fn advance<D: RangeDomain + PartialEq>(
    journal: &DeliveryJournal,
    store: &dyn RecoveryStore<D>,
    entry: &mut PendingRange<D>,
    fence: &Fence,
    now: i64,
) -> Result<Option<CommittedRange<D>>> {
    let committed = if !entry.state.head_known {
        match culprit_evidence::delivery::recovery::reopen(store, entry.id()).await {
            Ok(committed) => committed,
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::NotReady)) => {
                entry.state.expected_head = store.checkpoint_head().await?;
                entry.state.head_known = true;
                journal.save(entry).await?;
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
    } else {
        if entry.state.staged.len() > entry.manifest.batches.len() {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "delivery.archive.staged.batch_count"));
        }
        if let Some(batch) = entry.manifest.batches.get(entry.state.staged.len()) {
            let receipt =
                culprit_evidence::delivery::mutations::stage_batch(store, batch, &entry.prepared().batch_path(batch))
                    .await?;
            entry.state.staged.push(receipt);
            journal.save(entry).await?;
            return Ok(None);
        }
        culprit_evidence::delivery::mutations::commit_staged(
            store,
            fence,
            entry.state.expected_head.as_deref(),
            entry.manifest.clone(),
            &entry.state.staged,
        )
        .await?
    };
    check(entry, &committed)?;
    entry.state.staged.clear();
    entry.state.phase = DeliveryPhase::Committed;
    entry.state.retry_at_ms = now;
    entry.state.problem = None;
    entry.state.verification = None;
    journal.save(entry).await?;
    Ok(Some(committed))
}
pub(super) fn check<D: RangeDomain + PartialEq>(entry: &PendingRange<D>, range: &CommittedRange<D>) -> Result<()> {
    if range.manifest() != entry.manifest.as_ref() {
        return Err(locate_error!(DeliveryProblem::Integrity.error(), "delivery.archive.committed.manifest_matches"));
    }
    Ok(())
}
