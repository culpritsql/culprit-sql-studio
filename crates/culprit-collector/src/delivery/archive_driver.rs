//! Native recovery advances independently of analytical credentials, requests and local target queue capacity.
use super::journal::{DeliveryJournal, PendingRange};
use super::recovery::{RecoveryStore, is_lost};
use culprit_evidence::delivery::mutations::{self, Fence, PreparedCommit};
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::{DeliveryPhase, RangeDomain};

pub(super) enum ArchiveProgress {
    Advanced,
    /// Something is left that can't go on yet.
    Waiting,
    /// Nothing is left until somebody writes to the Outbox.
    Idle,
}

/// Uploads the next payload. Once the archive has all of them, it gives them back, and only the commit is left.
pub(super) async fn prepare<D: RangeDomain + PartialEq>(
    journal: &DeliveryJournal,
    store: &dyn RecoveryStore<D>,
    entry: &mut PendingRange<D>,
    fence: &Fence,
) -> Result<Option<PreparedCommit<D>>> {
    let payloads = entry.prepared().payloads();
    if entry.state.staged.len() > payloads.len() {
        return Err(locate_error!(DeliveryProblem::Integrity.error(), "delivery.archive.staged.batch_count"));
    }
    let Some((payload, path)) = payloads.get(entry.state.staged.len()) else {
        let manifest = entry.manifest.clone();
        return mutations::prepare_commit(store, fence, manifest, &entry.state.staged).await.map(Some);
    };
    match mutations::stage_payload(store, payload, path).await {
        Ok(receipt) => {
            entry.state.staged.push(receipt);
            journal.save(entry).await?;
            Ok(None)
        }
        // The archive may have had the range before its files were damaged here.
        Err(error) if is_lost(&error) => match mutations::find_commit(store, fence, &entry.manifest).await? {
            Some(earlier) => Ok(Some(earlier)),
            None => Err(error),
        },
        Err(error) => Err(error),
    }
}

pub(super) async fn commit<D: RangeDomain + PartialEq>(
    journal: &DeliveryJournal,
    store: &dyn RecoveryStore<D>,
    entry: &mut PendingRange<D>,
    fence: &Fence,
    expected_head: Option<&str>,
    prepared: PreparedCommit<D>,
    now: i64,
) -> Result<CommittedRange<D>> {
    let committed = mutations::commit_prepared(store, fence, expected_head, prepared).await?;
    check(entry, &committed)?;
    entry.state.staged.clear();
    entry.state.phase = DeliveryPhase::Committed;
    entry.state.retry_at_ms = now;
    entry.state.problem = None;
    entry.state.verification = None;
    journal.save(entry).await?;
    Ok(committed)
}
pub(super) fn check<D: RangeDomain + PartialEq>(entry: &PendingRange<D>, range: &CommittedRange<D>) -> Result<()> {
    if range.manifest() != entry.manifest.as_ref() {
        return Err(locate_error!(DeliveryProblem::Integrity.error(), "delivery.archive.committed.manifest_matches"));
    }
    Ok(())
}
