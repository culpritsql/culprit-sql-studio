//! Current observations and cold history have independent, bounded metadata admission.
//!
//! The archive admits each range as it commits it, so new evidence never waits for a scan. The scans find what was
//! committed before this process started, and what the journal had no room for.
use super::driver::DeliveryPolicy;
use super::journal::DeliveryJournal;
use super::journal::{HydrationPriority, unread};
use super::operation::is_its_own;
use super::recovery::{RecoveryStore, is_lost};
use super::worker::Report;
use crate::ending::Ending;
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_evidence::delivery::recovery::RecoveryOrder;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{Result, locate_error};
use culprit_protocol::{DeliveryPhase, RangeDomain};
use tokio_util::sync::CancellationToken;

const DISCOVERY_INTERVAL_MS: i64 = 60_000;
const DISCOVERY_PAGE: u32 = 128;
const COMPACTED_A_TURN: u32 = 32;

pub(super) struct Scans<'a, D: RangeDomain + PartialEq> {
    journal: &'a DeliveryJournal,
    store: &'a dyn RecoveryStore<D>,
    policy: DeliveryPolicy,
    current: Lane<D>,
    historical: Lane<D>,
    /// Nothing was left to compact at this number of writes.
    compacted: Option<u64>,
}
impl<'a, D: RangeDomain + PartialEq> Scans<'a, D> {
    pub fn new(journal: &'a DeliveryJournal, store: &'a dyn RecoveryStore<D>, policy: DeliveryPolicy) -> Self {
        Self {
            journal,
            store,
            policy,
            current: Lane::new(RecoveryOrder::NewestFirst, HydrationPriority::Current),
            historical: Lane::new(RecoveryOrder::OldestFirst, HydrationPriority::Historical),
            compacted: None,
        }
    }
    pub async fn step(&mut self, now: i64, cancellation: &CancellationToken, report: &Report<'_>) -> Result<()> {
        let written = self.journal.written();
        // Only here, before a page is read: a range that this forgets is no longer on any page that follows, so it
        // can't be taken for one that delivery never had.
        if self.compacted != Some(written) {
            self.journal.bind_store(self.store.id()).await?;
            self.journal.compact_retired(COMPACTED_A_TURN).await?;
            self.compacted = Some(written);
        }
        let current = self.current.step(self.journal, self.store, self.policy, now, cancellation, report).await;
        if current.as_ref().is_err_and(|error| Ending::of(error).is_some()) {
            return current;
        }
        let historical = self.historical.step(self.journal, self.store, self.policy, now, cancellation, report).await;
        if historical.as_ref().is_err_and(|error| Ending::of(error).is_some()) {
            return historical;
        }
        current.and(historical)
    }
}
/// Admits one unknown range a turn. A page is read again until delivery holds all of it, because a range that was
/// published since the page was read must not be sent twice.
struct Lane<D: RangeDomain + PartialEq> {
    order: RecoveryOrder,
    priority: HydrationPriority,
    cursor: Option<String>,
    next_scan: i64,
    next_attempt: i64,
    /// Verified, but the journal has no room for it yet.
    candidate: Option<CommittedRange<D>>,
}
impl<D: RangeDomain + PartialEq> Lane<D> {
    fn new(order: RecoveryOrder, priority: HydrationPriority) -> Self {
        Self { order, priority, cursor: None, next_scan: 0, next_attempt: 0, candidate: None }
    }
    async fn step(
        &mut self,
        journal: &DeliveryJournal,
        store: &dyn RecoveryStore<D>,
        policy: DeliveryPolicy,
        now: i64,
        cancellation: &CancellationToken,
        report: &Report<'_>,
    ) -> Result<()> {
        if now < self.next_attempt {
            return Ok(());
        }
        let candidate = match self.candidate.take() {
            Some(candidate) => candidate,
            None if now < self.next_scan => return Ok(()),
            None => {
                let page = store.pending_ranges(self.cursor.as_deref(), DISCOVERY_PAGE, self.order);
                let Some(mut page) = until_stopped(cancellation, page).await? else {
                    return Ok(());
                };
                for index in &page.lost {
                    let lost = DeliveryProblem::Integrity.error();
                    pass_over(journal, index, locate_error!(lost, "delivery.archive.commit_index"), report).await?;
                }
                loop {
                    let Some(id) = journal.first_unknown(page.range_ids.clone()).await? else {
                        self.finish_page(page.next_cursor, now);
                        return Ok(());
                    };
                    let range = culprit_evidence::delivery::recovery::reopen(store, &id);
                    match until_stopped(cancellation, range).await {
                        // It stays on the list, so the ranges behind it can't wait for it.
                        Err(error) if is_lost(&error) || is_its_own(&error) => {
                            pass_over(journal, &id, error, report).await?;
                            page.range_ids.retain(|other| *other != id);
                        }
                        Err(error) => return Err(error),
                        Ok(Some(range)) => break range,
                        Ok(None) => return Ok(()),
                    }
                }
            }
        };
        match journal.restore(&candidate, self.priority, now).await {
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Capacity)) => {
                self.next_attempt = now.saturating_add(i64::from(policy.retry_delay_ms));
                self.candidate = Some(candidate);
                Ok(())
            }
            Err(error) if is_its_own(&error) => pass_over(journal, &candidate.manifest().range_id, error, report).await,
            result => result,
        }
    }
    fn finish_page(&mut self, next: Option<String>, now: i64) {
        // Only the newest page is worth looking at first. The other lane reaches everything behind it.
        self.cursor = next.filter(|_| self.order == RecoveryOrder::OldestFirst);
        if self.cursor.is_none() {
            self.next_scan = now.saturating_add(DISCOVERY_INTERVAL_MS);
        }
    }
}

/// None when a stop came first. A page of a slow archive takes longer than a stop may, and reading changes nothing.
async fn until_stopped<T>(
    cancellation: &CancellationToken,
    read: impl Future<Output = Result<T>>,
) -> Result<Option<T>> {
    tokio::select! {biased;()=cancellation.cancelled()=>Ok(None),read=read=>read.map(Some)}
}
/// The archive can't give it back. That is said once.
async fn pass_over(
    journal: &DeliveryJournal,
    id: &str,
    error: culprit_model::Error,
    report: &Report<'_>,
) -> Result<()> {
    if journal.pass_over(id, &error).await? {
        report.emit(Some(&unread(id, DeliveryPhase::Committed)), Err(error));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
