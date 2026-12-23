//! Current observations and cold history have independent, bounded metadata admission.
//!
//! The archive hands each range over as it commits it, so new evidence never waits for a scan. The scans find
//! what was committed before this process started, and what the hand-off had no room for.
use super::driver::DeliveryPolicy;
use super::journal::DeliveryJournal;
use super::journal::HydrationPriority;
use super::recovery::RecoveryStore;
use super::worker::fatal;
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_evidence::delivery::recovery::RecoveryOrder;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::RangeDomain;
use tokio::sync::mpsc;

const DISCOVERY_INTERVAL_MS: i64 = 60_000;
const DISCOVERY_PAGE: u32 = 128;
/// Manifests held in memory while delivery is busy. More than that waits for the scan.
const MAX_COMMITTED_RANGES: usize = 64;

pub(super) struct Hydration<D: RangeDomain + PartialEq> {
    committed: mpsc::Receiver<CommittedRange<D>>,
    current: Lane<D>,
    historical: Lane<D>,
}
impl<D: RangeDomain + PartialEq> Hydration<D> {
    /// The archive's end of the hand-off never waits, because a slow warehouse must not hold up the archive.
    pub fn new() -> (mpsc::Sender<CommittedRange<D>>, Self) {
        let (archived, committed) = mpsc::channel(MAX_COMMITTED_RANGES);
        let hydration = Self {
            committed,
            current: Lane::new(RecoveryOrder::NewestFirst, HydrationPriority::Current),
            historical: Lane::new(RecoveryOrder::OldestFirst, HydrationPriority::Historical),
        };
        (archived, hydration)
    }
    pub async fn step(
        &mut self,
        journal: &DeliveryJournal,
        store: &dyn RecoveryStore<D>,
        policy: DeliveryPolicy,
        now: i64,
    ) -> Result<()> {
        self.take_committed(journal, now).await?;
        let current = self.current.step(journal, store, policy, now).await;
        if current.as_ref().err().is_some_and(fatal) {
            return current;
        }
        let historical = self.historical.step(journal, store, policy, now).await;
        if historical.as_ref().err().is_some_and(fatal) {
            return historical;
        }
        current.and(historical)
    }
    async fn take_committed(&mut self, journal: &DeliveryJournal, now: i64) -> Result<()> {
        while let Ok(range) = self.committed.try_recv() {
            match journal.restore(&range, HydrationPriority::Current, now).await {
                Ok(()) => (),
                // The store still lists this range as pending, so a scan admits it once there is room.
                Err(error) if error.detail == Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Capacity)) => {
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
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
    ) -> Result<()> {
        if now < self.next_attempt {
            return Ok(());
        }
        let candidate = match self.candidate.take() {
            Some(candidate) => candidate,
            None if now < self.next_scan => return Ok(()),
            None => {
                let page = store.pending_ranges(self.cursor.as_deref(), DISCOVERY_PAGE, self.order).await?;
                let Some(id) = journal.first_unknown(page.range_ids).await? else {
                    self.finish_page(page.next_cursor, now);
                    return Ok(());
                };
                culprit_evidence::delivery::recovery::reopen(store, &id).await?
            }
        };
        match journal.restore(&candidate, self.priority, now).await {
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Capacity)) => {
                self.next_attempt = now.saturating_add(i64::from(policy.retry_delay_ms));
                self.candidate = Some(candidate);
                Ok(())
            }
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

#[cfg(test)]
mod tests;
