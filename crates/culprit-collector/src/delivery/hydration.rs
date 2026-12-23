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
use culprit_model::locate_error;
use culprit_protocol::RangeDomain;
use tokio::sync::mpsc;

const DISCOVERY_INTERVAL_MS: i64 = 60_000;
const CURRENT_DISCOVERY_WINDOW: u32 = 32;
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
            current: Lane::new(RecoveryOrder::NewestFirst, HydrationPriority::Current, CURRENT_DISCOVERY_WINDOW),
            historical: Lane::new(RecoveryOrder::OldestFirst, HydrationPriority::Historical, u32::MAX),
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
        self.take_committed(journal).await?;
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
    async fn take_committed(&mut self, journal: &DeliveryJournal) -> Result<()> {
        while let Ok(range) = self.committed.try_recv() {
            match journal.restore(&range, HydrationPriority::Current).await {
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
struct Candidate<D: RangeDomain + PartialEq> {
    committed: CommittedRange<D>,
    next_cursor: Option<String>,
}
struct Lane<D: RangeDomain + PartialEq> {
    order: RecoveryOrder,
    priority: HydrationPriority,
    window: u32,
    remaining: u32,
    cursor: Option<String>,
    next_scan: i64,
    next_attempt: i64,
    candidate: Option<Candidate<D>>,
}
impl<D: RangeDomain + PartialEq> Lane<D> {
    fn new(order: RecoveryOrder, priority: HydrationPriority, window: u32) -> Self {
        Self { order, priority, window, remaining: 0, cursor: None, next_scan: 0, next_attempt: 0, candidate: None }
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
        if self.candidate.is_some() {
            return self.admit(journal, policy, now).await;
        }
        if now >= self.next_scan && (self.remaining == 0 || self.order == RecoveryOrder::NewestFirst) {
            self.cursor = None;
            self.remaining = self.window;
            self.next_scan = now.saturating_add(DISCOVERY_INTERVAL_MS);
        }
        if self.remaining == 0 {
            return Ok(());
        }
        let page = store.pending_ranges(self.cursor.as_deref(), 1, self.order).await?;
        if page.ranges.len() > 1 {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        for manifest in &page.ranges {
            match journal.status(&manifest.range_id).await {
                Ok(_) => continue,
                Err(error) if error.detail == Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::NotReady)) => {
                }
                Err(error) => return Err(error),
            }
            let committed = culprit_evidence::delivery::recovery::reopen(store, &manifest.range_id).await?;
            if committed.manifest() != manifest {
                return Err(locate_error!(DeliveryProblem::Integrity.error()));
            }
            // Each lane retains at most one verified manifest while its metadata budget drains.
            self.candidate = Some(Candidate { committed, next_cursor: page.next_cursor });
            return self.admit(journal, policy, now).await;
        }
        self.advance(page.next_cursor, now);
        Ok(())
    }
    async fn admit(&mut self, journal: &DeliveryJournal, policy: DeliveryPolicy, now: i64) -> Result<()> {
        let candidate = self.candidate.as_ref().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        match journal.restore(&candidate.committed, self.priority).await {
            Ok(()) => (),
            Err(error) if error.detail == Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Capacity)) => {
                self.next_attempt = now.saturating_add(i64::from(policy.retry_delay_ms));
                return Ok(());
            }
            Err(error) => return Err(error),
        }
        let candidate = self.candidate.take().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        self.next_attempt = 0;
        self.advance(candidate.next_cursor, now);
        Ok(())
    }
    fn advance(&mut self, cursor: Option<String>, now: i64) {
        self.cursor = cursor;
        self.remaining = if self.cursor.is_some() { self.remaining.saturating_sub(1) } else { 0 };
        if self.remaining == 0 {
            self.cursor = None;
            self.next_scan = now.saturating_add(DISCOVERY_INTERVAL_MS);
        }
    }
}

#[cfg(test)]
mod tests;
