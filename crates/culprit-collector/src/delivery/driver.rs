//! One bounded state transition per call; every non-idempotent intent is persisted before its side effect.
use super::archive_driver;
use super::committed_cache::CommittedRangeCache;
use super::journal::DeliveryJournal;
use super::journal::PendingRange;
use super::recovery::RecoveryStore;
use super::sink::*;
use super::verification::PageVerification;
use super::verification::VerificationProgress;
use culprit_evidence::delivery::mutations::Fence;
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::RangeDomain;
use culprit_protocol::{DeliveryEntry, DeliveryPhase};
use std::time::Duration;

/// The shortest pause between two looks for what should be there by now.
const SHORTEST_LOOK_MS: i64 = 10_000;

#[derive(Clone, Copy)]
pub struct DeliveryPolicy {
    /// The longest pause before accepted data is looked for, and between two looks.
    pub visibility_delay_ms: u32,
    /// How long after sending even slow data is normally there. Zero looks at once. None keeps the same pause all the
    /// time.
    pub visibility_expected_ms: Option<u32>,
    /// Keep polling for accepted data before repeating a physical submission. None uses the poll interval.
    pub visibility_timeout_ms: Option<u32>,
    pub retry_delay_ms: u32,
    pub request_timeout_ms: u32,
    pub max_attempts: u32,
    pub verification: VerificationBudget,
}
impl Default for DeliveryPolicy {
    fn default() -> Self {
        Self {
            visibility_delay_ms: 60_000,
            visibility_expected_ms: None,
            visibility_timeout_ms: None,
            retry_delay_ms: 5_000,
            // One payload may require a bounded download, projection and upload. This delivery-only budget
            // is independent of the short source SQL deadlines; progress is saved after each batch/page.
            request_timeout_ms: 300_000,
            max_attempts: 10_000,
            verification: VerificationBudget::default(),
        }
    }
}
impl DeliveryPolicy {
    pub(super) fn validate(&self) -> Result<()> {
        self.verification.validate()?;
        if self.visibility_delay_ms == 0
            || self.visibility_delay_ms > 3_600_000
            || self
                .visibility_timeout_ms
                .is_some_and(|timeout| timeout < self.visibility_delay_ms || timeout > 3_600_000)
            || self.retry_delay_ms == 0
            || self.request_timeout_ms == 0
            || self.request_timeout_ms > 900_000
            || self.max_attempts == 0
        {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        Ok(())
    }
    fn visibility_timeout(&self) -> i64 {
        i64::from(self.visibility_timeout_ms.unwrap_or(self.visibility_delay_ms))
    }
    /// When to look for the first time for what has just been sent.
    fn first_look(&self, sent: i64) -> i64 {
        let longest = self.visibility_delay_ms;
        sent.saturating_add(self.visibility_expected_ms.map_or(longest, |after| after.min(longest)).into())
    }
    /// When to look again for what was sent and isn't there. One look falls on the time when it is expected. After
    /// that the pauses grow with the time it is late. The time of sending follows from the saved `deadline`.
    fn next_look(&self, deadline: i64, now: i64) -> i64 {
        let longest = i64::from(self.visibility_delay_ms);
        let sent = deadline.saturating_sub(self.visibility_timeout());
        let pause = match self.visibility_expected_ms.map(|after| sent.saturating_add(i64::from(after))) {
            Some(expected) if now < expected => longest.min(expected - now),
            Some(expected) => (now - expected).max(SHORTEST_LOOK_MS).min(longest),
            None => longest,
        };
        now.saturating_add(pause).min(deadline)
    }
}
pub struct DeliveryDriver<'a, D: RangeDomain + PartialEq> {
    journal: &'a DeliveryJournal,
    store: &'a dyn RecoveryStore<D>,
    sink: &'a dyn TelemetrySink<D>,
    committed: &'a CommittedRangeCache<D>,
    policy: DeliveryPolicy,
}
impl<'a, D: RangeDomain + PartialEq> DeliveryDriver<'a, D> {
    pub fn new(
        journal: &'a DeliveryJournal,
        store: &'a dyn RecoveryStore<D>,
        sink: &'a dyn TelemetrySink<D>,
        committed: &'a CommittedRangeCache<D>,
        policy: DeliveryPolicy,
    ) -> Result<Self> {
        policy.validate()?;
        Ok(Self { journal, store, sink, committed, policy })
    }
    pub async fn step(&self, id: &str, fence: &Fence, now_ms: i64) -> Result<DeliveryEntry> {
        self.journal.bind_store(self.store.id()).await?;
        let mut entry = self.journal.load_or_set_aside::<D>(id).await?;
        if entry.state.retry_at_ms > now_ms {
            return Ok(entry.status());
        }
        let started = tokio::time::Instant::now();
        let operation = tokio::time::timeout(
            Duration::from_millis(u64::from(self.policy.request_timeout_ms)),
            self.advance(&mut entry, fence, now_ms),
        )
        .await;
        super::operation::finish(
            self.journal,
            id,
            entry,
            operation,
            super::operation::after_elapsed(now_ms, started),
            self.policy,
        )
        .await
    }

    async fn advance(&self, entry: &mut PendingRange<D>, fence: &Fence, now: i64) -> Result<()> {
        let started = tokio::time::Instant::now();
        match entry.state.phase {
            DeliveryPhase::Captured => {
                if let Some(prepared) = archive_driver::prepare(self.journal, self.store, entry, fence).await? {
                    let head = self.store.checkpoint_head().await?;
                    archive_driver::commit(self.journal, self.store, entry, fence, head.as_deref(), prepared, now)
                        .await?;
                }
            }
            DeliveryPhase::Committed => {
                self.sink.validate_contract(&entry.manifest.contract).await?;
                self.attempt(entry, DeliveryPhase::DispatchPending, now).await?;
            }
            DeliveryPhase::DispatchPending => {
                let committed = self.committed(entry).await?;
                let attempt = entry.state.attempt.as_ref().ok_or_else(|| {
                    locate_error!(DeliveryProblem::Integrity.error(), "delivery.dispatch.attempt_exists")
                })?;
                let batch = entry
                    .manifest
                    .batches
                    .iter()
                    .filter(|batch| batch.delivery_required)
                    .nth(entry.state.dispatched_batches)
                    .ok_or_else(|| {
                        locate_error!(DeliveryProblem::Integrity.error(), "delivery.dispatch.batch_exists")
                    })?;
                // Accepted or unknown, only reading the rows back tells whether they arrived.
                self.sink.dispatch(&committed, attempt, &batch.batch_id).await?;
                entry.state.dispatched_batches += 1;
                if entry.state.dispatched_batches
                    < entry.manifest.batches.iter().filter(|batch| batch.delivery_required).count()
                {
                    self.journal.save(entry).await?;
                    return Ok(());
                }
                let sent = completed_at(now, started);
                entry.state.times.dispatched_ms.get_or_insert(sent);
                self.begin_visibility_wait(entry, DeliveryPhase::AwaitingData, sent).await?
            }
            DeliveryPhase::AwaitingData => {
                let committed = self.committed(entry).await?;
                match self.verify_page(entry, &committed, now).await {
                    Ok(Some(verified)) => {
                        entry.state.times.acknowledged_ms.get_or_insert(completed_at(now, started));
                        // Saved first, so a step that ends here goes on with the marker and sends no rows again.
                        self.attempt(entry, DeliveryPhase::PublicationPending, now).await?;
                        self.publish(entry, &verified, now, started).await?
                    }
                    Ok(None) => (),
                    Err(error)
                        if error.detail == Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::NotReady)) =>
                    {
                        self.retry_visibility(entry, DeliveryPhase::DispatchPending, now).await?
                    }
                    Err(error) => return Err(error),
                }
            }
            DeliveryPhase::PublicationPending => {
                let committed = self.committed(entry).await?;
                if entry.state.verification.is_none()
                    && self.sink.publication_visible(&expected_publication(&committed), &committed).await?
                {
                    self.transition(entry, DeliveryPhase::Published, now).await?;
                } else {
                    match self.verify_page(entry, &committed, now).await {
                        Ok(Some(verified)) => self.publish(entry, &verified, now, started).await?,
                        Ok(None) => (),
                        Err(error)
                            if error.detail
                                == Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::NotReady)) =>
                        {
                            self.attempt(entry, DeliveryPhase::DispatchPending, now).await?
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            DeliveryPhase::AwaitingPublication => {
                let committed = self.committed(entry).await?;
                if self.sink.publication_visible(&expected_publication(&committed), &committed).await? {
                    self.transition(entry, DeliveryPhase::Published, now).await?;
                } else {
                    self.retry_visibility(entry, DeliveryPhase::PublicationPending, now).await?;
                }
            }
            DeliveryPhase::Published => {
                let committed = self.committed(entry).await?;
                let publication = read_publication(self.sink, &committed).await?;
                self.store.retire(fence, &publication).await?;
                self.transition(entry, DeliveryPhase::Retired, now).await?;
            }
            DeliveryPhase::Retired | DeliveryPhase::Quarantined => {}
        }
        Ok(())
    }
    async fn committed(&self, entry: &PendingRange<D>) -> Result<CommittedRange<D>> {
        self.committed.get(self.store, entry.id(), &entry.manifest_digest, entry.manifest_bytes).await
    }
    async fn verify_page(
        &self,
        entry: &mut PendingRange<D>,
        range: &CommittedRange<D>,
        now: i64,
    ) -> Result<Option<VerifiedRange<D>>> {
        if entry.state.verification.as_ref().is_none_or(|progress| !progress.uses(self.policy.verification)) {
            entry.state.verification = Some(VerificationProgress::new(range, self.policy.verification)?);
        }
        let progress = entry.state.verification.as_mut().ok_or_else(|| {
            locate_error!(DeliveryProblem::Integrity.error(), "delivery.verification.progress_exists")
        })?;
        match progress.step(self.sink, range).await? {
            PageVerification::Pending => {
                entry.state.retry_at_ms = now;
                entry.state.problem = None;
                self.journal.save(entry).await?;
                Ok(None)
            }
            PageVerification::Complete(verified) => {
                entry.state.verification = None;
                Ok(Some(verified))
            }
        }
    }
    async fn publish(
        &self,
        entry: &mut PendingRange<D>,
        verified: &VerifiedRange<D>,
        now: i64,
        started: tokio::time::Instant,
    ) -> Result<()> {
        let attempt =
            entry.state.attempt.as_ref().ok_or_else(|| {
                locate_error!(DeliveryProblem::Integrity.error(), "delivery.publication.attempt_exists")
            })?;
        if self.sink.publish(verified, attempt).await? != expected_publication(verified.committed()) {
            return Err(locate_error!(DeliveryProblem::Integrity.error(), "delivery.publication.result_matches"));
        }
        self.begin_visibility_wait(entry, DeliveryPhase::AwaitingPublication, completed_at(now, started)).await
    }
    async fn transition(&self, entry: &mut PendingRange<D>, phase: DeliveryPhase, retry_at: i64) -> Result<()> {
        entry.state.verification = None;
        entry.state.phase = phase;
        entry.state.retry_at_ms = retry_at;
        entry.state.problem = None;
        if !matches!(phase, DeliveryPhase::AwaitingData | DeliveryPhase::AwaitingPublication) {
            entry.state.visibility_deadline_ms = None;
        }
        self.journal.save(entry).await
    }
    async fn begin_visibility_wait(&self, entry: &mut PendingRange<D>, phase: DeliveryPhase, now: i64) -> Result<()> {
        let deadline = now.saturating_add(self.policy.visibility_timeout());
        entry.state.visibility_deadline_ms = Some(deadline);
        self.transition(entry, phase, self.policy.first_look(now)).await
    }
    async fn retry_visibility(&self, entry: &mut PendingRange<D>, resend: DeliveryPhase, now: i64) -> Result<()> {
        let deadline = entry
            .state
            .visibility_deadline_ms
            .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error(), "delivery.visibility.deadline_exists"))?;
        if now >= deadline {
            return self.attempt(entry, resend, now).await;
        }
        let phase = entry.state.phase;
        self.transition(entry, phase, self.policy.next_look(deadline, now)).await
    }
    async fn attempt(&self, entry: &mut PendingRange<D>, phase: DeliveryPhase, now: i64) -> Result<()> {
        if phase == DeliveryPhase::DispatchPending {
            entry.state.dispatched_batches = 0;
        }
        let ordinal = entry.state.attempt.as_ref().map_or(Some(1), |attempt| attempt.ordinal.checked_add(1));
        let Some(ordinal) = ordinal.filter(|ordinal| *ordinal <= self.policy.max_attempts) else {
            let error = locate_error!(DeliveryProblem::Capacity.error(), "delivery.attempt.limit");
            entry.state.phase = DeliveryPhase::Quarantined;
            entry.state.quarantine_rule = crate::quarantine::code_rule(&error);
            return Err(error);
        };
        entry.state.attempt = Some(DeliveryAttempt::new(ordinal)?);
        self.transition(entry, phase, now).await
    }
}
fn expected_publication<D: RangeDomain + PartialEq>(range: &CommittedRange<D>) -> Publication {
    Publication { range_id: range.manifest().range_id.clone(), manifest_digest: range.manifest_digest().into() }
}
fn completed_at(now: i64, started: tokio::time::Instant) -> i64 {
    now.saturating_add(started.elapsed().as_millis().min(i64::MAX as u128) as i64)
}

#[cfg(test)]
mod tests {
    use super::DeliveryPolicy;

    /// The seconds after sending in which delivery looks for data that never comes, and the one in which it sends
    /// the data again.
    fn looks(check: u32, expected: Option<u32>) -> Vec<i64> {
        let policy = DeliveryPolicy {
            visibility_delay_ms: check * 1_000,
            visibility_expected_ms: expected.map(|seconds| seconds * 1_000),
            visibility_timeout_ms: Some(360_000),
            ..Default::default()
        };
        let (sent, deadline) = (7_000, 367_000);
        let next = |at: &i64| (*at < deadline).then(|| policy.next_look(deadline, *at));
        std::iter::successors(Some(policy.first_look(sent)), next).map(|at| (at - sent) / 1_000).collect()
    }

    #[test]
    fn delivery_looks_most_often_when_its_rows_are_due_and_sends_again_only_at_the_deadline() {
        assert_eq!(looks(60, None), [60, 120, 180, 240, 300, 360]);
        assert_eq!(looks(60, Some(310)), [60, 120, 180, 240, 300, 310, 320, 330, 350, 360]);
        assert_eq!(looks(30, Some(40)), [30, 40, 50, 60, 80, 110, 140, 170, 200, 230, 260, 290, 320, 350, 360]);
        assert_eq!(looks(10, Some(20))[..5], [10, 20, 30, 40, 50]);
        assert_eq!(looks(60, Some(0)), [0, 10, 20, 40, 80, 140, 200, 260, 320, 360]);
    }
}
