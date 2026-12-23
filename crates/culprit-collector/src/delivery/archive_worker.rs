//! One native archival owner, independent of warehouse requests and warehouse metadata capacity.
use super::archive_driver::ArchiveDriver;
use super::archive_driver::{ArchiveProgress, ArchiveStep};
use super::driver::DeliveryPolicy;
use super::evidence::PreparedRange;
use super::journal::{DeliveryJournal, HydrationPriority};
use super::recovery::{RecoveryStore, is_lost};
use super::worker::Report;
use super::worker::fatal;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::mutations::Fence;
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_model::{Result, error_detail::DeliveryProblem};
use culprit_protocol::RangeDomain;
use culprit_protocol::{ArchiveOutbox, ArchivedCapture, DeliveryEntry, DeliveryPhase};
use tokio_util::sync::CancellationToken;
pub(super) struct ArchiveWorker<'a, D: RangeDomain + PartialEq> {
    pub outbox: Box<dyn ArchiveOutbox<Contract, PreparedRange<D>, CommittedRange<D>> + 'a>,
    pub journal: &'a mut DeliveryJournal,
    pub store: &'a dyn RecoveryStore<D>,
    pub fence: Fence,
    pub contract: Contract,
    pub policy: DeliveryPolicy,
    pub delivery: &'a DeliveryJournal,
}
impl<D: RangeDomain + PartialEq> ArchiveWorker<'_, D> {
    pub async fn work_once(
        &mut self,
        now: i64,
        cancellation: &CancellationToken,
        report: &Report<'_>,
    ) -> Result<ArchiveProgress> {
        if cancellation.is_cancelled() {
            return Ok(ArchiveProgress::Waiting);
        }
        self.journal.bind_store(self.store.id()).await?;
        let progress = self.archive_one(now, cancellation, report).await?;
        // Pins can be released long after acknowledgement. Reserve one retirement
        // on every turn, even when newer captures never stop arriving.
        if !cancellation.is_cancelled() && self.retire_one().await? {
            return Ok(ArchiveProgress::Advanced);
        }
        Ok(progress)
    }

    async fn archive_one(
        &mut self,
        now: i64,
        cancellation: &CancellationToken,
        report: &Report<'_>,
    ) -> Result<ArchiveProgress> {
        let (pending, _) = self.journal.pending(0, 1).await?;
        if let Some(id) = pending.first() {
            return self.advance(id, now, cancellation, report).await;
        }
        if let Some(id) = self.outbox.next_archive().await? {
            let prepared = self.outbox.prepare_archive(&id, self.contract.clone()).await?;
            self.journal.register(&prepared).await?;
            return self.advance(&prepared.manifest().range_id, now, cancellation, report).await;
        }
        Ok(ArchiveProgress::Waiting)
    }
    async fn advance(
        &mut self,
        id: &str,
        now: i64,
        cancellation: &CancellationToken,
        report: &Report<'_>,
    ) -> Result<ArchiveProgress> {
        let started = tokio::time::Instant::now();
        let before = self.journal.status(id).await?;
        // The archive transaction may have survived a crash before its nonfatal quarantine reached the Outbox.
        if before.phase == DeliveryPhase::Quarantined && before.problem == Some(DeliveryProblem::Integrity) {
            self.quarantine_capture(&before).await?;
            report.emit(None, Ok(before))?;
            return Ok(ArchiveProgress::Waiting);
        }
        let result = ArchiveDriver::new(self.journal, self.store, self.policy)?.step(id, &self.fence, now).await;
        match result {
            Ok(ArchiveStep { entry, progress, committed }) => {
                if entry.phase == DeliveryPhase::Committed && !cancellation.is_cancelled() {
                    let committed = match committed {
                        Some(committed) => committed,
                        // The process ended between the commit and this step.
                        None => culprit_evidence::delivery::recovery::reopen(self.store, id).await?,
                    };
                    self.outbox.mark_archived(&committed).await?;
                    self.journal.forget_archive(&committed).await?;
                    // A delivery journal that is full or broken must not hold up the archive. Delivery reports a broken
                    // one itself, and its scan of the store finds the range once there is room.
                    let _ = self
                        .delivery
                        .restore(&committed, HydrationPriority::Current, super::operation::after_elapsed(now, started))
                        .await;
                }
                report.emit(Some(&before), Ok(entry))?;
                Ok(progress)
            }
            Err(error) => {
                report.emit(Some(&before), Err(error.clone()))?;
                if fatal(&error) {
                    return Err(error);
                }
                let entry = self.journal.status(id).await?;
                if entry.phase == DeliveryPhase::Quarantined {
                    self.quarantine_capture(&entry).await?;
                }
                Ok(ArchiveProgress::Waiting)
            }
        }
    }
    async fn quarantine_capture(&self, entry: &DeliveryEntry) -> Result<()> {
        let range = self.journal.load::<D>(&entry.range_id).await?;
        self.outbox.quarantine_archive(&range.manifest.capture.observation_id, entry.quarantine_rule.clone()).await
    }
    async fn retire_one(&self) -> Result<bool> {
        let Some(capture) = self.outbox.next_eviction().await? else { return Ok(false) };
        match self.archived_copy(&capture).await {
            Ok(range) => self.outbox.evict(&range).await,
            // It stays for an operator. The next captures don't wait for it.
            Err(error) if is_lost(&error) => {
                let only_copy =
                    culprit_model::locate_error!(DeliveryProblem::Integrity.error(), "delivery.archive.only_copy");
                let rule = crate::quarantine::code_rule(&only_copy);
                self.outbox.quarantine_archive(&capture.observation_id, rule).await?;
                Ok(true)
            }
            Err(error) => Err(error),
        }
    }
    async fn archived_copy(&self, capture: &ArchivedCapture) -> Result<CommittedRange<D>> {
        let range = culprit_evidence::delivery::recovery::reopen(self.store, &capture.range_id).await?;
        if range.manifest().capture.observation_id != capture.observation_id
            || range.manifest_digest() != capture.manifest_sha256
        {
            return Err(culprit_model::locate_error!(
                DeliveryProblem::Integrity.error(),
                "delivery.archive.retirement_receipt"
            ));
        }
        Ok(range)
    }
}
