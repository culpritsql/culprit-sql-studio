//! One native archival owner, independent of warehouse requests and warehouse metadata capacity.
use super::archive_driver::ArchiveDriver;
use super::archive_driver::{ArchiveProgress, ArchiveStep};
use super::driver::DeliveryPolicy;
use super::evidence::PreparedRange;
use super::journal::{DeliveryJournal, HydrationPriority, unread};
use super::recovery::{RecoveryStore, is_lost};
use super::worker::Report;
use super::worker::fatal;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::mutations::Fence;
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_model::{
    Error, ErrorDetail, Result,
    error_detail::{DeliveryProblem, OutboxProblem},
};
use culprit_protocol::RangeDomain;
use culprit_protocol::{ArchiveOutbox, ArchivedCapture, DeliveryEntry, DeliveryPhase};
use std::collections::BTreeMap;
use tokio_util::sync::CancellationToken;
pub(super) struct ArchiveWorker<'a, D: RangeDomain + PartialEq> {
    pub outbox: Box<dyn ArchiveOutbox<Contract, PreparedRange<D>, CommittedRange<D>> + 'a>,
    pub journal: &'a mut DeliveryJournal,
    pub store: &'a dyn RecoveryStore<D>,
    pub fence: Fence,
    pub contract: Contract,
    pub policy: DeliveryPolicy,
    pub delivery: &'a DeliveryJournal,
    /// Ranges whose row couldn't be read, each with its capture once that has been registered again.
    pub registered_again: BTreeMap<String, Option<String>>,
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
        if !cancellation.is_cancelled() && self.retire_one(report).await? {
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
        let Some(observation) = self.outbox.next_archive().await? else { return Ok(ArchiveProgress::Waiting) };
        let prepared = match self.outbox.prepare_archive(&observation, self.contract.clone()).await {
            Err(error) if self.outbox.is_quarantined(&observation).await? => {
                report.emit(None, Err(error))?;
                return Ok(ArchiveProgress::Advanced);
            }
            prepared => prepared?,
        };
        let id = &prepared.manifest().range_id;
        if let Some(capture) = self.registered_again.get_mut(id) {
            *capture = Some(observation);
        }
        match self.journal.register(&prepared).await {
            Err(error) if error.detail == Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)) => {
                self.give_up_row(id, error, report).await
            }
            registered => {
                registered?;
                self.advance(id, now, cancellation, report).await
            }
        }
    }
    /// The Outbox still has the capture, so it is registered again, and the store recognizes what it already has.
    /// When that row can't be read either, the capture is quarantined.
    async fn give_up_row(&mut self, id: &str, error: Error, report: &Report<'_>) -> Result<ArchiveProgress> {
        let before = unread(id, DeliveryPhase::Captured);
        let result = match self.registered_again.insert(id.into(), None).flatten() {
            None => Err(error),
            Some(observation) => {
                let quarantine_rule = crate::quarantine::code_rule(&error);
                self.outbox.quarantine_archive(&observation, quarantine_rule.clone()).await?;
                let phase = DeliveryPhase::Quarantined;
                Ok(DeliveryEntry {
                    phase,
                    problem: Some(DeliveryProblem::Integrity),
                    quarantine_rule,
                    ..before.clone()
                })
            }
        };
        self.journal.forget(id).await?;
        report.emit(Some(&before), result)?;
        Ok(ArchiveProgress::Advanced)
    }
    async fn advance(
        &mut self,
        id: &str,
        now: i64,
        cancellation: &CancellationToken,
        report: &Report<'_>,
    ) -> Result<ArchiveProgress> {
        let started = tokio::time::Instant::now();
        let range = match self.journal.load::<D>(id).await {
            Err(error) if !fatal(&error) => return self.give_up_row(id, error, report).await,
            range => range?,
        };
        let before = range.status();
        let observation = range.manifest.capture.observation_id.clone();
        // The archive transaction may have survived a crash before its nonfatal quarantine reached the Outbox.
        if before.phase == DeliveryPhase::Quarantined {
            self.outbox.quarantine_archive(&observation, before.quarantine_rule.clone()).await?;
            report.emit(None, Ok(before))?;
            return Ok(ArchiveProgress::Waiting);
        }
        let result = ArchiveDriver::new(self.journal, self.store, self.policy)?.step(range, &self.fence, now).await;
        match result {
            Ok(ArchiveStep { entry, progress, committed }) => {
                if entry.phase == DeliveryPhase::Committed && !cancellation.is_cancelled() {
                    let committed = match committed {
                        Some(committed) => committed,
                        // The process ended between the commit and this step.
                        None => culprit_evidence::delivery::recovery::reopen(self.store, id).await?,
                    };
                    match self.outbox.mark_archived(&committed).await {
                        // The store has the range, so it is delivered.
                        Err(error) if self.outbox.is_quarantined(&observation).await? => {
                            only_archive_intact(id, &error, report)?;
                        }
                        marked => marked?,
                    }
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
                    self.outbox.quarantine_archive(&observation, entry.quarantine_rule).await?;
                }
                Ok(ArchiveProgress::Waiting)
            }
        }
    }
    async fn retire_one(&self, report: &Report<'_>) -> Result<bool> {
        let Some(capture) = self.outbox.next_eviction().await? else { return Ok(false) };
        match self.archived_copy(&capture).await {
            Ok(range) => match self.outbox.evict(&range).await {
                Err(error) if self.outbox.is_quarantined(&capture.observation_id).await? => {
                    only_archive_intact(&capture.range_id, &error, report)?;
                    Ok(true)
                }
                evicted => evicted,
            },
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

/// The Outbox has set its own copy aside because of `error`.
fn only_archive_intact(range_id: &str, error: &Error, report: &Report<'_>) -> Result<()> {
    let error = OutboxProblem::OnlyArchiveIntact.error().with_diagnostic_from(error);
    report.emit(Some(&unread(range_id, DeliveryPhase::Committed)), Err(error))
}
