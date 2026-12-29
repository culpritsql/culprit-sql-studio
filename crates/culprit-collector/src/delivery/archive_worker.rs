//! One native archival owner, independent of warehouse requests and warehouse metadata capacity. Most of its time it
//! waits for the archive, so a group of captures goes there side by side. Only their commits follow one another.
use super::archive_driver::{self, ArchiveProgress};
use super::driver::DeliveryPolicy;
use super::evidence::PreparedRange;
use super::journal::{DeliveryJournal, HydrationPriority, PendingRange, unread};
use super::operation::{self, is_its_own};
use super::queue::{GroupRoom, SharedRoom};
use super::recovery::{RecoveryStore, is_lost};
use super::worker::Report;
use crate::{
    ending::Ending,
    failing::{Failed, Stage},
};
use culprit_evidence::delivery::contract::{Contract, MAX_MANIFEST_BYTES};
use culprit_evidence::delivery::mutations::{Fence, PreparedCommit};
use culprit_evidence::delivery::recovery::{CommittedRange, reopen};
use culprit_model::{
    Error, ErrorDetail, Result,
    error_detail::{DeliveryProblem, OutboxProblem},
};
use culprit_protocol::RangeDomain;
use culprit_protocol::{ArchiveOutbox, ArchivedCapture, DeliveryEntry, DeliveryPhase};
use futures_util::future::join_all;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::time::{Instant, error::Elapsed, timeout};
use tokio_util::sync::CancellationToken;

/// As many as the archive's transports send requests at once.
const GROUP: u32 = 8;

pub(super) struct ArchiveWorker<'a, D: RangeDomain + PartialEq> {
    pub outbox: Arc<dyn ArchiveOutbox<Contract, PreparedRange<D>, CommittedRange<D>> + 'a>,
    pub journal: &'a mut DeliveryJournal,
    pub store: &'a dyn RecoveryStore<D>,
    pub fence: Fence,
    pub contract: Contract,
    pub policy: DeliveryPolicy,
    pub delivery: &'a DeliveryJournal,
    pub room: SharedRoom,
    pub known: Known,
}
/// What the next turn takes over from this one. Without it, a turn only asks the archive once more.
#[derive(Default)]
pub(super) struct Known {
    /// Ranges whose row couldn't be read, each with its capture once that has been registered again.
    registered_again: BTreeMap<String, Option<String>>,
    /// The archive's newest range, as long as every commit of this worker got its answer.
    head: Option<Option<String>>,
}
/// Whether the next capture of the group may go on.
enum Settled {
    Yes,
    Retries,
}
/// What an archive turn finds.
enum Next<D: RangeDomain> {
    Group(Vec<PendingRange<D>>),
    /// The first row was damaged, and that is settled now.
    Settled,
    Nothing,
}
type Prepared<D> = std::result::Result<Result<Option<PreparedCommit<D>>>, Elapsed>;

impl<D: RangeDomain + PartialEq> ArchiveWorker<'_, D> {
    /// Pins can be released long after acknowledgement, so every turn also evicts, even when newer captures never stop
    /// arriving.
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
        let mut known = std::mem::take(&mut self.known);
        let (archived, evicted) =
            tokio::join!(self.archive_group(&mut known, now, cancellation, report), self.evict_group(now, report));
        self.known = known;
        Ok(match (archived?, evicted?) {
            (ArchiveProgress::Advanced, _) | (_, ArchiveProgress::Advanced) => ArchiveProgress::Advanced,
            (ArchiveProgress::Idle, ArchiveProgress::Idle) => ArchiveProgress::Idle,
            _ => ArchiveProgress::Waiting,
        })
    }
    /// Changes with every write that can give the next turn something to do.
    pub fn written(&self) -> (u64, u64) {
        (self.journal.written(), self.outbox.written())
    }

    async fn archive_group(
        &self,
        known: &mut Known,
        now: i64,
        cancellation: &CancellationToken,
        report: &Report<'_>,
    ) -> Result<ArchiveProgress> {
        let started = Instant::now();
        let mut room = self.room.for_group();
        let mut group = match self.next_group(known, &mut room, now, report).await? {
            Next::Group(group) => group,
            Next::Settled => return Ok(ArchiveProgress::Advanced),
            Next::Nothing => return Ok(ArchiveProgress::Idle),
        };
        let prepared = join_all(group.iter_mut().map(|range| self.prepare(range, cancellation))).await;
        let mut progress = ArchiveProgress::Waiting;
        for (range, prepared) in group.into_iter().zip(prepared) {
            if cancellation.is_cancelled() {
                break;
            }
            let now = operation::after_elapsed(now, started);
            match self.settle(known, range, prepared, now, cancellation, report).await? {
                Settled::Yes => progress = ArchiveProgress::Advanced,
                // Those behind it keep what they have uploaded.
                Settled::Retries => return Ok(ArchiveProgress::Waiting),
            }
        }
        Ok(progress)
    }
    /// The captures that have waited longest. One that can't go on yet ends the group, and what is wrong with it is
    /// settled once it is the first.
    async fn next_group(
        &self,
        known: &mut Known,
        room: &mut GroupRoom,
        now: i64,
        report: &Report<'_>,
    ) -> Result<Next<D>> {
        let mut group: Vec<PendingRange<D>> = Vec::new();
        let (rows, _) = self.journal.pending(0, GROUP).await?;
        for id in &rows {
            match self.load(id).await {
                // Those behind it would pass it. The archive gets the captures in their order.
                Ok(Ok(range)) if self.rests(&range.manifest.capture.observation_id, now) => {
                    return Ok(Next::Group(group));
                }
                Ok(Ok(range)) if joins(&range, room, now) => group.push(range),
                Ok(Ok(_)) => return Ok(Next::Group(group)),
                Ok(Err(_)) | Err(_) if !group.is_empty() => return Ok(Next::Group(group)),
                Ok(Err(error)) => {
                    // The next rows are registered again as well, or they would go ahead of it.
                    for behind in rows.iter().filter(|row| *row != id) {
                        self.journal.forget(behind).await?;
                    }
                    self.give_up_row(known, id, error, report).await?;
                    return Ok(Next::Settled);
                }
                Err(error) => return Err(error),
            }
        }
        if group.len() == GROUP as usize {
            return Ok(Next::Group(group));
        }
        let waiting = match self.outbox.next_archive(GROUP).await {
            Err(_) if !group.is_empty() => vec![],
            waiting => waiting?,
        };
        if group.is_empty() && waiting.is_empty() {
            return Ok(Next::Nothing);
        }
        for observation in waiting {
            if group.len() == GROUP as usize {
                break;
            }
            if group.iter().any(|range| range.manifest.capture.observation_id == observation) {
                continue;
            }
            if self.rests(&observation, now) {
                break;
            }
            let prepared = match self.outbox.prepare_archive(&observation, self.contract.clone()).await {
                // The Outbox names the capture that it set aside, with its connection and the broken rule.
                Err(_) if self.outbox.is_quarantined(&observation).await? => continue,
                Err(_) if !group.is_empty() => break,
                Err(error) => {
                    self.rests_or_is_given_up(Stage::Archive, &observation, &error, now).await?;
                    report.emit(None, Err(error));
                    return Ok(Next::Settled);
                }
                Ok(prepared) => prepared,
            };
            let id = &prepared.manifest().range_id;
            if let Some(capture) = known.registered_again.get_mut(id) {
                *capture = Some(observation);
            }
            let row = match self.journal.register(&prepared).await {
                Err(error) if error.detail == Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)) => Ok(Err(error)),
                Err(error) => Err(error),
                Ok(()) => self.load(id).await,
            };
            match row {
                Ok(Ok(range)) if joins(&range, room, now) => group.push(range),
                Ok(Ok(_)) => break,
                Ok(Err(_)) | Err(_) if !group.is_empty() => break,
                Ok(Err(error)) => {
                    self.give_up_row(known, id, error, report).await?;
                    return Ok(Next::Settled);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(Next::Group(group))
    }
    fn rests(&self, observation: &str, now: i64) -> bool {
        self.journal.waits(Stage::Archive, observation, now)
    }
    /// The inner error is only about this row.
    async fn load(&self, id: &str) -> Result<Result<PendingRange<D>>> {
        match self.journal.load::<D>(id).await {
            Err(error) if Ending::of(&error).is_some() => Err(error),
            loaded => Ok(loaded),
        }
    }
    /// What failed with this capture alone. True when it was tried so often that it is quarantined now, so that the
    /// others go on. Any other error is about the whole turn.
    async fn rests_or_is_given_up(&self, stage: Stage, observation: &str, error: &Error, now: i64) -> Result<bool> {
        if !is_its_own(error) {
            return Err(error.clone());
        }
        let fate = self.journal.failed(Failed::new(stage, observation), error, now).await?;
        if fate.is_given_up() {
            self.outbox.quarantine_archive(observation, crate::quarantine::code_rule(error)).await?;
        }
        Ok(fate.is_given_up())
    }
    /// The Outbox still has the capture, so it is registered again, and the store recognizes what it already has.
    /// When that row can't be read either, the capture is quarantined.
    async fn give_up_row(&self, known: &mut Known, id: &str, error: Error, report: &Report<'_>) -> Result<()> {
        let before = unread(id, DeliveryPhase::Captured);
        let result = match known.registered_again.insert(id.into(), None).flatten() {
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
        report.emit(Some(&before), result);
        Ok(())
    }
    /// Everything up to the commit. Each step has its own deadline.
    async fn prepare(&self, range: &mut PendingRange<D>, cancellation: &CancellationToken) -> Prepared<D> {
        while range.state.phase == DeliveryPhase::Captured && !cancellation.is_cancelled() {
            let step = archive_driver::prepare(self.journal, self.store, range, &self.fence);
            match timeout(self.deadline(), step).await {
                Ok(Ok(None)) => {}
                ended => return ended,
            }
        }
        Ok(Ok(None))
    }
    fn deadline(&self) -> Duration {
        Duration::from_millis(u64::from(self.policy.request_timeout_ms))
    }
    /// Commits a prepared range and tells the Outbox.
    async fn settle(
        &self,
        known: &mut Known,
        mut range: PendingRange<D>,
        prepared: Prepared<D>,
        now: i64,
        cancellation: &CancellationToken,
        report: &Report<'_>,
    ) -> Result<Settled> {
        let started = Instant::now();
        let before = range.status();
        let id = range.id().to_owned();
        let observation = range.manifest.capture.observation_id.clone();
        let (committed, entry) = match before.phase {
            // The archive transaction may have survived a crash before its nonfatal quarantine reached the Outbox.
            DeliveryPhase::Quarantined => {
                self.outbox.quarantine_archive(&observation, before.quarantine_rule.clone()).await?;
                report.emit(None, Ok(before));
                return Ok(Settled::Yes);
            }
            DeliveryPhase::Captured => {
                let mut committed = None;
                let operation = match prepared {
                    Ok(Ok(None)) => return Ok(Settled::Retries),
                    Ok(Ok(Some(prepared))) => {
                        let commit = self.commit(known, &mut range, prepared, now);
                        timeout(self.deadline(), commit).await.map(|range| range.map(|range| committed = Some(range)))
                    }
                    Ok(Err(error)) => Ok(Err(error)),
                    Err(elapsed) => Err(elapsed),
                };
                let ended = operation::after_elapsed(now, started);
                match operation::finish(self.journal, &id, range, operation, ended, self.policy).await {
                    Ok(entry) => (committed, entry),
                    Err(error) => {
                        report.emit(Some(&before), Err(error.clone()));
                        if Ending::of(&error).is_some() {
                            return Err(error);
                        }
                        let entry = self.journal.status(&id).await?;
                        if entry.phase != DeliveryPhase::Quarantined {
                            return Ok(Settled::Retries);
                        }
                        self.outbox.quarantine_archive(&observation, entry.quarantine_rule).await?;
                        return Ok(Settled::Yes);
                    }
                }
            }
            // The process ended between the commit and this step.
            _ => (None, before.clone()),
        };
        if cancellation.is_cancelled() {
            report.emit(Some(&before), Ok(entry));
            return Ok(Settled::Retries);
        }
        let committed = match committed {
            Some(committed) => committed,
            None => reopen(self.store, &id).await?,
        };
        if let Err(error) = self.outbox.mark_archived(&committed).await {
            let is_set_aside = self.outbox.is_quarantined(&observation).await?
                || self.rests_or_is_given_up(Stage::Archive, &observation, &error, now).await?;
            if !is_set_aside {
                report.emit(Some(&before), Err(error));
                return Ok(Settled::Retries);
            }
            // The store has the range, so it is delivered.
            only_archive_intact(&id, &error, report);
        }
        self.journal.forget_archive(&committed).await?;
        self.journal.went_well(Stage::Archive, &observation).await?;
        // A delivery journal that is full or broken must not hold up the archive. Delivery reports a broken one itself,
        // and its scan of the store finds the range once there is room.
        let ended = operation::after_elapsed(now, started);
        let _ = self.delivery.restore(&committed, HydrationPriority::Current, ended).await;
        report.emit(Some(&before), Ok(entry));
        Ok(Settled::Yes)
    }
    /// Without an answer nobody knows the archive's head any more.
    async fn commit(
        &self,
        known: &mut Known,
        range: &mut PendingRange<D>,
        prepared: PreparedCommit<D>,
        now: i64,
    ) -> Result<CommittedRange<D>> {
        let head = match known.head.take() {
            Some(head) => head,
            None => self.store.checkpoint_head().await?,
        };
        let next = if prepared.was_committed() { head.clone() } else { Some(range.id().to_owned()) };
        let committed =
            archive_driver::commit(self.journal, self.store, range, &self.fence, head.as_deref(), prepared, now)
                .await?;
        known.head = Some(next);
        Ok(committed)
    }

    async fn evict_group(&self, now: i64, report: &Report<'_>) -> Result<ArchiveProgress> {
        let mut captures = self.outbox.next_eviction(GROUP).await?;
        if captures.is_empty() {
            return Ok(ArchiveProgress::Idle);
        }
        captures.retain(|capture| !self.journal.waits(Stage::Eviction, &capture.observation_id, now));
        let mut room = self.room.for_group();
        let group = captures.iter().take_while(|capture| room.take(capture.bytes.min(MAX_MANIFEST_BYTES as u64), 0));
        let copies = join_all(group.map(|capture| async move { (capture, self.archived_copy(capture).await) })).await;
        let mut evicted = false;
        let mut failed = None;
        for (capture, copy) in copies {
            let observation = &capture.observation_id;
            let error = match copy {
                Ok(range) => match self.outbox.evict(&range).await {
                    Ok(done) => {
                        evicted |= done;
                        self.journal.went_well(Stage::Eviction, observation).await?;
                        continue;
                    }
                    Err(error) if self.outbox.is_quarantined(observation).await? => {
                        only_archive_intact(&capture.range_id, &error, report);
                        evicted = true;
                        continue;
                    }
                    Err(error) => error,
                },
                // It stays for an operator. The next captures don't wait for it.
                Err(error) if is_lost(&error) => {
                    self.outbox.quarantine_archive(observation, crate::quarantine::only_copy()).await?;
                    evicted = true;
                    continue;
                }
                Err(error) => error,
            };
            if !is_its_own(&error) {
                failed = Some(error);
                continue;
            }
            self.rests_or_is_given_up(Stage::Eviction, observation, &error, now).await?;
            report.emit(Some(&unread(&capture.range_id, DeliveryPhase::Committed)), Err(error));
        }
        let progress = if evicted { ArchiveProgress::Advanced } else { ArchiveProgress::Waiting };
        failed.map_or(Ok(progress), Err)
    }
    async fn archived_copy(&self, capture: &ArchivedCapture) -> Result<CommittedRange<D>> {
        let range = reopen(self.store, &capture.range_id).await?;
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

/// Whether the range is due and fits into the group.
fn joins<D: RangeDomain>(range: &PendingRange<D>, room: &mut GroupRoom, now: i64) -> bool {
    let waits = range.state.phase == DeliveryPhase::Captured && range.state.retry_at_ms > now;
    let payloads = range.manifest.payloads().map(|payload| payload.bytes).sum();
    !waits && room.take(range.manifest_bytes as u64, payloads)
}

/// The Outbox has set its own copy aside because of `error`.
fn only_archive_intact(range_id: &str, error: &Error, report: &Report<'_>) {
    let error = OutboxProblem::OnlyArchiveIntact.error().with_diagnostic_from(error);
    report.emit(Some(&unread(range_id, DeliveryPhase::Committed)), Err(error));
}
