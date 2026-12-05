//! One native archival owner, independent of warehouse requests and warehouse metadata capacity.
use super::archive_driver::ArchiveDriver;
use super::driver::DeliveryPolicy;
use super::evidence::PreparedRange;
use super::journal::DeliveryJournal;
use super::recovery::RecoveryStore;
use super::worker::Report;
use super::worker::fatal;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::mutations::Fence;
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_model::{Result, error_detail::DeliveryProblem};
use culprit_protocol::RangeDomain;
use culprit_protocol::{ArchiveOutbox, DeliveryEntry, DeliveryPhase, OutboxCaptureState};
use culprit_read::cancellation::CollectionCancellation;
use std::sync::Arc;
use tokio::sync::Notify;
pub(super) struct ArchiveWorker<'a, D: RangeDomain + PartialEq> {
    pub outbox: Box<dyn ArchiveOutbox<Contract, PreparedRange<D>, CommittedRange<D>> + 'a>,
    pub journal: &'a mut DeliveryJournal,
    pub store: &'a dyn RecoveryStore<D>,
    pub fence: Fence,
    pub contract: Contract,
    pub policy: DeliveryPolicy,
    pub maintenance_cursor: Option<String>,
    pub committed: Arc<Notify>,
}
impl<D: RangeDomain + PartialEq> ArchiveWorker<'_, D> {
    pub async fn work_once(
        &mut self,
        now: i64,
        cancellation: &CollectionCancellation,
        report: &Report<'_>,
    ) -> Result<()> {
        if cancellation.is_cancelled() {
            return Ok(());
        }
        self.journal.bind_store(self.store.id()).await?;
        let (pending, _) = self.journal.pending(0, 1).await?;
        if let Some(id) = pending.first() {
            return self.advance(id, now, cancellation, report).await;
        }
        if let Some(id) = self.outbox.next_archive().await? {
            let prepared = self.outbox.prepare_archive(&id, self.contract.clone()).await?;
            self.journal.register(&prepared).await?;
            return self.advance(&prepared.manifest().range_id, now, cancellation, report).await;
        }
        self.maintain(cancellation).await
    }
    async fn advance(
        &mut self,
        id: &str,
        now: i64,
        cancellation: &CollectionCancellation,
        report: &Report<'_>,
    ) -> Result<()> {
        let before = self.journal.status(id).await?;
        // The archive transaction may have survived a crash before its nonfatal quarantine reached the Outbox.
        if before.phase == DeliveryPhase::Quarantined && before.problem == Some(DeliveryProblem::Integrity) {
            self.quarantine_capture(&before).await?;
            return report.emit(None, Ok(before));
        }
        let result = ArchiveDriver::new(self.journal, self.store, self.policy)?.step(id, &self.fence, now).await;
        match result {
            Ok(entry) => {
                if entry.phase == DeliveryPhase::Committed && !cancellation.is_cancelled() {
                    let committed = culprit_evidence::delivery::recovery::reopen(self.store, id).await?;
                    self.outbox.mark_archived(&committed).await?;
                    self.journal.forget_archive(&committed).await?;
                    self.committed.notify_one();
                }
                report.emit(Some(&before), Ok(entry))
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
                Ok(())
            }
        }
    }
    async fn quarantine_capture(&self, entry: &DeliveryEntry) -> Result<()> {
        let range = self.journal.load::<D>(&entry.range_id).await?;
        self.outbox.quarantine_archive(&range.manifest.capture.observation_id, entry.quarantine_rule.clone()).await
    }
    async fn maintain(&mut self, cancellation: &CollectionCancellation) -> Result<()> {
        let page = self.outbox.archive_page(32, self.maintenance_cursor.as_deref()).await?;
        for capture in page.entries {
            if cancellation.is_cancelled() {
                return Ok(());
            }
            let id = &capture.observation_id;
            if capture.state != OutboxCaptureState::Ready || self.outbox.eviction_candidate(id).await? != Some(true) {
                continue;
            }
            if let Some(range) = self.outbox.archive_range(id).await? {
                self.outbox.evict(&culprit_evidence::delivery::recovery::reopen(self.store, &range).await?).await?;
            }
        }
        self.maintenance_cursor = page.next_cursor;
        Ok(())
    }
}
