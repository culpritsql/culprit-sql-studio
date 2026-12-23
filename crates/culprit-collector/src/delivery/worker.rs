//! Native archiving and analytical delivery own separate progress journals and independent I/O futures.
use super::archive_worker::ArchiveWorker;
use super::committed_cache::CommittedRangeCache;
use super::driver::DeliveryDriver;
use super::driver::DeliveryPolicy;
use super::evidence::PreparedRange;
use super::hydration::Hydration;
use super::journal::DeliveryJournal;
use super::recovery::RecoveryStore;
use super::sink::TelemetrySink;
use crate::lifecycle::with_background;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::mutations::Fence;
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_model::error_detail::{DeliveryProblem, OutboxProblem};
use culprit_model::locate_error;
use culprit_model::{Error, Result};
use culprit_protocol::RangeDomain;
use culprit_protocol::{ArchiveOutbox, DeliveryEntry};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
const WORK_PAGE: u32 = 32;
const HISTORY_WORK_PAGE: u32 = WORK_PAGE / 2;
const RECENT_WORK_PAGE: u32 = WORK_PAGE - HISTORY_WORK_PAGE;
const TURN_DELAY: Duration = Duration::from_millis(250);
type ReportDelivery<'a> = dyn Fn(Option<&DeliveryEntry>, Result<DeliveryEntry>) -> Result<()> + Sync + 'a;

pub(super) struct Report<'a>(&'a ReportDelivery<'a>);

impl Report<'_> {
    pub(super) fn emit(&self, before: Option<&DeliveryEntry>, result: Result<DeliveryEntry>) -> Result<()> {
        (self.0)(before, result.map_err(Error::without_native_detail)).map_err(Error::without_native_detail)
    }
}

pub struct DeliveryJournals<'a> {
    pub archive: &'a mut DeliveryJournal,
    pub analytical: &'a mut DeliveryJournal,
}
pub struct DeliveryWorker<'a, D: RangeDomain + PartialEq> {
    archive: ArchiveWorker<'a, D>,
    analytical: AnalyticalWorker<'a, D>,
}
struct AnalyticalWorker<'a, D: RangeDomain + PartialEq> {
    journal: &'a mut DeliveryJournal,
    store: &'a dyn RecoveryStore<D>,
    sink: &'a dyn TelemetrySink<D>,
    fence: Fence,
    policy: DeliveryPolicy,
    after: u64,
    capabilities: CommittedRangeCache<D>,
    hydration: Hydration<D>,
}
impl<'a, D: RangeDomain + PartialEq> DeliveryWorker<'a, D> {
    pub fn new(
        outbox: impl ArchiveOutbox<Contract, PreparedRange<D>, CommittedRange<D>> + 'a,
        journals: DeliveryJournals<'a>,
        recovery: &'a dyn RecoveryStore<D>,
        sink: &'a dyn TelemetrySink<D>,
        fence: Fence,
        contract: Contract,
        policy: DeliveryPolicy,
    ) -> Result<Self> {
        contract.validate()?;
        policy.validate()?;
        if fence.store_id() != recovery.id() || outbox.recovery_store_id() != Some(recovery.id()) {
            return Err(locate_error!(DeliveryProblem::Fenced.error()));
        }
        let (committed, hydration) = Hydration::new();
        Ok(Self {
            archive: ArchiveWorker {
                outbox: Box::new(outbox),
                journal: journals.archive,
                store: recovery,
                fence: fence.clone(),
                contract,
                policy,
                committed,
            },
            analytical: AnalyticalWorker {
                journal: journals.analytical,
                store: recovery,
                sink,
                fence,
                policy,
                after: 0,
                capabilities: CommittedRangeCache::default(),
                hydration,
            },
        })
    }
    pub async fn run(&mut self, cancellation: &CancellationToken, report: &ReportDelivery<'_>) -> Result<()> {
        let report = Report(report);
        let archive = async {
            let mut failed_turns = 0;
            while !cancellation.is_cancelled() {
                let result = self.archive.work_once(chrono::Utc::now().timestamp_millis(), cancellation, &report).await;
                if matches!(result, Ok(super::archive_driver::ArchiveProgress::Advanced)) {
                    failed_turns = 0;
                    tokio::task::yield_now().await;
                    continue;
                }
                let delay =
                    handle_turn(result.map(|_| ()), &report, self.archive.policy, "archive", &mut failed_turns)?;
                wait(cancellation, delay).await;
            }
            Ok(())
        };
        let analytical = async {
            let mut failed_turns = 0;
            while !cancellation.is_cancelled() {
                let delay = handle_turn(
                    self.analytical.work_once(chrono::Utc::now().timestamp_millis(), cancellation, &report).await,
                    &report,
                    self.analytical.policy,
                    "analytical",
                    &mut failed_turns,
                )?;
                wait(cancellation, delay).await;
            }
            Ok(())
        };
        with_background(cancellation, archive, analytical).await.map_err(Error::without_native_detail)
    }
    /// The two loops of `run` turn at different speeds, so a test takes their turns one at a time.
    #[cfg(test)]
    pub(super) async fn archive_turn(
        &mut self,
        now: i64,
        cancellation: &CancellationToken,
    ) -> Result<super::archive_driver::ArchiveProgress> {
        self.archive.work_once(now, cancellation, &Report(&|_, result| result.map(|_| ()))).await
    }
    #[cfg(test)]
    pub(super) async fn delivery_turn(&mut self, now: i64, cancellation: &CancellationToken) -> Result<()> {
        self.analytical.work_once(now, cancellation, &Report(&|_, result| result.map(|_| ()))).await
    }
    #[cfg(any(test, feature = "test-support"))]
    pub async fn work_once(
        &mut self,
        now: i64,
        cancellation: &CancellationToken,
        report: impl FnMut(Option<&DeliveryEntry>, Result<DeliveryEntry>) -> Result<()> + Send,
    ) -> Result<()> {
        let report = std::sync::Mutex::new(report);
        let callback = |before: Option<&DeliveryEntry>, result: Result<DeliveryEntry>| {
            report.lock().map_err(|_| DeliveryProblem::Storage.error())?(before, result)
        };
        let report = Report(&callback);
        handle_turn(
            self.archive.work_once(now, cancellation, &report).await.map(|_| ()),
            &report,
            self.archive.policy,
            "archive",
            &mut 0,
        )?;
        handle_turn(
            self.analytical.work_once(now, cancellation, &report).await,
            &report,
            self.analytical.policy,
            "analytical",
            &mut 0,
        )
        .map(|_| ())
    }
}
impl<D: RangeDomain + PartialEq> AnalyticalWorker<'_, D> {
    async fn work_once(&mut self, now: i64, cancellation: &CancellationToken, report: &Report<'_>) -> Result<()> {
        if cancellation.is_cancelled() {
            return Ok(());
        }
        self.journal.bind_store(self.store.id()).await?;
        self.journal.compact_retired(WORK_PAGE).await?;
        let hydration = self.hydration.step(self.journal, self.store, self.policy, now).await;
        if hydration.as_ref().err().is_some_and(fatal) {
            return hydration;
        }
        // Reserve progress for old work while admitting current observations ahead of a cold backlog.
        let (historical, next) = self.journal.pending(self.after, HISTORY_WORK_PAGE).await?;
        let mut ids = self.journal.recent_pending(RECENT_WORK_PAGE).await?;
        for id in historical {
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        for id in ids {
            if cancellation.is_cancelled() {
                return Ok(());
            }
            let Some(before) = self.journal.due_status(&id, now).await? else { continue };
            let result = DeliveryDriver::new(self.journal, self.store, self.sink, &mut self.capabilities, self.policy)?
                .step(&id, &self.fence, now)
                .await;
            let error = result.as_ref().err().filter(|error| fatal(error)).cloned();
            report.emit(Some(&before), result)?;
            if let Some(error) = error {
                return Err(error);
            }
        }
        self.after = next.unwrap_or(0);
        hydration
    }
}
fn handle_turn(
    result: Result<()>,
    report: &Report<'_>,
    policy: DeliveryPolicy,
    worker: &str,
    failed_turns: &mut u32,
) -> Result<Duration> {
    if let Err(error) = result {
        let error = error.without_native_detail();
        report.emit(None, Err(error.clone()))?;
        if fatal(&error) {
            return Err(error);
        }
        // Supervisor failures have no retained range. Range retries have their own journal budget.
        *failed_turns = failed_turns.saturating_add(1);
        // A full outbox is waiting for this worker, so giving up here would keep it full.
        if *failed_turns >= policy.max_attempts && !OutboxProblem::refused_for_room(&error) {
            return Err(locate_error!(DeliveryProblem::Capacity.error(), "delivery.worker.retry_limit"));
        }
        let delay = super::operation::retry_delay_ms(worker, *failed_turns, policy.retry_delay_ms, &error);
        return Ok(Duration::from_millis(delay as u64).max(TURN_DELAY));
    }
    *failed_turns = 0;
    Ok(TURN_DELAY)
}
async fn wait(cancellation: &CancellationToken, delay: Duration) {
    tokio::select! {biased;_=cancellation.cancelled()=>{},_=tokio::time::sleep(delay)=>{}}
}
pub(super) fn fatal(error: &culprit_model::Error) -> bool {
    !OutboxProblem::refused_for_room(error)
        && !matches!(
            error.detail,
            Some(culprit_model::ErrorDetail::Delivery(
                DeliveryProblem::Transport
                    | DeliveryProblem::NotReady
                    | DeliveryProblem::Capacity
                    | DeliveryProblem::Conflict
                    | DeliveryProblem::Integrity
            ))
        )
}

#[cfg(test)]
mod tests;
