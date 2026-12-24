//! Native archiving and analytical delivery own separate progress journals and independent I/O futures.
use super::archive_worker::ArchiveWorker;
use super::columns::{ColumnCheck, Obstacles};
use super::committed_cache::CommittedRangeCache;
use super::driver::DeliveryDriver;
use super::driver::DeliveryPolicy;
use super::evidence::PreparedRange;
use super::hydration::Scans;
use super::journal::DeliveryJournal;
use super::queue::{PLACES, Place, Queue};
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
use culprit_protocol::{ArchiveOutbox, DeliveryEntry, DeliveryPhase};
use std::time::Duration;
use tokio::{sync::Mutex, time::Instant};
use tokio_util::sync::CancellationToken;
const TURN_DELAY: Duration = Duration::from_millis(250);
type Clock<'a> = dyn Fn() -> i64 + Sync + 'a;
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
    scans: Scans<'a, D>,
}
struct AnalyticalWorker<'a, D: RangeDomain + PartialEq> {
    journal: &'a DeliveryJournal,
    store: &'a dyn RecoveryStore<D>,
    sink: &'a dyn TelemetrySink<D>,
    fence: Fence,
    policy: DeliveryPolicy,
    capabilities: CommittedRangeCache<D>,
    columns: ColumnCheck,
    queue: Mutex<Queue>,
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
        let analytical: &'a DeliveryJournal = journals.analytical;
        let queue = Queue::default();
        Ok(Self {
            archive: ArchiveWorker {
                outbox: Box::new(outbox),
                journal: journals.archive,
                store: recovery,
                fence: fence.clone(),
                contract,
                policy,
                delivery: analytical,
                room: queue.room(),
                known: Default::default(),
            },
            analytical: AnalyticalWorker {
                journal: analytical,
                store: recovery,
                sink,
                fence,
                policy,
                capabilities: CommittedRangeCache::default(),
                columns: ColumnCheck::default(),
                queue: Mutex::new(queue),
            },
            scans: Scans::new(analytical, recovery, policy),
        })
    }
    /// For whoever reports why nothing is sent.
    pub fn obstacles(&self) -> Obstacles {
        self.analytical.columns.obstacles().clone()
    }
    pub async fn run(&mut self, cancellation: &CancellationToken, report: &ReportDelivery<'_>) -> Result<()> {
        self.run_by(&|| crate::clock::now().timestamp_millis(), cancellation, report).await
    }
    /// The archive, the places and the scans go on independently. None of them waits for a slow call of another.
    pub(super) async fn run_by(
        &mut self,
        clock: &Clock<'_>,
        cancellation: &CancellationToken,
        report: &ReportDelivery<'_>,
    ) -> Result<()> {
        let report = Report(report);
        let archive = async {
            let mut failed_turns = 0;
            while !cancellation.is_cancelled() {
                let result = self.archive.work_once(clock(), cancellation, &report).await;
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
        let scans = async {
            let mut failed_turns = 0;
            while !cancellation.is_cancelled() {
                let result = self.scans.step(clock(), cancellation, &report).await;
                wait(cancellation, handle_turn(result, &report, self.analytical.policy, "scan", &mut failed_turns)?)
                    .await;
            }
            Ok(())
        };
        let places = self.analytical.deliver(clock, cancellation, &report);
        let analytical = with_background(cancellation, places, scans);
        with_background(cancellation, archive, analytical).await.map_err(Error::without_native_detail)
    }
    /// The loops of `run` turn at different speeds, so a test takes their turns one at a time.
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
        self.step_once(now, cancellation, &Report(&|_, result| result.map(|_| ()))).await
    }
    /// Scans once, then takes one step of each range that is due.
    #[cfg(any(test, feature = "test-support"))]
    async fn step_once(&mut self, now: i64, cancellation: &CancellationToken, report: &Report<'_>) -> Result<()> {
        if cancellation.is_cancelled() {
            return Ok(());
        }
        let scanned = self.scans.step(now, cancellation, report).await;
        if scanned.as_ref().err().is_some_and(fatal) {
            return scanned;
        }
        if !self.analytical.allows_sending(report).await? {
            return scanned;
        }
        self.analytical.queue.get_mut().look(self.analytical.journal, now).await?;
        self.analytical.fill_places(cancellation, || self.analytical.step_due(now, cancellation, report)).await?;
        scanned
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
            self.step_once(now, cancellation, &report).await,
            &report,
            self.archive.policy,
            "analytical",
            &mut 0,
        )
        .map(|_| ())
    }
}
impl<D: RangeDomain + PartialEq> AnalyticalWorker<'_, D> {
    async fn deliver(&self, clock: &Clock<'_>, cancellation: &CancellationToken, report: &Report<'_>) -> Result<()> {
        self.fill_places(cancellation, || async {
            while !cancellation.is_cancelled() {
                match self.next(clock(), cancellation, report).await? {
                    Some(place) => self.step(place, clock(), report).await?,
                    None => wait(cancellation, TURN_DELAY).await,
                }
            }
            Ok(())
        })
        .await
    }
    /// An error that ends one place ends the worker. The others finish the step that they are in.
    async fn fill_places<P: Future<Output = Result<()>>>(
        &self,
        cancellation: &CancellationToken,
        place: impl Fn() -> P,
    ) -> Result<()> {
        let places = (0..PLACES).map(|_| async {
            let result = place().await;
            if result.is_err() {
                cancellation.cancel();
            }
            result
        });
        futures_util::future::join_all(places).await.into_iter().collect()
    }
    #[cfg(any(test, feature = "test-support"))]
    async fn step_due(&self, now: i64, cancellation: &CancellationToken, report: &Report<'_>) -> Result<()> {
        while !cancellation.is_cancelled() {
            let Some(place) = self.queue.lock().await.take() else { break };
            self.step(place, now, report).await?;
        }
        Ok(())
    }
    async fn allows_sending(&self, report: &Report<'_>) -> Result<bool> {
        self.columns.allows_sending(self.sink, self.policy, report).await
    }
    /// The next range for a free place, or none while nothing is due.
    async fn next(&self, now: i64, cancellation: &CancellationToken, report: &Report<'_>) -> Result<Option<Place>> {
        if !self.allows_sending(report).await? {
            return Ok(None);
        }
        let mut queue = self.queue.lock().await;
        if cancellation.is_cancelled() || queue.is_slowed() {
            return Ok(None);
        }
        if let Some(place) = queue.take() {
            return Ok(Some(place));
        }
        if queue.is_quiet() {
            return Ok(None);
        }
        let looked = queue.look(self.journal, now).await;
        let delay = handle_turn(looked, report, self.policy, "analytical", &mut queue.failed_turns)?;
        let next = if queue.failed_turns > 0 || cancellation.is_cancelled() { None } else { queue.take() };
        queue.quiet_until = next.is_none().then(|| Instant::now() + delay);
        Ok(next)
    }
    async fn step(&self, place: Place, now: i64, report: &Report<'_>) -> Result<()> {
        let before = &place.range.entry;
        let started = Instant::now();
        let result = DeliveryDriver::new(self.journal, self.store, self.sink, &self.capabilities, self.policy)?
            .step(&before.range_id, &self.fence, now)
            .await;
        let ended = super::operation::after_elapsed(now, started);
        self.queue.lock().await.heed(&before.range_id, &result, ended, self.policy);
        match &result {
            // The step before the first transfer asks nobody.
            Ok(entry) if entry.phase == DeliveryPhase::DispatchPending => {}
            Ok(_) => self.columns.obstacles().answered(),
            Err(error) => self.columns.obstacles().failed(error),
        }
        let error = result.as_ref().err().filter(|error| fatal(error)).cloned();
        report.emit(Some(before), result)?;
        error.map_or(Ok(()), Err)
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
        if !super::operation::asked_to_wait(&error) {
            *failed_turns = failed_turns.saturating_add(1);
        }
        // A full outbox is waiting for this worker, so giving up here would keep it full.
        if *failed_turns >= policy.max_attempts && !OutboxProblem::refused_for_room(&error) {
            return Err(locate_error!(DeliveryProblem::Capacity.error(), "delivery.worker.retry_limit"));
        }
        let delay = super::operation::retry_delay_ms(worker, (*failed_turns).max(1), policy.retry_delay_ms, &error);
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
