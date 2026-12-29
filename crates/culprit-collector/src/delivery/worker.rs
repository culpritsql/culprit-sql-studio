//! Native archiving and analytical delivery own separate progress journals and independent I/O futures.
use super::archive_driver::ArchiveProgress;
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
use crate::{ending::Ended, failing::Stage, lifecycle::with_background};
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::mutations::Fence;
use culprit_evidence::delivery::recovery::CommittedRange;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::{Error, Result};
use culprit_protocol::RangeDomain;
use culprit_protocol::{ArchiveOutbox, DeliveryEntry, DeliveryPhase};
use std::{sync::Arc, time::Duration};
use tokio::{sync::Mutex, time::Instant};
use tokio_util::sync::CancellationToken;
const TURN_DELAY: Duration = Duration::from_millis(250);
/// Whoever found nothing to do looks again after this time, whether somebody has written or not. The end of a source's
/// read, for example, isn't written anywhere.
pub(super) const LOOK_AGAIN: Duration = Duration::from_secs(5);
type Clock<'a> = dyn Fn() -> i64 + Sync + 'a;
type ReportDelivery<'a> = dyn Fn(Option<&DeliveryEntry>, Result<DeliveryEntry>) -> Result<()> + Sync + 'a;

pub(super) struct Report<'a>(&'a ReportDelivery<'a>);

impl Report<'_> {
    /// What happened is saved in any case. If nobody can be told, the work still goes on.
    pub(super) fn emit(&self, before: Option<&DeliveryEntry>, result: Result<DeliveryEntry>) {
        let _ = (self.0)(before, result.map_err(Error::without_native_detail));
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
    outbox: Arc<dyn ArchiveOutbox<Contract, PreparedRange<D>, CommittedRange<D>> + 'a>,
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
        let outbox: Arc<dyn ArchiveOutbox<_, _, _> + 'a> = Arc::new(outbox);
        Ok(Self {
            archive: ArchiveWorker {
                outbox: outbox.clone(),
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
                outbox,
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
    pub async fn run(&mut self, cancellation: &CancellationToken, report: &ReportDelivery<'_>) -> Result<(), Ended> {
        self.run_by(&|| crate::clock::now().timestamp_millis(), cancellation, report).await
    }
    /// The archive, the places and the scans go on independently. None of them waits for a slow call of another.
    pub(super) async fn run_by(
        &mut self,
        clock: &Clock<'_>,
        cancellation: &CancellationToken,
        report: &ReportDelivery<'_>,
    ) -> Result<(), Ended> {
        let report = Report(report);
        let archive = async {
            let mut failed_turns = 0;
            while !cancellation.is_cancelled() {
                let (written, started) = (self.archive.written(), Instant::now());
                let result = self.archive.work_once(clock(), cancellation, &report).await;
                if matches!(result, Ok(ArchiveProgress::Advanced)) {
                    failed_turns = 0;
                    tokio::task::yield_now().await;
                    continue;
                }
                let is_idle = matches!(result, Ok(ArchiveProgress::Idle));
                let delay =
                    handle_turn(result.map(|_| ()), &report, self.archive.policy, "archive", &mut failed_turns)?;
                wait(cancellation, delay).await;
                while is_idle && self.archive.written() == written && started.elapsed() < LOOK_AGAIN {
                    if cancellation.is_cancelled() {
                        break;
                    }
                    wait(cancellation, TURN_DELAY).await;
                }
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
        with_background(cancellation, archive, analytical).await.map_err(Ended::without_native_detail)
    }
    /// The loops of `run` turn at different speeds, so a test takes their turns one at a time.
    #[cfg(test)]
    pub(super) async fn archive_turn(&mut self, now: i64, cancellation: &CancellationToken) -> Result<ArchiveProgress> {
        let told = FirstFailure::default();
        let progress = self.archive.work_once(now, cancellation, &Report(&|_, result| told.keep(result))).await?;
        told.or(progress)
    }
    #[cfg(test)]
    pub(super) async fn delivery_turn(&mut self, now: i64, cancellation: &CancellationToken) -> Result<()> {
        let told = FirstFailure::default();
        self.step_once(now, cancellation, &Report(&|_, result| told.keep(result))).await?;
        told.or(())
    }
    /// Scans once, then takes one step of each range that is due.
    #[cfg(any(test, feature = "test-support"))]
    async fn step_once(&mut self, now: i64, cancellation: &CancellationToken, report: &Report<'_>) -> Result<()> {
        if cancellation.is_cancelled() {
            return Ok(());
        }
        let scanned = self.scans.step(now, cancellation, report).await;
        Ended::check(&scanned)?;
        if !self.analytical.allows_sending(report).await {
            return scanned;
        }
        self.analytical.queue.get_mut().look(self.analytical.journal, now).await?;
        self.analytical.fill_places(cancellation, || self.analytical.step_due(now, cancellation, report)).await?;
        scanned
    }
    /// One turn of everything. The first error that `report` returns comes back at the end of it.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn work_once(
        &mut self,
        now: i64,
        cancellation: &CancellationToken,
        report: impl FnMut(Option<&DeliveryEntry>, Result<DeliveryEntry>) -> Result<()> + Send,
    ) -> Result<()> {
        let told = FirstFailure::default();
        let report = std::sync::Mutex::new(report);
        let callback = |before: Option<&DeliveryEntry>, result: Result<DeliveryEntry>| {
            told.keep(report.lock().map_err(|_| DeliveryProblem::Storage.error())?(before, result))
        };
        let report = Report(&callback);
        let archived = self.archive.work_once(now, cancellation, &report).await.map(|_| ());
        handle_turn(archived, &report, self.archive.policy, "archive", &mut 0)?;
        let delivered = self.step_once(now, cancellation, &report).await;
        handle_turn(delivered, &report, self.archive.policy, "analytical", &mut 0)?;
        told.or(())
    }
}
/// A loop doesn't end because somebody can't be told, so a test keeps what it was told.
#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
struct FirstFailure(std::sync::Mutex<Option<Error>>);
#[cfg(any(test, feature = "test-support"))]
impl FirstFailure {
    #[expect(clippy::unnecessary_wraps, reason = "a reporter returns a result")]
    fn keep<T>(&self, result: Result<T>) -> Result<()> {
        if let Err(error) = result {
            self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get_or_insert(error);
        }
        Ok(())
    }
    fn or<T>(self, done: T) -> Result<T> {
        self.0.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner).map_or(Ok(done), Err)
    }
}
impl<D: RangeDomain + PartialEq> AnalyticalWorker<'_, D> {
    async fn deliver(
        &self,
        clock: &Clock<'_>,
        cancellation: &CancellationToken,
        report: &Report<'_>,
    ) -> Result<(), Ended> {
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
    /// What ends one place ends the worker. The others finish the step that they are in.
    async fn fill_places<P: Future<Output = Result<(), Ended>>>(
        &self,
        cancellation: &CancellationToken,
        place: impl Fn() -> P,
    ) -> Result<(), Ended> {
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
    async fn step_due(&self, now: i64, cancellation: &CancellationToken, report: &Report<'_>) -> Result<(), Ended> {
        while !cancellation.is_cancelled() && !self.journal.stage_waits(Stage::Delivery, now) {
            let Some(place) = self.queue.lock().await.take() else { break };
            self.step(place, now, report).await?;
        }
        Ok(())
    }
    async fn allows_sending(&self, report: &Report<'_>) -> bool {
        self.columns.allows_sending(self.sink, self.policy, report).await
    }
    /// The next range for a free place, or none while nothing is due.
    async fn next(
        &self,
        now: i64,
        cancellation: &CancellationToken,
        report: &Report<'_>,
    ) -> Result<Option<Place>, Ended> {
        if self.journal.stage_waits(Stage::Delivery, now) || !self.allows_sending(report).await {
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
    async fn step(&self, place: Place, now: i64, report: &Report<'_>) -> Result<(), Ended> {
        let before = &place.range.entry;
        let started = Instant::now();
        let result = match DeliveryDriver::new(self.journal, self.store, self.sink, &self.capabilities, self.policy) {
            Ok(driver) => driver.step(&before.range_id, &self.fence, now).await,
            Err(error) => Err(error),
        };
        let ended = super::operation::after_elapsed(now, started);
        self.queue.lock().await.heed(&before.range_id, &result, ended, self.policy);
        self.columns.heed(&result, self.policy).await;
        let goes_on = Ended::check(&result);
        let told = if result.is_err() { self.tell_if_set_aside(&before.range_id).await } else { Ok(()) };
        report.emit(Some(before), result);
        if let Err(error) = told {
            report.emit(None, Err(error));
        }
        goes_on
    }
    /// If a range can't be loaded, nobody can say which capture it has.
    async fn tell_if_set_aside(&self, id: &str) -> Result<()> {
        if self.journal.status(id).await?.phase != DeliveryPhase::Quarantined {
            return Ok(());
        }
        let Ok(range) = self.journal.load::<D>(id).await else { return Ok(()) };
        self.outbox.note_set_aside(&range.manifest.capture.observation_id).await
    }
}
/// How long the loop waits after this turn. A turn that failed is tried again, with pauses that grow up to five minutes.
fn handle_turn(
    result: Result<()>,
    report: &Report<'_>,
    policy: DeliveryPolicy,
    worker: &str,
    failed_turns: &mut u32,
) -> Result<Duration, Ended> {
    let goes_on = Ended::check(&result);
    let Err(error) = result else {
        *failed_turns = 0;
        return Ok(TURN_DELAY);
    };
    if !super::operation::asked_to_wait(&error) {
        *failed_turns = failed_turns.saturating_add(1);
    }
    let delay = super::operation::retry_delay_ms(worker, (*failed_turns).max(1), policy.retry_delay_ms, &error);
    report.emit(None, Err(error));
    goes_on?;
    Ok(Duration::from_millis(delay as u64).max(TURN_DELAY))
}
async fn wait(cancellation: &CancellationToken, delay: Duration) {
    tokio::select! {biased;_=cancellation.cancelled()=>{},_=tokio::time::sleep(delay)=>{}}
}
#[cfg(test)]
mod tests;
