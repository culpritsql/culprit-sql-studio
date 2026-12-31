//! What the collector knows about its own work, saved beside the captures so that it outlives a restart. The writer, the
//! analysis and whoever reports about them share it.
use super::{
    Files,
    lost_polls::SharedLostPolls,
    records::service,
    repository::{CaptureTx, Journal},
};
use crate::collector::blocking_state::BlockingState;
use culprit_collector::{
    ending::Ended,
    failing::{Failed, Failing, Fate, Piece, SharedFailing, Stage, stages},
    health::Standstill,
    runs::{End, Runs},
    service::FailedWork,
};
use culprit_model::{Error, Result};
use culprit_protocol::{DiagnosisRefusal, FailedStage, RestingPool, UnreadDatabase};

const FAILING: &str = "failing";
const RUNS: &str = "runs";
const UNREAD: &str = "unread";
const LOST_POLLS: &str = "lost-polls";
const RESTING_POOLS: &str = "resting-pools";
/// More failures than this between two reports are the same thing again.
const MAX_UNTOLD: usize = 256;

#[derive(Clone)]
pub struct ServiceRecords {
    files: BlockingState<Files>,
    failing: SharedFailing,
    lost_polls: SharedLostPolls,
    runs: std::sync::Arc<std::sync::Mutex<Runs>>,
    untold: tokio::sync::watch::Sender<Vec<FailedWork>>,
    /// How many connections the fleet reads. Until it says so, any three pieces in a row mean a broken stage.
    connections: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

/// Read before the files move to their worker.
pub(super) struct SavedRecords {
    failing: SharedFailing,
    lost_polls: SharedLostPolls,
    runs: Runs,
}
impl SavedRecords {
    pub fn read(files: &Files) -> Result<Self> {
        let read = |name| files.journal.with_conn(|conn| service::read(conn, name));
        let failing = saved_failures(&files.journal)?;
        let lost_polls = SharedLostPolls::from_json(read(LOST_POLLS)?.as_deref().unwrap_or("{}"));
        // A damaged value only means that nobody knows about the runs before.
        let runs = read(RUNS)?.and_then(|saved| serde_json::from_str(&saved).ok()).unwrap_or_default();
        Ok(Self { failing, lost_polls, runs })
    }
    pub fn beside(self, files: BlockingState<Files>) -> ServiceRecords {
        let runs = std::sync::Arc::new(std::sync::Mutex::new(self.runs));
        let connections = std::sync::Arc::new(1.into());
        let Self { failing, lost_polls, .. } = self;
        ServiceRecords { files, failing, lost_polls, runs, untold: Default::default(), connections }
    }
}

fn saved_failures(journal: &Journal) -> Result<SharedFailing> {
    let saved = journal.with_conn(|conn| service::read(conn, FAILING))?;
    Ok(SharedFailing::from_json(saved.as_deref().unwrap_or_default()))
}

/// The stages in which something failed lately. A command can ask beside a running collector.
pub(super) fn failed_work(journal: &Journal) -> Result<Vec<FailedStage>> {
    let failing = saved_failures(journal)?.lock().clone();
    let mut failed = stages(&[failing], culprit_collector::clock::now().timestamp_millis());
    failed.retain(|stage| stage.broken.is_some() || stage.example.is_some());
    Ok(failed)
}

/// What the collector saw of its reads when it looked last.
pub(super) struct SeenReads {
    pub unread: Vec<UnreadDatabase>,
    pub resting_pools: Vec<RestingPool>,
}

pub(super) fn seen_reads(journal: &Journal) -> Result<SeenReads> {
    Ok(SeenReads { unread: last_seen(journal, UNREAD)?, resting_pools: last_seen(journal, RESTING_POOLS)? })
}

fn last_seen<T: serde::de::DeserializeOwned>(journal: &Journal, name: &str) -> Result<Vec<T>> {
    let saved = journal.with_conn(|conn| service::read(conn, name))?;
    // A damaged value is written again by the next change.
    Ok(saved.and_then(|saved| serde_json::from_str(&saved).ok()).unwrap_or_default())
}

impl ServiceRecords {
    pub fn reads_connections(&self, connections: usize) {
        self.connections.store(connections, std::sync::atomic::Ordering::Relaxed);
    }

    /// One that couldn't be used before.
    pub fn reads_another_connection(&self) {
        self.connections.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Keeps the piece with its reason and says what becomes of it. Somebody hears of the first failure and of the end.
    pub async fn failed(&self, failed: Failed<'_>, error: &Error) -> Result<Fate> {
        let now = culprit_collector::clock::now().timestamp_millis();
        let failed = Failed { connections: self.connections.load(std::sync::atomic::Ordering::Relaxed), ..failed };
        let (is_known, fate) = {
            let mut failing = self.failing.lock();
            (failing.knows(failed.stage, failed.piece), failing.failed(failed, error, now))
        };
        if !is_known || fate.is_given_up() {
            self.tell(FailedWork::new(failed, error, fate.is_given_up()));
        }
        self.save(FAILING, self.failing.to_json()).await?;
        Ok(fate)
    }

    /// Somebody tried to finish it without a result, and `is_saved` says whether that worked.
    pub(crate) async fn finished_without(&self, failed: Failed<'_>, error: &Error, is_saved: bool) -> Result<()> {
        if self.failing.lock().finished_without(failed.stage, failed.piece, is_saved) {
            self.tell(FailedWork::new(failed, error, true));
        }
        self.save(FAILING, self.failing.to_json()).await
    }

    fn tell(&self, work: FailedWork) {
        self.untold.send_modify(|untold| untold.extend((untold.len() < MAX_UNTOLD).then_some(work)));
    }

    pub async fn went_well(&self, stage: Stage, piece: &str) -> Result<()> {
        let is_news = self.failing.lock().went_well(stage, piece);
        if is_news { self.save(FAILING, self.failing.to_json()).await } else { Ok(()) }
    }

    /// This poll of the connection is done, and `lost` says why nothing of it was used. One that came back from the archive
    /// has a digest in place of the connection, and nobody waits for it.
    pub(crate) async fn poll_done(&self, connection: &str, lost: Option<&DiagnosisRefusal>) -> Result<()> {
        if culprit_model::valid_digest(connection) {
            return Ok(());
        }
        let is_news = self.lost_polls.lock().done(connection, lost, culprit_collector::clock::now().timestamp_millis());
        if is_news { self.save(LOST_POLLS, self.lost_polls.to_json()).await } else { Ok(()) }
    }

    /// The databases whose incidents stand still, by connection.
    pub fn standstills(&self) -> std::collections::BTreeMap<String, Standstill> {
        self.lost_polls.standstills()
    }

    /// Every piece of this stage gets all its tries again, together with the change that is the reason for it.
    pub(crate) fn forget(&self, tx: &CaptureTx<'_>, stage: Stage) -> Result<()> {
        self.failing.lock().forget(stage);
        service::write(tx, FAILING, &self.failing.to_json())
    }

    /// One step went well, although its piece isn't done yet.
    pub async fn stage_works(&self, stage: Stage) -> Result<()> {
        let is_news = self.failing.lock().stage_works(stage);
        if is_news { self.save(FAILING, self.failing.to_json()).await } else { Ok(()) }
    }

    /// What a turn of work that comes back anyway costs. An error ends the loop only if it is on the list, or if somebody
    /// waits for a run with a fixed amount of work. Otherwise the turn is over without a result.
    pub async fn turn<T>(&self, stage: Stage, is_service: bool, result: Result<T>) -> Result<Option<T>, Ended> {
        Ended::unless_service(is_service, &result)?;
        let (kept, result) = match result {
            Ok(value) if self.failing.lock().knows(stage, stage.word()) => {
                (self.went_well(stage, stage.word()).await, Some(value))
            }
            Ok(value) => return Ok(Some(value)),
            Err(error) => (self.failed(Failed::turn(stage), &error).await.map(drop), None),
        };
        Ended::check(&kept)?;
        Ok(result)
    }

    pub fn failing(&self) -> Failing {
        self.failing.lock().clone()
    }

    /// The process that began then takes over. A start can take several tries.
    pub async fn starts(&self, began_ms: i64) -> Result<()> {
        self.change_runs(|runs| runs.starts(began_ms)).await
    }

    /// Hands on the result of a step of the start. If it failed, the next start can name the place.
    pub async fn step<T>(&self, is_service: bool, result: Result<T>) -> Result<T> {
        if let Err(error) = &result
            && is_service
        {
            // The caller reports the error in any case.
            _ = self.change_runs(|runs| runs.start_failed(error)).await;
        }
        result
    }

    pub async fn runs(&self) -> Result<()> {
        self.change_runs(Runs::runs).await
    }

    pub async fn ends<T>(&self, result: &std::result::Result<T, Ended>) -> Result<()> {
        self.change_runs(|runs| runs.ends(End::of(result))).await
    }

    /// For a command that asks beside the collector, which can't see how the reads go.
    pub async fn unread(&self, databases: &[UnreadDatabase]) -> Result<()> {
        self.save(UNREAD, serde_json::to_string(databases).unwrap_or_default()).await
    }

    pub async fn resting_pools(&self, pools: &[RestingPool]) -> Result<()> {
        self.save(RESTING_POOLS, serde_json::to_string(pools).unwrap_or_default()).await
    }

    pub fn known_runs(&self) -> Runs {
        self.runs.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    async fn change_runs(&self, change: impl FnOnce(&mut Runs)) -> Result<()> {
        let saved = {
            let mut runs = self.runs.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            change(&mut runs);
            serde_json::to_string(&*runs).unwrap_or_default()
        };
        self.save(RUNS, saved).await
    }

    /// The groups that wait for one of their pieces.
    pub fn waiting_groups(&self, stage: Stage) -> Vec<String> {
        let now = culprit_collector::clock::now().timestamp_millis();
        self.failing.lock().waiting_groups(stage, now).map(str::to_owned).collect()
    }

    /// The pieces that rest now.
    pub fn resting(&self, stage: Stage) -> Vec<String> {
        let now = culprit_collector::clock::now().timestamp_millis();
        let failing = self.failing.lock();
        failing
            .resting(stage, now)
            .map(|(piece, _)| piece.to_owned())
            .filter(|piece| failing.waits(stage, piece, now))
            .collect()
    }

    pub fn waits(&self, stage: Stage, piece: &str) -> bool {
        self.failing.lock().waits(stage, piece, culprit_collector::clock::now().timestamp_millis())
    }

    pub fn stage_waits(&self, stage: Stage) -> bool {
        self.failing.lock().stage_waits(stage, culprit_collector::clock::now().timestamp_millis())
    }

    /// For work that somebody still holds although another try has to wait.
    pub fn held_back(&self, stage: Stage, piece: &str) -> Option<Piece> {
        self.failing.lock().held_back(stage, piece, culprit_collector::clock::now().timestamp_millis()).cloned()
    }

    /// For work without a queue of its own, which would come up again.
    pub fn given_up(&self, stage: Stage, piece: &str) -> Option<Piece> {
        self.failing.lock().given_up(stage, piece).cloned()
    }

    /// What failed for the first time or was given up since the last call.
    pub fn take_untold(&self) -> Vec<FailedWork> {
        self.untold.send_replace(Vec::new())
    }

    async fn save(&self, name: &'static str, value: String) -> Result<()> {
        self.files.run(|| move |files| files.journal.with_tx(|tx| service::write(tx, name, &value))).await
    }
}

/// Lets so much time go by at once, for the pauses of failed work as well.
#[cfg(test)]
pub(crate) async fn pass(time: std::time::Duration) {
    tokio::time::pause();
    tokio::time::advance(time).await;
    tokio::time::resume();
}

#[cfg(test)]
mod tests;
