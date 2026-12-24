//! While a read may still run on a server, none of the databases that share it starts another one.
use super::{FleetBackend, schedule::Scheduler, scheduler};
use crate::collector::outbox::Outbox;
use culprit_collector::service::{DatabaseChange, GroupWait, SourceNotice, UnreadableRecord, WaitReason};
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_model::{Error, ErrorDetail, Result, error::ErrorCode, error_detail::CollectionStop, t};
use culprit_protocol::lost_read::{EndUnknown, ReadEnd};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    time::Duration,
};
mod changed;

/// The connection record that was written before a read still names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsettledRead {
    pub connection: String,
    pub observation_id: String,
    pub started_unix_seconds: Option<u64>,
    /// Its operation is still running, or somebody only looks at the record.
    pub owned: bool,
    /// Only the queue remembers this read, because its record can't be read or written.
    pub unreadable: Option<PathBuf>,
}

#[derive(Default)]
pub struct UnsettledReads {
    pub reads: Vec<UnsettledRead>,
    /// Records that can't be read and that no queued capture explains.
    pub unreadable: Vec<UnreadableRecord>,
}

/// Every read that may still run. A queued capture whose record no longer names it has ended, so it may leave the
/// queue from here on.
pub async fn settle_outbox(
    backend: &dyn FleetBackend<BuiltinCaptureFiles>,
    outbox: &mut Outbox,
) -> Result<UnsettledReads> {
    settle(backend, outbox, |_| false).await
}

async fn settle(
    backend: &dyn FleetBackend<BuiltinCaptureFiles>,
    outbox: &mut Outbox,
    is_lost: impl Fn(&UnsettledRead) -> bool,
) -> Result<UnsettledReads> {
    let captures = outbox.unsettled().await?;
    let mut unsettled = backend.unsettled_reads(&captures).await?;
    // A read with an owner can still confirm its own end, unless it was lost before: then its record is only looked at.
    unsettled.reads.retain(|read| {
        !read.owned || is_lost(read) || captures.iter().any(|capture| capture.observation_id == read.observation_id)
    });
    for capture in captures {
        if !unsettled.reads.iter().any(|read| read.observation_id == capture.observation_id) {
            outbox.settle_source(&capture.observation_id).await?;
        }
    }
    Ok(unsettled)
}

#[derive(Default)]
pub(super) struct Holds {
    /// By observation. The records survive a restart, and this view of them is made again then.
    reads: BTreeMap<String, Hold>,
    next_check: Option<Duration>,
    /// Each unreadable record is reported once in a run.
    reported: BTreeSet<PathBuf>,
    /// By target. Each waits alone, and only a person can end the wait.
    changed: BTreeMap<String, DatabaseChange>,
}
#[derive(Clone)]
struct Hold {
    group: String,
    connection: String,
    since: std::time::SystemTime,
    unreadable: Option<PathBuf>,
    /// The server is asked for the first time a minute after the read was lost: a login that was on its way is visible
    /// by then. Each further question waits twice as long.
    ask_at: Duration,
    gap: Duration,
    questions: u32,
    answer: Option<ReadEnd>,
}
const LONGEST_GAP: Duration = Duration::from_secs(15 * 60);

impl Holds {
    pub fn is_empty(&self) -> bool {
        self.reads.is_empty() && self.changed.is_empty()
    }
    /// How long the runner may sleep before it has to look again.
    pub fn wait(&self, now: Duration) -> Option<Duration> {
        self.next_check.map(|at| at.saturating_sub(now))
    }
    pub fn is_due(&self, now: Duration) -> bool {
        self.next_check.is_some_and(|at| at <= now)
    }

    /// Ask the servers whose turn it is, one after the other. The record of a read that has ended is gone afterwards.
    /// Without a record nobody knows what to ask for.
    pub async fn ask(&mut self, backend: &dyn FleetBackend<BuiltinCaptureFiles>, now: Duration) {
        let due = |hold: &Hold| hold.ask_at <= now && hold.unreadable.is_none();
        for (id, hold) in self.reads.iter_mut().filter(|(_, hold)| due(hold)) {
            hold.answer = Some(backend.check_lost_read(id).await);
            hold.questions = hold.questions.saturating_add(1);
            hold.gap = (hold.gap * 2).min(LONGEST_GAP);
            hold.ask_at = now.saturating_add(hold.gap);
        }
    }

    /// Find out which reads may still run, hold their servers and let the others go on. `lost` is the connection whose read
    /// has just been lost.
    pub async fn check(
        &mut self,
        backend: &dyn FleetBackend<BuiltinCaptureFiles>,
        outbox: &mut Outbox,
        scheduler: &mut Scheduler,
        lost: Option<&str>,
        now: Duration,
    ) -> Result<Vec<SourceNotice>> {
        let is_lost =
            |read: &UnsettledRead| lost == Some(&read.connection) || self.reads.contains_key(&read.observation_id);
        let UnsettledReads { reads: unsettled, unreadable } = settle(backend, outbox, is_lost).await?;
        let wall = std::time::SystemTime::now();
        let mut reads = BTreeMap::new();
        for read in unsettled {
            // This shard doesn't read a connection without a group, so nothing has to wait for it here.
            let Some(group) = scheduler.resource_of(&read.connection) else { continue };
            let UnsettledRead { observation_id, connection, unreadable, started_unix_seconds, .. } = read;
            // Without a record, the wait counts from the first time that this run saw it.
            let known = self.reads.get(&observation_id);
            let since = match (started_unix_seconds, known) {
                (Some(seconds), _) => std::time::UNIX_EPOCH + Duration::from_secs(seconds),
                (None, Some(known)) => known.since,
                (None, None) => wall,
            };
            let mut hold = Hold {
                group: group.into(),
                connection,
                since,
                unreadable,
                ask_at: known.map_or_else(|| now.saturating_add(scheduler::RESOURCE_GAP), |known| known.ask_at),
                gap: known.map_or(scheduler::RESOURCE_GAP, |known| known.gap),
                questions: known.map_or(0, |known| known.questions),
                answer: known.and_then(|known| known.answer),
            };
            if hold.unreadable.is_some() {
                hold.answer = Some(ReadEnd::Unknown(EndUnknown::Unrecorded));
            }
            reads.insert(observation_id, hold);
        }
        let ended = std::mem::replace(&mut self.reads, reads);
        self.next_check = (!self.is_empty()).then(|| now.saturating_add(scheduler::RESOURCE_GAP));
        scheduler.hold(self.reads.values().map(|hold| hold.group.clone()).collect());
        let next = |hold: &Hold| hold.ask_at.saturating_sub(now).max(scheduler::RESOURCE_GAP);
        let held = self.reads.iter().map(|(id, hold)| hold.wait(id, wall, Some(next(hold))));
        let released = ended.iter().filter(|(id, _)| !self.reads.contains_key(*id));
        let waits = held.chain(released.map(|(id, hold)| hold.wait(id, wall, None))).map(SourceNotice::Wait);
        let new = unreadable.into_iter().filter(|record| self.reported.insert(record.file.clone()));
        Ok(waits.chain(new.map(SourceNotice::Unreadable)).collect())
    }

    /// Whether a run with a fixed amount of work, which has only held groups left, should stop waiting: its first
    /// questions are answered, about seven minutes after the read was lost, or only an operator can end the hold.
    pub fn has_waited_enough(&self) -> bool {
        const QUESTIONS: u32 = 3;
        let wall = std::time::SystemTime::now();
        let enough = |(id, hold): (&String, &Hold)| {
            hold.questions >= QUESTIONS || hold.wait(id, wall, Some(Duration::ZERO)).needs_operator()
        };
        !self.is_empty() && self.reads.iter().all(enough)
    }

    /// The holds are still in the admission records, so ending here loses nothing.
    pub fn unsettled(&self) -> Error {
        let lines = self.reads.iter().map(|(id, Hold { group, connection, unreadable, .. })| match unreadable {
            Some(file) => t!(
                "collector.source.unsettled_unreadable",
                group = group,
                connection = connection,
                file = file.display().to_string()
            ),
            None => t!("collector.source.unsettled", group = group, connection = connection, observation = id),
        });
        let lines = lines.chain(self.changed.values().map(DatabaseChange::text));
        let stop = match self.reads.is_empty() {
            true => CollectionStop::SourceChanged,
            false => CollectionStop::CancellationUnconfirmed,
        };
        Error::new(ErrorCode::QueryFailed, lines.collect::<Vec<_>>().join(" "))
            .with_detail(ErrorDetail::CollectionStopped(stop))
    }
}

impl Hold {
    fn wait(&self, observation_id: &str, wall: std::time::SystemTime, next: Option<Duration>) -> GroupWait {
        GroupWait {
            group: self.group.clone(),
            connection: self.connection.clone(),
            reason: WaitReason::MayStillRun {
                observation_id: observation_id.into(),
                answer: self.answer,
                unreadable: self.unreadable.clone(),
            },
            waited: wall.duration_since(self.since).unwrap_or_default(),
            next,
        }
    }
}

#[cfg(test)]
mod tests;
