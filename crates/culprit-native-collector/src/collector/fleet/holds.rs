//! While a read may still run on a server, none of the databases that share it starts another one.
use super::{FleetBackend, FleetJournal, schedule::Scheduler, scheduler};
use crate::collector::outbox::Outbox;
use culprit_collector::service::{DatabaseChange, GroupWait, SourceNotice, UnreadableRecord, WaitReason};
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_model::{Error, ErrorDetail, Result, error::ErrorCode, error_detail::CollectionStop, t};
use culprit_protocol::lost_read::{EndUnknown, ReadEnd, RecordedSessions};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    time::Duration,
};
mod changed;
mod left;
mod questions;
mod trials;
mod wait;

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
    /// What the record says about the sessions of the read, and about the time limits that their server confirmed.
    pub sessions: RecordedSessions,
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
    /// By connection, the group of each that has left the inventory and whose last read may still run.
    left: BTreeMap<String, String>,
    questions: questions::Questions,
    trials: trials::Trials,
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
    sessions: RecordedSessions,
    /// When the server has ended the read by its own time limit. The time counts only while this run lasts.
    ends_at: Option<Duration>,
    /// The read still ran at that time, so its limit doesn't work and no time ends the hold.
    overran: bool,
    /// The hold ended by that time, and not by an answer.
    by_time: bool,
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
        self.questions.has_answer() || self.next_check.is_some_and(|at| at <= now)
    }
    /// Ends as soon as a server has answered, so that its group doesn't wait for the next check.
    pub async fn answered(&mut self) {
        self.questions.answered().await;
    }

    /// The servers are asked while the reads of this run go on.
    pub fn begin<'a>(&mut self, backend: &'a dyn FleetBackend<BuiltinCaptureFiles>) -> questions::Asker<'a> {
        let (questions, asker) = questions::Questions::begin(backend);
        self.questions = questions;
        asker
    }

    /// What the servers have answered since the last check. The record of a read that has ended is gone by then.
    pub fn hear(&mut self, now: Duration) {
        while let Some(answer) = self.questions.next_answer() {
            // Somebody may have acknowledged the read in the meantime.
            let Some(hold) = self.reads.get_mut(&answer.observation_id) else { continue };
            hold.answer = Some(answer.end);
            hold.questions = hold.questions.saturating_add(1);
            hold.gap = (hold.gap * 2).min(LONGEST_GAP);
            hold.ask_at = now.saturating_add(hold.gap);
            hold.overran |= answer.end == ReadEnd::Running && hold.ends_at.is_some_and(|at| at <= answer.asked_at);
        }
    }

    /// Ask the servers whose turn it is, and first about the read that has waited longest for it. Without a record nobody
    /// knows what to ask for.
    pub fn ask(&mut self, now: Duration) {
        let is_due = |(_, hold): &(&String, &Hold)| hold.ask_at <= now && hold.unreadable.is_none();
        let mut due = self.reads.iter().filter(is_due).collect::<Vec<_>>();
        due.sort_by_key(|(_, hold)| hold.ask_at);
        for (id, hold) in due {
            self.questions.ask(id, &hold.group, now);
        }
    }

    /// Let the reads go that their server has ended by its own time limit, although nobody could ask it. While a question
    /// is open, its answer decides.
    pub async fn end_by_time(&mut self, backend: &dyn FleetBackend<BuiltinCaptureFiles>, now: Duration) {
        let questions = &self.questions;
        let due =
            |id: &String, hold: &Hold| !questions.is_open(id) && hold.resumes(now).is_some_and(|wait| wait.is_zero());
        for (id, hold) in self.reads.iter_mut().filter(|(id, hold)| due(id, hold)) {
            hold.by_time = backend.end_lost_read(id, &hold.sessions).await;
        }
    }

    /// Find out which reads may still run, hold their servers and let the others go on. `lost` is the connection whose read
    /// has just been lost.
    pub async fn check(
        &mut self,
        backend: &dyn FleetBackend<BuiltinCaptureFiles>,
        journal: &FleetJournal,
        outbox: &mut Outbox,
        scheduler: &mut Scheduler,
        lost: Option<&str>,
        now: Duration,
    ) -> Result<Vec<SourceNotice>> {
        // This run reads nothing over a connection that has left, so whoever owns such a record doesn't end its read.
        let is_lost = |read: &UnsettledRead| {
            lost == Some(&read.connection)
                || self.reads.contains_key(&read.observation_id)
                || self.left.contains_key(&read.connection)
        };
        let UnsettledReads { reads: unsettled, unreadable } = settle(backend, outbox, is_lost).await?;
        self.forget_left(journal, &unsettled).await?;
        let wall = std::time::SystemTime::now();
        let mut reads = BTreeMap::new();
        for read in unsettled {
            // This shard doesn't read a connection without a group, so nothing has to wait for it here.
            let Some(group) = self.group_of(scheduler, &read.connection) else { continue };
            let UnsettledRead { observation_id, connection, unreadable, started_unix_seconds, sessions, .. } = read;
            // Without a record, the wait counts from the first time that this run saw it.
            let known = self.reads.get(&observation_id);
            // While a question is open, the record names its connections as well. Its answer tells which of them are lost.
            let asked = known.filter(|_| self.questions.is_open(&observation_id));
            let sessions = asked.map_or(sessions, |known| known.sessions.clone());
            let since = match (started_unix_seconds, known) {
                (Some(seconds), _) => std::time::UNIX_EPOCH + Duration::from_secs(seconds),
                (None, Some(known)) => known.since,
                (None, None) => wall,
            };
            let ends_at = match known {
                Some(known) if known.sessions.same_statements(&sessions) => known.ends_at,
                known => {
                    // If a question has lost a session of its own, that one gets a whole wait too.
                    let losses = if known.is_none() { self.trials.losses(group) } else { 0 };
                    let end = wait::safe(&sessions).map(|safe| now.saturating_add(wait::repeated(safe, losses)));
                    end.map(|end| end.max(known.and_then(|known| known.ends_at).unwrap_or_default()))
                }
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
                sessions,
                ends_at,
                overran: known.is_some_and(|known| known.overran),
                by_time: false,
            };
            if hold.unreadable.is_some() {
                hold.answer = Some(ReadEnd::Unknown(EndUnknown::Unrecorded));
            }
            reads.insert(observation_id, hold);
        }
        let mut ended = std::mem::replace(&mut self.reads, reads);
        ended.retain(|id, _| !self.reads.contains_key(id));
        for hold in ended.values().filter(|hold| hold.by_time) {
            self.trials.begin(hold.group.clone(), wait::safe(&hold.sessions).unwrap_or_default(), now);
        }
        let tried_again = self.trials.over(now);
        scheduler.hold(self.held(now));
        let regular = (!self.is_empty()).then(|| now.saturating_add(scheduler::RESOURCE_GAP));
        let ends = self.reads.values().filter_map(|hold| hold.ends_at).filter(|at| *at > now);
        self.next_check = regular.into_iter().chain(ends).chain(self.trials.waiting(now).map(|(_, at)| at)).min();
        let next = |hold: &Hold| hold.ask_at.saturating_sub(now).max(scheduler::RESOURCE_GAP);
        let held = self.reads.iter().map(|(id, hold)| hold.wait(id, wall, now, Some(next(hold))));
        let released = ended.iter().map(|(id, hold)| hold.wait(id, wall, now, None));
        let waits = held.chain(released).chain(tried_again).map(SourceNotice::Wait);
        let new = unreadable.into_iter().filter(|record| self.reported.insert(record.file.clone()));
        Ok(waits.chain(new.map(SourceNotice::Unreadable)).collect())
    }

    /// The groups that may not be read now.
    fn held(&self, now: Duration) -> BTreeSet<String> {
        let held = self.reads.values().map(|hold| &hold.group);
        held.chain(self.trials.waiting(now).map(|(group, _)| group)).cloned().collect()
    }

    /// Whether the read of this connection came back complete. If a hold of its group has ended by time, that decides
    /// when the group is read again.
    pub fn tried(
        &mut self,
        scheduler: &mut Scheduler,
        connection: &str,
        complete: bool,
        now: Duration,
    ) -> Option<SourceNotice> {
        let group = scheduler.resource_of(connection)?.to_owned();
        let wait = self.trials.read(&group, connection, complete, now);
        scheduler.hold(self.held(now));
        self.next_check = self.next_check.into_iter().chain(self.trials.waiting(now).map(|(_, at)| at)).min();
        wait.map(SourceNotice::Wait)
    }

    /// Whether a run with a fixed amount of work, which has only held groups left, should stop waiting: its first
    /// questions are answered, about seven minutes after the read was lost, or only an operator can end the hold.
    pub fn has_waited_enough(&self, now: Duration) -> bool {
        const QUESTIONS: u32 = 3;
        let wall = std::time::SystemTime::now();
        let enough = |(id, hold): (&String, &Hold)| {
            hold.questions >= QUESTIONS || hold.wait(id, wall, now, Some(Duration::ZERO)).needs_operator()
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
    /// How long until the hold ends by time. `None` if only an answer or a person can end it. A server that says that
    /// the read still runs is right, whatever its limit is.
    fn resumes(&self, now: Duration) -> Option<Duration> {
        let runs = self.overran || self.answer == Some(ReadEnd::Running);
        self.ends_at.filter(|_| !runs).map(|at| at.saturating_sub(now))
    }
    fn wait(
        &self,
        observation_id: &str,
        wall: std::time::SystemTime,
        now: Duration,
        next: Option<Duration>,
    ) -> GroupWait {
        GroupWait {
            group: self.group.clone(),
            connection: self.connection.clone(),
            reason: WaitReason::MayStillRun {
                observation_id: observation_id.into(),
                answer: self.answer,
                unreadable: self.unreadable.clone(),
            },
            waited: wall.duration_since(self.since).unwrap_or_default(),
            resumes: match next {
                Some(_) => self.resumes(now),
                None => self.by_time.then_some(Duration::ZERO),
            },
            next,
        }
    }
}

#[cfg(test)]
mod tests;
