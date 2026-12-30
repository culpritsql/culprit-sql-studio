//! The newest failures of a server, kept from one read to the next one. So each of them is fetched from the event files
//! once, however long the list is and however often it's read.
use super::{FAILURES, Room, decode_single_event, read_back_to, utc};
use crate::event_files::{
    Log,
    walk::{self, Compares, Found, Learned, Next, SHOWN, Steps, Walk, Walker},
};
use crate::session::SqlServerSession;
use chrono::{DateTime, Utc};
use culprit_model::{Result, coverage::UnreadLog};
use culprit_mssql_portable::plan::MssqlExtendedEventObservation;
use culprit_protocol::CollectionStop;
use std::{
    iter::zip,
    sync::{Arc, Mutex, PoisonError},
};

/// One failure with its place in the files. The values of the customer are already hidden.
#[derive(Clone, Debug)]
struct Kept {
    at: DateTime<Utc>,
    name: usize,
    path: String,
    offset: i64,
    bytes: usize,
    /// A step began its part of the file again, so this one comes once more. Until then the list keeps it.
    comes_again: bool,
    /// Absent if nobody can read the event.
    failure: Option<MssqlExtendedEventObservation>,
}

/// The failures that the reads of a server found so far, and where the next one goes on.
#[derive(Clone, Debug, Default)]
pub struct List {
    /// The oldest first. Those of one time are in the order of their names, and then in the order of the file.
    failures: Vec<Kept>,
    /// When the newest failure happened that had no room.
    left_out: Option<DateTime<Utc>>,
    walks: [Walk; FAILURES.len()],
    learned: Learned,
    turns: u64,
    /// So many reads in a row had no time for older failures.
    without_older: u32,
    /// The server didn't list its files. The places of such a list mean nothing to the others.
    has_no_files: bool,
}

/// All reads of one provider share the list, and it's only kept in memory: a new provider begins without one. It belongs to
/// one run of one server and one configuration of the session, because another server, or the same one after a restart, can
/// have files with the same names.
#[derive(Clone, Default)]
pub struct KeptFailures(Arc<Mutex<Option<(String, List)>>>);

impl KeptFailures {
    pub(super) fn of(&self, epoch: &str) -> List {
        let kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        kept.as_ref().filter(|(of, _)| of == epoch).map(|(_, list)| list.clone()).unwrap_or_default()
    }

    pub(super) fn keep(&self, epoch: &str, list: List) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some((epoch.to_owned(), list));
    }
}

impl List {
    /// Gets what is new, and then older failures as long as there is time and room for them. Says what is still unread.
    pub(super) async fn read_on<R: SqlServerSession>(
        &mut self,
        io: &mut R,
        log: &Log,
        now: DateTime<Utc>,
        room: Room,
    ) -> Result<Option<UnreadLog>> {
        let mut learned = std::mem::take(&mut self.learned);
        let read = self.steps(io, &mut learned, log, now, room).await;
        self.learned = learned;
        if read.as_ref().is_err_and(|error| CollectionStop::from_error(error) != CollectionStop::TimedOut) {
            // Something can be wrong with the places. So the next read begins without them.
            self.learned.forget_the_files();
            *self = Self { learned: std::mem::take(&mut self.learned), ..Self::default() };
        }
        read
    }

    async fn steps<R: SqlServerSession>(
        &mut self,
        io: &mut R,
        learned: &mut Learned,
        log: &Log,
        now: DateTime<Utc>,
        room: Room,
    ) -> Result<Option<UnreadLog>> {
        let files = walk::files(io, log).await?;
        let has_no_files = files.all.iter().any(|file| file.is_pattern());
        if self.has_no_files != has_no_files {
            *self = Self { has_no_files, ..Self::default() };
            learned.forget_the_files();
        }
        // One statement more asked where the files begin that the server didn't list.
        let steps = room.steps - u32::from(has_no_files);
        let mut steps = Steps::new(io, Room { steps, ..room }.limits(), learned);
        let walks = zip(FAILURES, std::mem::take(&mut self.walks));
        let mut walkers: Vec<_> = walks.map(|(name, walk)| Walker::new(name, walk, &files, now)).collect();
        let is_waiting = walkers.iter().any(|walker| walker.waits_before().is_some());
        self.without_older = if is_waiting { self.without_older + 1 } else { 0 };
        while !steps.is_over()
            && let Some(next) = self.next(&mut walkers, room)
        {
            self.turns += 1;
            let walker = &mut walkers[next.name];
            let found = walker.step(&mut steps, self.turns, next).await?;
            if !next.is_newest && !walker.is_waiting() {
                self.without_older = 0;
            }
            for found in found {
                self.add(next.name, found, room);
            }
        }
        let unread = self.unread(&walkers, now, learned.compares == Compares::Wrong);
        self.walks = walkers
            .into_iter()
            .map(|walker| walker.stop(learned.compares))
            .collect::<Vec<_>>()
            .try_into()
            .unwrap_or_default();
        Ok(unread)
    }

    /// Failures that would have no room behind the newer ones aren't asked for.
    fn next(&self, walkers: &mut [Walker<'_>], room: Room) -> Option<Next> {
        let oldest = self.failures.first().filter(|_| self.failures.len() >= room.events).map(|failure| failure.at);
        if let Some(time) = oldest.max(self.left_out) {
            walkers.iter_mut().for_each(|walker| walker.leave_out_before(time));
        }
        walk::next(walkers, self.without_older)
    }

    fn add(&mut self, name: usize, found: Found, room: Room) {
        for it in self.failures.iter_mut().filter(|it| it.name == name) {
            it.comes_again |= found.replaces(&it.path, it.offset, it.at);
        }
        for event in &found.events {
            let is_the_same =
                |it: &Kept| (it.name, &it.path, it.offset, it.at) == (name, &event.path, event.offset, event.at);
            if let Some(again) = self.failures.iter().position(|it| it.comes_again && is_the_same(it)) {
                self.failures.remove(again);
            }
        }
        self.failures.extend(found.events.into_iter().map(|event| {
            let mut failure = decode_single_event(&event.xml, Some(&utc(event.at)), 0);
            let bytes = failure.as_mut().map_or(0, |failure| {
                failure.redact();
                serde_json::to_vec(failure).map_or(event.xml.len(), |bytes| bytes.len())
            });
            Kept { at: event.at, name, path: event.path, offset: event.offset, bytes, comes_again: false, failure }
        }));
        self.failures.sort_by(|a, b| (a.at, a.name, &a.path, a.offset).cmp(&(b.at, b.name, &b.path, b.offset)));

        let mut bytes = 0;
        let fits = self.failures.iter().rev().take(room.events).take_while(|failure| {
            bytes += failure.bytes;
            bytes <= room.kept_bytes
        });
        let too_many = self.failures.len() - fits.count();
        if let Some(last) = self.failures.drain(..too_many).next_back() {
            self.left_out = self.left_out.max(Some(last.at));
        }
    }

    fn unread(&self, walkers: &[Walker<'_>], now: DateTime<Utc>, not_by_time: bool) -> Option<UnreadLog> {
        let cut = self.left_out.map(|at| read_back_to(self.failures.iter().map(|failure| failure.at), at));
        // The next answers have to know if something later than this read can be missing. This one can't speak of that time,
        // which begins with the next millisecond.
        let end = now + SHOWN;
        let left_out = walkers.iter().filter_map(Walker::incomplete_before).max().map(|before| before.min(end));
        let before = left_out.max(cut).map(utc);
        if walkers.iter().all(Walker::is_at_the_end) {
            return before.map(|time| UnreadLog::Before { time });
        }
        let behind = walkers.iter().filter(|walker| !walker.is_at_the_end());
        let after = behind.map(Walker::ended_at).min().flatten().map(utc);
        Some(UnreadLog::Newest { after, before, not_by_time })
    }

    /// The failures as a read shows them.
    pub(super) fn failures(&self) -> Result<Vec<MssqlExtendedEventObservation>> {
        let readable = self.failures.iter().filter_map(|it| it.failure.clone());
        let placed = readable.enumerate().map(|(position, failure)| {
            Ok(MssqlExtendedEventObservation { position: crate::row::narrow(position)?, ..failure })
        });
        placed.collect()
    }

    /// For a server that compares times in no known way.
    #[cfg(any(test, feature = "native-test-support"))]
    pub(super) fn without_times() -> Self {
        let mut list = Self::default();
        list.learned.compares = Compares::Wrong;
        list
    }

    #[cfg(any(test, feature = "native-test-support"))]
    pub(super) fn can_ask_for(&self, at: DateTime<Utc>) -> bool {
        self.learned.compares.has_a_value(at)
    }

    /// Whether something failed of which nobody can say what it was.
    pub(super) fn has_unreadable(&self) -> bool {
        self.failures.iter().any(|it| it.failure.is_none())
    }
}

#[cfg(test)]
mod tests;
