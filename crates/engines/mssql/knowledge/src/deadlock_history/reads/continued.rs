//! Read the deadlocks in the files of `system_health`, each time from where the last read ended.
//!
//! SQL Server writes an event into the file up to two minutes after it happened, and later events can come first. So the
//! end of a read is a place in the files and not a time: whatever comes behind it is new, however old it is. If the server
//! has started again or the file is gone, the read goes back to the time that it is asked for. What it delivered shortly
//! before is part of the position, so no deadlock counts twice then.
//!
//! A storm can bring more deadlocks than a read has time for. Then the newest ones come first, and the position keeps which
//! others wait.
use super::native::{self, Covered, Event, EventRead};
use crate::event_files::{
    self, Log, WRITTEN_AFTER,
    walk::{self, Files, Found, Learned, Limits, SHOWN, Steps, Walk, Walker},
};
use crate::row::invalid_data;
use crate::session::SqlServerSession;
use chrono::{DateTime, Utc, serde::ts_milliseconds_option};
use culprit_model::{Result, coverage::UnreadLog, time::canonical_time};
use serde::{Deserialize, Serialize};
use std::slice::from_ref;

/// The events with the graph of a deadlock.
pub(super) const DEADLOCK: &str = "xml_deadlock_report";
/// A position has room for so many deadlocks that were delivered. If there are more, those that no later read asks for are
/// forgotten first.
const REMEMBERED: usize = 512;

/// Where the next read goes on. The collector keeps it and hands it back without looking into it.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Position {
    /// The start of the server and the configuration of its files. Under another one, no place in them means anything.
    epoch: String,
    /// It has only the part of each file name that SQL Server made up.
    walk: Walk,
    learned: Learned,
    /// So many reads in a row had no time for older deadlocks.
    without_older: u32,
    /// When each deadlock happened that a later read can find again, in milliseconds since 1970, and its short name.
    delivered: Vec<(i64, String)>,
    /// Deadlocks before this time are gone for good. Whoever asked was only told up to where the unread ones begin.
    #[serde(default, with = "ts_milliseconds_option", skip_serializing_if = "Option::is_none")]
    missing: Option<DateTime<Utc>>,
    /// And that was up to this time.
    #[serde(default, with = "ts_milliseconds_option", skip_serializing_if = "Option::is_none")]
    told: Option<DateTime<Utc>>,
}

pub(super) struct Request<'a> {
    pub log: &'a Log,
    pub epoch: &'a str,
    pub after: Option<&'a str>,
    pub window: (DateTime<Utc>, DateTime<Utc>),
    pub room: Room,
}

/// What one read may bring.
#[derive(Clone, Copy)]
pub(crate) struct Room {
    pub deadlocks: usize,
    /// All texts together.
    pub bytes: u32,
    /// What the driver takes in one answer.
    pub answer_bytes: u32,
    /// How often it may ask the files for deadlocks.
    pub steps: u32,
}

impl Room {
    pub fn limits(self) -> Limits {
        Limits::new(self.steps, self.deadlocks, self.answer_bytes, self.bytes)
    }
}

/// What a position keeps of a deadlock's ID. 64 bits tell a few hundred of them apart.
fn short(id: &str) -> &str {
    &id[..id.len().min(16)]
}

/// What SQL Server puts in place of the `*` of a pattern. Folders can have long names, and a position has to stay small.
fn own_part<'a>(pattern: &'a str, path: &'a str) -> &'a str {
    let name = |path| event_files::folder_and_name(path).1;
    let (stem, extension) = name(pattern).split_once('*').unwrap_or_default();
    let part = name(path).strip_prefix(stem).and_then(|rest| rest.strip_suffix(extension));
    part.unwrap_or(path)
}

pub(super) async fn read<R: SqlServerSession>(io: &mut R, request: &Request<'_>) -> Result<Covered> {
    let (from, until) = request.window;
    let before = request.after.and_then(|position| serde_json::from_str::<Position>(position).ok()).unwrap_or_default();
    let files = walk::files(io, request.log).await?;
    let (mut learned, mut walk) = Default::default();
    if before.epoch == request.epoch {
        let path_of = |part: &str| {
            let file = files.all.iter().find(|file| own_part(&request.log.pattern, file.path()) == part);
            file.map_or(part, |file| file.path()).to_owned()
        };
        (learned, walk) = (before.learned, before.walk.renamed(path_of));
    }
    let mut steps = Steps::new(io, request.room.limits(), &mut learned);
    let mut read = Reading {
        request,
        until,
        taken: Vec::new(),
        room: request.room.deadlocks,
        delivered: &before.delivered,
        missing: before.missing,
    };
    let mut walker = read.begin(&files, walk);
    let mut without_older = walker.waits_before().map_or(0, |_| before.without_older + 1);
    read.go_on(&mut steps, &files, &mut walker, &mut without_older).await.map_err(|failure| failure.error)?;

    let Reading { taken, missing, .. } = read;
    let missing = missing.max(walker.take_what_is_left_out());
    let unread = walker.unread_since().map(|at| at.clamp(from, until)).filter(|at| *at < until);
    // The time before it counts as a gap, and the next window begins where the unread ones do. So the part of the gap in
    // front of that has to be told now, and only the rest can wait until nothing before it can still come.
    let told = missing.map(|missing| unread.unwrap_or(until).min(missing));
    let missing = missing.filter(|_| told < missing);
    // While newer ones keep coming, the same ones wait read after read, and the part in front of them stays the same, too.
    let is_news = told > before.told;
    let told_so_far = told.filter(|_| missing.is_some());
    // The next window begins `LATE_BY_SECONDS` before the end of this one. If this session writes its events later than
    // that, the last part doesn't count as read.
    let written_after = request.log.written_after;
    let late = Some(until - (written_after - WRITTEN_AFTER)).filter(|late| *late < until).map(|late| late.max(from));
    let unread = unread.into_iter().chain(late).min();
    let again = unread.unwrap_or(until) - WRITTEN_AFTER;
    let taken_now = |it: &Taken| {
        let at = it.at.timestamp_millis();
        it.deadlock.ids().map(|id| (at, short(id).to_owned())).collect::<Vec<_>>()
    };
    let mut delivered: Vec<_> = before.delivered.iter().cloned().chain(taken.iter().flat_map(taken_now)).collect();
    delivered.retain(|(at, _)| *at >= again.timestamp_millis());
    let walk = walker.stop(learned.compares).renamed(|path| own_part(&request.log.pattern, path).to_owned());
    let comes_again = |at: i64| DateTime::from_timestamp_millis(at).is_some_and(|at| walk.asks_for(at, written_after));
    delivered.sort_by_cached_key(|(at, id)| (comes_again(*at), *at, id.clone()));
    delivered.drain(..delivered.len().saturating_sub(REMEMBERED));
    let next =
        Position { epoch: request.epoch.into(), walk, learned, without_older, delivered, missing, told: told_so_far };
    let mut events: Vec<_> = taken.into_iter().map(|it| it.deadlock).collect();
    events.sort_by(|a, b| (&a.at, a.offset.len(), &a.offset).cmp(&(&b.at, b.offset.len(), &b.offset)));
    Ok(Covered {
        events,
        retained_from: told.filter(|at| is_news && *at > from).map(|at| at.to_rfc3339()),
        read_until: unread.map(|at| at.to_rfc3339()),
        next: Some(serde_json::to_string(&next).map_err(|_| invalid_data())?),
    })
}

/// What somebody sees who asks for the newest deadlocks.
#[derive(Default)]
pub struct Newest {
    /// The newest first.
    pub events: Vec<Event>,
    /// `None` if everything since the time that somebody asked for is here.
    pub unread: Option<UnreadLog>,
}

/// Nobody goes on where such a read ended, so it reads as often as a collector does in this many polls. All its questions
/// and answers together stay below what one request may take.
pub(super) const ROUNDS: u32 = 6;

/// The newest deadlocks for somebody who looks at them now, at least as many as `room` says if the files have them.
pub(super) async fn newest<R: SqlServerSession>(
    io: &mut R,
    log: &Log,
    window: (DateTime<Utc>, DateTime<Utc>),
    room: Room,
) -> EventRead<Newest> {
    let (from, now) = window;
    let files = walk::files(io, log).await?;
    let request = Request { log, epoch: "", after: None, window, room };
    let (mut learned, mut walk, mut without_older, mut unread) = Default::default();
    let mut steps = Steps::new(io, room.limits(), &mut learned);
    let mut read = Reading {
        request: &request,
        until: DateTime::<Utc>::MAX_UTC,
        taken: Vec::new(),
        // The newest ones of a step come last, so none of it may find the room full.
        room: usize::MAX,
        delivered: &[],
        missing: None,
    };
    for round in 0..ROUNDS {
        let mut walker = read.begin(&files, walk);
        steps.next_round(room.limits());
        match read.go_on(&mut steps, &files, &mut walker, &mut without_older).await {
            Ok(()) => {}
            Err(failure) if round == 0 => return Err(failure),
            // What the rounds before it brought is still true, and so is what they said about the rest.
            Err(_) => break,
        }
        let missing = read.missing.filter(|before| *before > from);
        unread = walk::unread(from_ref(&walker), missing, now, steps.compares());
        let waiting = walker.waits_before();
        let is_behind_them = |it: &&Taken| waiting.is_none_or(|before| it.at >= before);
        let has_enough = read.taken.iter().filter(is_behind_them).count() >= room.deadlocks;
        if walker.is_at_the_end() && (waiting.is_none() || has_enough) {
            break;
        }
        walk = walker.stop(steps.compares());
    }
    let mut events: Vec<_> = read.taken.into_iter().map(|it| it.deadlock).collect();
    events.sort_by(|a, b| (&b.at, b.offset.len(), &b.offset).cmp(&(&a.at, a.offset.len(), &a.offset)));
    Ok(Newest { events, unread })
}

/// One event that a read brings.
struct Taken {
    at: DateTime<Utc>,
    deadlock: Event,
}

/// What a read has so far.
struct Reading<'a> {
    request: &'a Request<'a>,
    /// Deadlocks from this time on wait for the next read.
    until: DateTime<Utc>,
    taken: Vec<Taken>,
    /// How many deadlocks more it can bring.
    room: usize,
    /// What the reads before it brought.
    delivered: &'a [(i64, String)],
    missing: Option<DateTime<Utc>>,
}

impl Reading<'_> {
    /// Without a place, the files are read from the beginning of the window on. What happened before the oldest file is
    /// gone, also for a first read.
    fn begin<'f>(&mut self, files: &'f Files, walk: Walk) -> Walker<'f> {
        let (from, until) = self.request.window;
        if !walk.has_begun()
            && let Some(oldest) = files.all.first()
        {
            let others_ended = oldest.others_ended().unwrap_or(until);
            self.missing = self.missing.max(Some(others_ended).filter(|ended| *ended > from));
        }
        Walker::new(DEADLOCK, walk, files, until).since(from)
    }

    /// Goes through the files until there is no more time or room, or nothing is left.
    async fn go_on<'f, R: SqlServerSession>(
        &mut self,
        steps: &mut Steps<'_, R>,
        files: &'f Files,
        walker: &mut Walker<'f>,
        without_older: &mut u32,
    ) -> EventRead<()> {
        let mut began_again = false;
        while !steps.is_over()
            && self.room > 0
            && let Some(next) = walk::next(from_ref(walker), *without_older)
        {
            steps.wants(self.room.min(self.request.room.deadlocks));
            let found = match walker.step(steps, 0, next).await {
                Ok(found) => found,
                Err(_) if !began_again => {
                    // Something can be wrong with the places. A read that fails keeps them, so this one goes by time instead.
                    began_again = true;
                    steps.forget_the_files();
                    *walker = self.begin(files, Walk::default());
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            if !next.is_newest && !walker.is_waiting() {
                *without_older = 0;
            }
            for found in &found {
                let waiting = self.take(found)?;
                if !waiting.is_empty() {
                    walker.put_off(found, &waiting, steps.compares());
                    if next.is_newest {
                        walker.leave_the_newest();
                    }
                }
            }
        }
        Ok(())
    }

    /// Takes what belongs to this read, and returns what waits for a later one.
    fn take(&mut self, found: &Found) -> EventRead<Vec<walk::Event>> {
        let from = self.request.window.0;
        let mut waiting = Vec::new();
        for event in found.events.iter().filter(|event| event.at >= from) {
            // Others can still be written that happened before one of this moment.
            if event.at >= self.until {
                waiting.push(event.clone());
                continue;
            }
            // It would stop every read from now on. So it counts as unread, and the reads go on behind it.
            let never_fits = |missing: Option<DateTime<Utc>>| missing.max(Some(event.at + SHOWN));
            if event.is_cut {
                self.missing = never_fits(self.missing);
                continue;
            }
            let time = canonical_time(&event.at.to_rfc3339())?;
            let deadlock = native::decode(&event.file, event.offset, time, &event.xml)?;
            // A step can bring some once more: a part of the files that begins again has those that it had before, and what had
            // to wait can share its moment and its block with others. The same deadlock at another place is another row.
            let is_taken = self.taken.iter().any(|taken| taken.deadlock.proof == deadlock.proof);
            let is_known = |id: &str| self.delivered.iter().any(|(_, name)| name == short(id));
            if is_taken || deadlock.ids().all(is_known) {
                continue;
            }
            let graphs = deadlock.graphs.len();
            if graphs > self.request.room.deadlocks {
                self.missing = never_fits(self.missing);
            } else if graphs > self.room {
                waiting.push(event.clone());
            } else {
                self.room -= graphs;
                self.taken.push(Taken { at: event.at, deadlock });
            }
        }
        Ok(waiting)
    }
}

#[cfg(test)]
mod tests;
