//! Which servers a connection still leads to. One that is read every two hours isn't gone between two reads, so only the
//! rhythm of its reads can say it.

use culprit_protocol::collector_fleet::FleetSchedule;
use std::{collections::BTreeMap, time::Duration};

/// So many planned reads in a row have to come to another server, or to none.
const MISSED_READS: u32 = 2;
/// One connection rarely leads to more servers than a database has copies.
const MOST_SERVERS: usize = 16;

/// The schedule of a planned read that has just ended.
pub(in crate::collector::fleet::unobserved) struct Turn {
    schedule: String,
    longest_silence: Duration,
}

impl Turn {
    pub fn of<Dataset>(schedule: &FleetSchedule<Dataset>) -> Self {
        Self { schedule: schedule.id.clone(), longest_silence: schedule.longest_silence() }
    }
}

/// A connection that rests, or whose server is too busy for a read, misses nothing. So it still leads to its server.
pub(super) struct Reads {
    servers: BTreeMap<String, Server>,
    /// Stands for each server that hasn't answered over this connection, since its first read.
    others: Server,
}

struct Server {
    last: Duration,
    /// By schedule. One that has never reached this server says nothing about it.
    schedules: BTreeMap<String, Schedule>,
}

struct Schedule {
    last: Duration,
    longest_silence: Duration,
    missed: u32,
    /// When it had missed the server often enough.
    gave_up: Option<Duration>,
}

impl Schedule {
    fn new(turn: &Turn, last: Duration) -> Self {
        Self { last, longest_silence: turn.longest_silence, missed: 0, gave_up: None }
    }

    fn miss(&mut self, now: Duration) {
        self.missed = self.missed.saturating_add(1);
        if self.missed >= MISSED_READS {
            self.gave_up.get_or_insert(now);
        }
    }

    /// A read that failed is tried again earlier than its schedule says, so the number of reads alone shows nothing.
    fn is_late(&self, now: Duration) -> bool {
        now.saturating_sub(self.last) >= self.longest_silence
    }
}

impl Server {
    fn new(last: Duration) -> Self {
        Self { last, schedules: BTreeMap::new() }
    }

    /// If another read has reached the server since then, the schedule failed for a reason of its own.
    fn is_lost(&self, now: Duration) -> bool {
        let is_over = |schedule: &Schedule| schedule.gave_up.is_some_and(|at| at > self.last) && schedule.is_late(now);
        self.schedules.values().any(is_over)
    }
}

impl Reads {
    pub fn new(now: Duration) -> Self {
        Self { servers: BTreeMap::new(), others: Server::new(now) }
    }

    pub fn reached(&mut self, turn: Option<&Turn>, server: &str, now: Duration) {
        let Some(turn) = turn else {
            if let Some(known) = self.servers.get_mut(server) {
                known.last = now;
            }
            return;
        };
        self.missed(turn, now);
        let known = self.servers.entry(server.to_owned()).or_insert_with(|| Server::new(now));
        known.last = now;
        known.schedules.insert(turn.schedule.clone(), Schedule::new(turn, now));
        if self.servers.len() > MOST_SERVERS {
            let oldest = self.servers.iter().min_by_key(|(_, known)| known.last).map(|(server, _)| server.clone());
            oldest.and_then(|server| self.servers.remove(&server));
        }
    }

    pub fn missed(&mut self, turn: &Turn, now: Duration) {
        for known in self.servers.values_mut() {
            if let Some(schedule) = known.schedules.get_mut(&turn.schedule) {
                schedule.miss(now);
            }
        }
        let began = self.others.last;
        let schedule = self.others.schedules.entry(turn.schedule.clone()).or_insert_with(|| Schedule::new(turn, began));
        schedule.miss(now);
    }

    /// `None` stands for a server that hasn't answered this collector yet.
    pub fn leads_to(&self, server: Option<&str>, now: Duration) -> bool {
        !server.and_then(|server| self.servers.get(server)).unwrap_or(&self.others).is_lost(now)
    }
}

#[cfg(test)]
impl Turn {
    /// Without a jitter, and with reads that take no time.
    pub(super) fn every(schedule: &str, period: Duration) -> Self {
        Self { schedule: schedule.into(), longest_silence: period * 2 }
    }
}
