//! While a read may still run on a server, none of the databases that share it starts another one.
use super::{FleetBackend, schedule::Scheduler, scheduler};
use crate::collector::outbox::Outbox;
use culprit_collector::service::{HoldState, SourceHold, SourceNotice, UnreadableRecord};
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_model::Result;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    time::Duration,
};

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
}
struct Hold {
    group: String,
    connection: String,
    since: std::time::SystemTime,
    unreadable: Option<PathBuf>,
}

impl Holds {
    pub fn is_empty(&self) -> bool {
        self.reads.is_empty()
    }
    /// How long the runner may sleep before it has to look again.
    pub fn wait(&self, now: Duration) -> Option<Duration> {
        self.next_check.map(|at| at.saturating_sub(now))
    }
    pub fn is_due(&self, now: Duration) -> bool {
        self.next_check.is_some_and(|at| at <= now)
    }

    /// Ask which reads may still run, hold their servers and let the others go on. `lost` is the connection whose read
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
            let since = match (started_unix_seconds, self.reads.get(&observation_id)) {
                (Some(seconds), _) => std::time::UNIX_EPOCH + Duration::from_secs(seconds),
                (None, Some(known)) => known.since,
                (None, None) => wall,
            };
            reads.insert(observation_id, Hold { group: group.into(), connection, since, unreadable });
        }
        let ended = std::mem::replace(&mut self.reads, reads);
        self.next_check = (!self.reads.is_empty()).then(|| now.saturating_add(scheduler::RESOURCE_GAP));
        scheduler.hold(self.reads.values().map(|hold| hold.group.clone()).collect());
        let report = |(id, hold): (&String, &Hold), state| {
            SourceNotice::Hold(SourceHold {
                group: hold.group.clone(),
                connection: hold.connection.clone(),
                observation_id: id.clone(),
                held_for: wall.duration_since(hold.since).unwrap_or_default(),
                state,
                unreadable: hold.unreadable.clone(),
            })
        };
        let held = self.reads.iter().map(|read| report(read, HoldState::Held { next_check: scheduler::RESOURCE_GAP }));
        let released = ended.iter().filter(|(id, _)| !self.reads.contains_key(*id));
        let new = unreadable.into_iter().filter(|record| self.reported.insert(record.file.clone()));
        let holds = held.chain(released.map(|read| report(read, HoldState::Released)));
        Ok(holds.chain(new.map(SourceNotice::Unreadable)).collect())
    }
}

#[cfg(test)]
mod tests;
