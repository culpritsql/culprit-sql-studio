//! For whom the sessions of a poll wait that wait for a row.
//!
//! The poll is complete without that. So it asks last, and if there's no answer, it only says why.
use super::{MysqlActivityPoint, wait_for_a_row};
use crate::{
    innodb_transactions::gaps::EarlierPolls,
    lock_capture::{
        Blocker, LATEST_INNODB_STATUS_SQL, RowLockList,
        queues::{AheadOf, MAX_AHEAD, row_place, waits_for, who_counts},
        status_holder::{LockingTransaction, StatusTransactions, WaitingTransaction},
    },
    reads::{
        native::{self, locks::queues::Queues, metadata::Metadata},
        session::{QueryRead, Rec},
    },
};
use culprit_check_kit::incident_limit::WaitLimit;
use culprit_model::{Counter, NativeIdentity, Result, coverage::UnreadAnswer, wait_resources::ObservedWaitResource};
use culprit_protocol::{
    ActivityWaitOwner,
    activity::{ActivityBlockingStatus, CountedWaiters, LockWait, UnknownWaitOwner, UnnamedWaiters},
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap},
};

/// Whoever has run for less hasn't waited long either.
const COULD_WAIT_AFTER_MS: u64 = 1_000;

/// What a poll still has to find out about those who wait for a row.
#[derive(Default)]
pub struct RowWaits {
    waiters: Vec<Waiter>,
    too_many: Option<TooMany>,
}

/// A session that waits for a row, by its place in the poll.
pub(super) struct Waiter {
    pub at: usize,
    pub transaction: Option<u64>,
}

/// So many wait on the server that InnoDB's lists aren't there to say who.
pub(super) struct TooMany {
    pub waiting: u32,
    /// Whether this login may read what InnoDB says about its transactions.
    pub may_ask: bool,
}

impl RowWaits {
    pub(super) fn new(waiters: Vec<Waiter>, too_many: Option<TooMany>) -> Self {
        Self { waiters, too_many }
    }

    /// Names them in the `rows` of the poll, which the server had so many `sessions` for. Says why if there's no answer.
    pub async fn ask<R: QueryRead>(
        self,
        reader: &mut R,
        meta: &Metadata,
        earlier: &mut EarlierPolls,
        rows: &mut [MysqlActivityPoint],
        sessions: u32,
    ) -> Option<UnreadAnswer> {
        let answer = match &self.too_many {
            Some(too_many) => read_the_status(reader, too_many, earlier, rows, sessions).await,
            None if is_worth_asking(self.waiters.iter().map(|waiter| &rows[waiter.at])) => {
                self.read_the_locks(reader, meta, rows).await
            }
            None => return None,
        };
        answer.err().filter(|_| !rows.is_empty()).map(|error| UnreadAnswer::because_of(&error))
    }

    async fn read_the_locks<R: QueryRead>(
        mut self,
        reader: &mut R,
        meta: &Metadata,
        rows: &mut [MysqlActivityPoint],
    ) -> Result<()> {
        let (flavor, version) = (meta.connection.flavor, &meta.connection.version);
        let list = RowLockList::of(flavor, version);
        let number = |waiter: &Waiter, rows: &[MysqlActivityPoint]| match list {
            RowLockList::PerformanceSchema => waiter.transaction,
            RowLockList::InnoDb => rows[waiter.at].key.session.id.parse().ok(),
        };
        // Whoever waited longest has the fewest in front.
        self.waiters.sort_by_key(|waiter| Reverse(waited_ms(&rows[waiter.at])));
        let waiting = self.waiters.iter().filter_map(|waiter| number(waiter, rows)).collect();
        let mut queues = Queues::default();
        let answer = queues.read(reader, list, flavor, waiting).await;
        for waiter in &self.waiters {
            if let Some(ahead) = number(waiter, rows).and_then(|number| queues.ahead.get(&number)) {
                show(&mut rows[waiter.at], ahead, !queues.cut);
            }
        }
        answer
    }
}

/// Every busy server has short waits all the time, and they aren't worth a query. If nobody knows how long somebody has
/// waited, it can be long.
pub(super) fn is_worth_asking<'r>(waiting: impl Iterator<Item = &'r MysqlActivityPoint>) -> bool {
    let waited: Vec<_> = waiting.map(waited_ms).collect();
    WaitLimit::WAIT.is_long(waited.iter().copied().flatten().max())
        || WaitLimit::WAIT.is_crowd(waited.len() as u32)
        || waited.iter().any(Option::is_none)
}

fn waited_ms(row: &MysqlActivityPoint) -> Option<Counter> {
    row.wait.as_ref()?.elapsed_ms
}

/// Names whoever has the lock, or whoever comes first if nobody has it.
fn show(row: &mut MysqlActivityPoint, ahead: &[AheadOf], is_whole: bool) {
    let in_front = who_counts(ahead);
    let Some(first) = in_front.first() else { return };
    let lock = Lock {
        place: first.place.clone(),
        kind: first.kind.clone(),
        object: first.object.clone(),
        index: first.index.clone(),
        mode: None,
    };
    lock.show(row);
    if name(row, &in_front) && is_whole {
        row.blocking_status = ActivityBlockingStatus::Known;
    }
}

/// Whether the row has everybody by now who is in front of it.
pub(super) fn name(row: &mut MysqlActivityPoint, in_front: &[&AheadOf]) -> bool {
    let session = &row.key.session.id;
    let is_other = |owner: &ActivityWaitOwner| !matches!(owner, ActivityWaitOwner::Session { id, .. } if id == session);
    let owners: Vec<_> = in_front.iter().filter_map(|one| one.owner()).filter(is_other).collect();
    let is_everybody = owners.len() == in_front.len() && owners.len() <= MAX_AHEAD;
    if let Some(wait) = &mut row.wait {
        wait.owners = owners.into_iter().take(MAX_AHEAD).collect();
    }
    is_everybody
}

/// The lock that a session waits for.
pub(super) struct Lock {
    pub place: Option<NativeIdentity>,
    pub kind: Option<String>,
    pub object: Option<String>,
    pub index: Option<String>,
    pub mode: Option<String>,
}

impl Lock {
    pub fn show(self, row: &mut MysqlActivityPoint) {
        let session = row.key.session.id.clone();
        let Some(wait) = &mut row.wait else { return };
        // Whoever waits for the same one belongs together, also if nobody knows who has it.
        wait.identified_resources =
            self.place.into_iter().map(waits_for).filter(ObservedWaitResource::is_valid).collect();
        let lock = LockWait {
            session,
            mode: self.mode,
            resource: self.kind,
            object: self.object,
            index: self.index,
            ..LockWait::default()
        };
        wait.resources = Some(vec![lock]);
    }
}

/// More wait than the server lists. Its status text says who they are, and often who can have the row. If that can't be
/// read either, one request stands for all of them.
async fn read_the_status<R: QueryRead>(
    reader: &mut R,
    too_many: &TooMany,
    earlier: &mut EarlierPolls,
    rows: &mut [MysqlActivityPoint],
    sessions: u32,
) -> Result<()> {
    let mut answer = Ok(false);
    if too_many.may_ask && earlier.status.may_ask() {
        answer = read_status(reader).await.map(|status| {
            earlier.status.answered();
            status.is_some_and(|status| show_status(&status, rows))
        });
    }
    if !matches!(answer, Ok(true)) {
        let holder = if too_many.may_ask { UnknownWaitOwner::LongQueue } else { UnknownWaitOwner::LongQueueAndNoRight };
        stand_for_all(rows, too_many.waiting, sessions, holder);
    }
    answer.map(drop)
}

/// The text has values of the application, so it's only read here. No error says a word of it.
pub(crate) async fn read_status<R: QueryRead>(reader: &mut R) -> Result<Option<StatusTransactions>> {
    let rows = reader.read(LATEST_INNODB_STATUS_SQL, vec![], 2).await?;
    let text = rows.first().map(|row: &Rec| native::text(row, "status")).transpose()?;
    Ok(text.as_deref().and_then(StatusTransactions::read))
}

/// Whether the text says of one of these sessions that it waits, or that none of them does.
pub(crate) fn show_status(status: &StatusTransactions, rows: &mut [MysqlActivityPoint]) -> bool {
    let threads: BTreeMap<_, _> =
        rows.iter().map(|row| (row.key.session.id.clone(), row.key.session.generation.clone())).collect();
    let waiting: HashMap<String, &WaitingTransaction> =
        status.waiting.iter().filter_map(|one| Some((one.session?.to_string(), one))).collect();
    // Somebody can be missing: on MySQL 5.7 whoever only reads, and in a cut text whoever began last.
    let basis = if status.only_one_ahead().is_some() {
        ActivityBlockingStatus::Known
    } else {
        ActivityBlockingStatus::OnlyCandidate
    };
    let ahead = status.only_candidate().and_then(|one| in_front(one, &threads));
    let mut found = ahead.as_ref().is_some_and(|ahead| count_the_waiting(status, ahead, rows));
    for row in rows {
        let Some(waits) = waiting.get(&row.key.session.id).filter(|_| row.key.request.is_some()) else { continue };
        found = true;
        wait_for_a_row(row);
        let place = waits.lock.as_ref().and_then(|lock| lock.place.clone());
        let unknown = || ActivityWaitOwner::Unknown {
            native_id: place.clone().unwrap_or_else(|| waits.session.unwrap_or_default().to_string()),
            reason: UnknownWaitOwner::LongQueue,
        };
        let owner = ahead.clone().unwrap_or_else(unknown);
        let lock = waits.lock.as_ref().map(|lock| Lock {
            place: place.clone().map(row_place),
            kind: Some(lock.kind().to_owned()),
            object: Some(lock.object()),
            index: lock.index.clone(),
            mode: None,
        });
        if let Some(lock) = lock {
            lock.show(row);
        }
        row.blocking_status = if ahead.is_some() { basis } else { ActivityBlockingStatus::Unknown };
        if let Some(wait) = &mut row.wait {
            wait.elapsed_ms = waits.waited_ms.map(Counter::new);
            wait.owners = vec![owner];
        }
    }
    found || status.has_everybody_who_waits()
}

/// More wait than a cut text has, so the number of those in it is a lower bound. Whoever is ahead of them gets it. Whether
/// that session is in the poll.
fn count_the_waiting(status: &StatusTransactions, ahead: &ActivityWaitOwner, rows: &mut [MysqlActivityPoint]) -> bool {
    let is_ahead = |row: &&mut MysqlActivityPoint| ahead.session().is_some_and(|session| session == row.key.session);
    if !status.cut || status.waiting.is_empty() {
        return false;
    }
    let Some(row) = rows.iter_mut().find(is_ahead) else { return false };
    row.session_context.waiters = Some(CountedWaiters {
        at_least: u32::try_from(status.waiting.len()).unwrap_or(u32::MAX),
        longest_ms: status.waiting.iter().filter_map(|one| one.waited_ms).max().map(Counter::new),
    });
    true
}

/// `None` if the text doesn't say who it is. `threads` are those of the sessions in the poll.
fn in_front(one: &LockingTransaction, threads: &BTreeMap<String, String>) -> Option<ActivityWaitOwner> {
    Some(match one.blocker()? {
        Blocker::Session(id) => {
            let id = id.to_string();
            let generation = threads.get(&id).cloned();
            ActivityWaitOwner::Session { id, generation }
        }
        transaction => transaction.owner(None),
    })
}

/// The server only says how many wait, in all of its databases. So this one has them if at least half as many of its
/// requests have run for a second.
fn stand_for_all(rows: &mut [MysqlActivityPoint], waiting: u32, sessions: u32, holder: UnknownWaitOwner) {
    let could_wait = |row: &&mut MysqlActivityPoint| {
        row.key.request.is_some()
            && row.waiting_on_lock != Some(true)
            && row.wait.is_none()
            && row.elapsed_ms.is_some_and(|elapsed| elapsed.get() >= COULD_WAIT_AFTER_MS)
    };
    let shown = rows.len();
    let mut could: Vec<_> = rows.iter_mut().filter(could_wait).collect();
    // A poll that has only some of the sessions has the ones that count first.
    let expected = if (shown as u32) < sessions { waiting.min(shown as u32) } else { waiting };
    if could.len() as u32 * 2 < expected {
        return;
    }
    could.sort_by_key(|row| (Reverse(row.elapsed_ms), row.key.clone()));
    if let Some(longest) = could.first_mut() {
        let waiters = CountedWaiters { at_least: waiting, longest_ms: None };
        longest.session_context.unnamed_waiters = Some(UnnamedWaiters { waiters, holder });
    }
}

#[cfg(test)]
pub(super) mod tests;
