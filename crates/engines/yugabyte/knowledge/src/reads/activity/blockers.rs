//! Whom the sessions of a poll wait for, and how many wait for them in the whole cluster, asked as the poll's last question.
//! A poll that doesn't ask it asks for the SQL of new statements instead.
//!
//! The lock view names transactions, and each session of this node shows its own. The two are joined by that name and by
//! nothing else. A statement without a transaction has no name in the view. The session history says that its session waits
//! and in which part of a table, so its blocker is only concluded: everybody who waits there waits for the same one.
use super::lock_waits::{LockWaits, MAX_ASKED, Sample, Wait, read_lock_waits, read_samples};
use crate::{
    activity::session_id,
    family::{activity_point::BackendPoint, statement_texts},
    own_node::{OwnNode, UNNAMED, are_two},
};
use culprit_check_kit::incident_limit::WaitLimit;
use culprit_model::{
    ActivityKey, Counter, ErrorCode, NativeActivityIdentity, Result, UtcInstant,
    coverage::UnreadAnswer,
    derived_diagnosis::DerivedUnseen,
    error::{DeclaredRight, SourceRefusal},
};
use culprit_protocol::{
    ActivityWaitOwner, CollectionStop, TransactionWaitOwner,
    activity::{ActivityBlockingStatus, ActivityFrame, ActivityWait, CountedWaiters, LockWait},
    query_definitions::seen::SeenStatements,
    text_query::{NoticeRead, TimedQuery},
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

/// After questions that ran out of time or that the login may not ask, and after a write that waited for nobody.
const RESTS: chrono::Duration = chrono::Duration::minutes(5);
/// A node that is full because everybody waits needs this answer most, so one late answer doesn't stop the question yet.
const LATE_ANSWERS: u32 = 2;
/// The view and the history aren't read at the same moment. What lies further apart isn't about the same wait.
const SAME_MOMENT: chrono::Duration = chrono::Duration::seconds(2);
/// YugabyteDB takes somebody who waits out of its lock view while it checks again for whom. It does so after 30 seconds, and
/// after 60 it starts the transaction anew. On YugabyteDB 2026.1.2 they were back after at most 0.77 seconds, in 9 gaps of 6
/// kinds of statements that were looked at four times a second. A poll comes every 60 seconds, so the next one can fall into
/// the next gap. This is about twice the longest one.
const LONGER_THAN_A_GAP: Duration = Duration::from_millis(1_500);
/// A poll that has taken longer than this has no time left to wait for the end of a gap.
const QUICK: chrono::Duration = chrono::Duration::seconds(1);
/// One request can't have more owners in a poll.
const MAX_OWNERS: usize = 64;
/// What a session shows that waits for an answer of the storage. A wait for a lock is one of these.
const STORAGE_WAIT: &str = "RPCWait: ";
const WRITE: &str = "RPCWait: TableWrite";

/// A poll after its closing check.
pub struct Polled {
    pub frame: ActivityFrame<BackendPoint>,
    pub(super) node: String,
    pub(super) own_node: OwnNode,
    pub(super) compatibility: u32,
}

/// What a poll leaves for the next one.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LastAnswer {
    /// Until an answer says so, each poll asks. A wait has to be seen to end, also one from before this start.
    nobody_waited: bool,
    waited_for: Vec<WaitedFor>,
    /// Long writes without a transaction that waited for nobody.
    harmless: Vec<(ActivityKey, UtcInstant)>,
    failed: Option<Failed>,
}

/// A transaction for which others waited.
#[derive(Clone, Debug, PartialEq)]
struct WaitedFor {
    transaction: String,
    /// A session of this node had it open.
    is_here: bool,
    /// The sessions of this node that waited for it.
    sessions: BTreeSet<NativeActivityIdentity>,
    /// Somebody else waited too: on another node, or in a statement that has no name in the view.
    and_others: bool,
}

impl WaitedFor {
    /// Whether somebody can still wait for it, as far as the sessions of this node say. A session that waits for a lock
    /// shows that it waits for an answer of the storage.
    fn may_go_on(&self, rows: &[BackendPoint]) -> bool {
        let is_open = || rows.iter().any(|row| transaction(row) == Some(&self.transaction));
        let waits = |row: &BackendPoint| self.sessions.contains(&row.key.session) && waits_for_storage(row);
        (!self.is_here || is_open()) && (self.and_others || rows.iter().any(waits))
    }
}

/// The last question without an answer.
#[derive(Clone, Debug, PartialEq)]
struct Failed {
    at: UtcInstant,
    why: UnreadAnswer,
    /// How many ran out of time since the last answer.
    late: u32,
}

impl Failed {
    /// Another failure, such as a part of a table that is just starting on another node, can be over by the next poll.
    fn rests(&self) -> bool {
        matches!(self.why, UnreadAnswer::Refused(_)) || self.late >= LATE_ANSWERS
    }

    /// Why this poll doesn't ask.
    fn resting(&self) -> UnreadAnswer {
        let after = Box::new(self.why.clone());
        UtcInstant::from_datetime(self.at.datetime() + RESTS)
            .map_or_else(|_| self.why.clone(), |until| UnreadAnswer::Rests { after, until })
    }
}

struct Answer {
    locks: LockWaits,
    samples: Vec<Sample>,
    /// The history was needed and couldn't be read.
    unread: Option<UnreadAnswer>,
}

/// What the answer says about one request of the poll.
struct Waiting<'a> {
    waits: Vec<&'a Wait>,
    status: ActivityBlockingStatus,
    elapsed_ms: Option<Counter>,
}

impl LastAnswer {
    /// What of it still holds for a poll with these sessions.
    fn at(&self, now: &UtcInstant, rows: &[BackendPoint]) -> Self {
        let is_fresh = |at: &UtcInstant| (now.datetime() - at.datetime()).abs() < RESTS;
        let runs = |key: &ActivityKey| rows.iter().any(|row| row.key == *key);
        Self {
            nobody_waited: self.nobody_waited,
            waited_for: self.waited_for.clone(),
            harmless: self.harmless.iter().filter(|(key, at)| is_fresh(at) && runs(key)).cloned().collect(),
            failed: self.failed.clone().filter(|failed| is_fresh(&failed.at)),
        }
    }

    fn knows(&self, key: &ActivityKey) -> bool {
        self.harmless.iter().any(|(known, _)| known == key)
    }
}

impl Polled {
    /// Asks the poll's last question. The poll is complete without the answer, so it only says it if there's none.
    /// Who waits for whom comes before the SQL of a statement, which the next poll can still ask for.
    /// `pause` waits for so long, if the view has to be asked again.
    pub async fn with_last_question<R: NoticeRead + TimedQuery, P: Future<Output = ()>>(
        mut self,
        reader: &mut R,
        last: Option<&LastAnswer>,
        seen: Option<&dyn SeenStatements>,
        pause: impl FnOnce(Duration) -> P,
    ) -> Result<(ActivityFrame<BackendPoint>, LastAnswer)> {
        let now = UtcInstant::parse(&self.frame.snapshot.at)?;
        let mut last = last.map(|last| last.at(&now, &self.frame.rows)).unwrap_or_default();
        let is_worth_asking = self.is_worth_asking(&last);
        let resting = last.failed.as_ref().filter(|failed| failed.rests()).map(Failed::resting);
        let unread = if is_worth_asking && resting.is_none() {
            self.ask_for_blockers(reader, &mut last, now, pause).await
        } else {
            if let Some(seen) = seen.filter(|_| statement_texts::sessions_name_statements(self.compatibility)) {
                let grammar = culprit_yugabyte_portable::PROFILE.grammar();
                statement_texts::learn(reader, seen, grammar, &mut self.frame).await;
            }
            resting.filter(|_| is_worth_asking)
        };
        self.frame.snapshot.coverage.unread_blockers =
            unread.filter(|_| !self.frame.rows.is_empty()).into_iter().collect();
        Ok((self.frame, last))
    }

    /// Why the answer is missing or isn't whole.
    async fn ask_for_blockers<R: NoticeRead, P: Future<Output = ()>>(
        &mut self,
        reader: &mut R,
        last: &mut LastAnswer,
        now: UtcInstant,
        pause: impl FnOnce(Duration) -> P,
    ) -> Option<UnreadAnswer> {
        let unread = match self.read(reader, &last.waited_for, pause).await {
            Ok(answer) => {
                self.attach(&answer, &last.waited_for);
                last.nobody_waited = answer.locks.is_complete && answer.locks.waits.is_empty();
                last.waited_for = self.waited_for(&answer.locks);
                last.harmless.extend(self.harmless(last).map(|key| (key, now.clone())).collect::<Vec<_>>());
                answer.unread
            }
            Err(error) if error.code == ErrorCode::PermissionDenied => {
                let right = DeclaredRight::everywhere("yb_db_admin");
                Some(UnreadAnswer::Refused(Box::new(SourceRefusal::missing_right(&[right]))))
            }
            Err(error) => Some(UnreadAnswer::because_of(&error)),
        };
        let before = last.failed.take().map_or(0, |failed| failed.late);
        last.failed = unread.clone().map(|why| {
            let is_late = why == UnreadAnswer::Stopped(CollectionStop::TimedOut);
            Failed { at: now, why, late: before + u32::from(is_late) }
        });
        unread
    }

    /// A session can only keep others waiting for as long as its transaction is open, and they can all be on other nodes.
    /// Below the limit no wait is worth an incident, so it isn't worth a question either.
    fn is_worth_asking(&self, last: &LastAnswer) -> bool {
        let lasts = |row: &BackendPoint| {
            let age = match transaction(row) {
                Some(_) => row.transaction_age_ms.max(row.elapsed_ms),
                None => row.elapsed_ms.filter(|_| writes_alone(row) && !last.knows(&row.key)),
            };
            WaitLimit::WAIT.is_long(age)
        };
        !last.nobody_waited || self.frame.rows.iter().any(lasts)
    }

    /// Those that have run longest. The view answers for them even if it leaves others out.
    fn asked_by_name(&self) -> Vec<String> {
        let waiting = self.frame.rows.iter().filter(|row| waits_for_storage(row));
        let mut asked: Vec<_> =
            waiting.filter_map(|row| Some((Reverse(row.elapsed_ms), transaction(row)?.to_owned()))).collect();
        asked.sort();
        asked.into_iter().take(MAX_ASKED).map(|(_, transaction)| transaction).collect()
    }

    async fn read_view<R: NoticeRead>(&self, reader: &mut R) -> Result<LockWaits> {
        let notices = reader.notices();
        let mut locks = read_lock_waits(reader, self.asked_by_name()).await?;
        if UtcInstant::parse(&locks.at)? < UtcInstant::parse(&self.frame.snapshot.observed_until)? {
            return Err(CollectionStop::SourceChanged.error());
        }
        locks.is_complete &= reader.notices() == notices;
        Ok(locks)
    }

    /// Asks the view once more if somebody is missing in it who may still wait. Without that answer, nobody knows it.
    async fn read_locks<R: NoticeRead, P: Future<Output = ()>>(
        &self,
        reader: &mut R,
        waited_for: &[WaitedFor],
        pause: impl FnOnce(Duration) -> P,
    ) -> Result<(LockWaits, Option<UnreadAnswer>)> {
        let locks = self.read_view(reader).await?;
        let is_missing = |one: &WaitedFor| !locks.has_waits_for(&one.transaction) && one.may_go_on(&self.frame.rows);
        if !locks.is_complete || !waited_for.iter().any(is_missing) {
            return Ok((locks, None));
        }
        let [began, viewed] = [&self.frame.snapshot.observed_from, &locks.at].map(|at| UtcInstant::parse(at));
        if viewed?.datetime() - began?.datetime() > QUICK {
            return Ok((LockWaits { is_complete: false, ..locks }, None));
        }
        pause(LONGER_THAN_A_GAP).await;
        Ok(match self.read_view(reader).await {
            Ok(again) => (again.and_earlier(locks), None),
            Err(error) => (LockWaits { is_complete: false, ..locks }, Some(UnreadAnswer::because_of(&error))),
        })
    }

    async fn read<R: NoticeRead, P: Future<Output = ()>>(
        &self,
        reader: &mut R,
        waited_for: &[WaitedFor],
        pause: impl FnOnce(Duration) -> P,
    ) -> Result<Answer> {
        let (locks, unread) = self.read_locks(reader, waited_for, pause).await?;
        if unread.is_some() {
            return Ok(Answer { locks, samples: vec![], unread });
        }
        let (samples, unread) = if self.needs_history(&locks) {
            match read_samples(reader, self.own_node).await {
                Ok(Some(samples)) => (samples, None),
                Ok(None) => (vec![], Some(UnreadAnswer::Stopped(CollectionStop::RowLimit))),
                Err(error) => (vec![], Some(UnreadAnswer::because_of(&error))),
            }
        } else {
            (vec![], None)
        };
        Ok(Answer { locks, samples, unread })
    }

    /// Whether one of this node's requests can be among those that the view doesn't name.
    fn needs_history(&self, locks: &LockWaits) -> bool {
        let has_nameless = locks.waits.iter().any(|wait| wait.waiter.is_none());
        self.frame.rows.iter().any(|row| match transaction(row) {
            Some(own) => waits_for_storage(row) && locks.too_many_locks.contains(own),
            None => writes_alone(row) && has_nameless,
        })
    }

    /// For whom somebody waits now, for the next poll.
    fn waited_for(&self, locks: &LockWaits) -> Vec<WaitedFor> {
        let mut found = BTreeMap::<&String, WaitedFor>::new();
        for wait in &locks.waits {
            let one = found.entry(&wait.blocker).or_insert_with(|| WaitedFor {
                transaction: wait.blocker.clone(),
                is_here: self.of_transaction(&wait.blocker).is_some(),
                sessions: BTreeSet::new(),
                and_others: false,
            });
            match wait.waiter.as_ref().and_then(|waiter| self.of_transaction(waiter)) {
                Some(row) => drop(one.sessions.insert(row.key.session.clone())),
                None => one.and_others = true,
            }
        }
        found.into_values().collect()
    }

    fn of_transaction(&self, name: &str) -> Option<&BackendPoint> {
        self.frame.rows.iter().find(|row| transaction(row) == Some(name))
    }

    /// Those who waited before and can be one of the waiting transactions that no session shows. The server starts a
    /// transaction anew after a minute, and then the view and the poll can know it by two names.
    fn started_anew(&self, locks: &LockWaits, waited_for: &[WaitedFor]) -> BTreeSet<NativeActivityIdentity> {
        let is_unknown = |wait: &&Wait| wait.waiter.as_ref().is_some_and(|name| self.of_transaction(name).is_none());
        let behind: BTreeSet<_> = locks.waits.iter().filter(is_unknown).map(|wait| &wait.blocker).collect();
        let theirs = waited_for.iter().filter(|one| behind.contains(&one.transaction));
        theirs.flat_map(|one| &one.sessions).cloned().collect()
    }

    fn attach(&mut self, answer: &Answer, waited_for: &[WaitedFor]) {
        let sessions: BTreeMap<_, _> = self
            .frame
            .rows
            .iter()
            .filter_map(|row| {
                let session = &row.key.session;
                let owner =
                    ActivityWaitOwner::Session { id: session.id.clone(), generation: Some(session.generation.clone()) };
                Some((transaction(row)?.to_owned(), owner))
            })
            .collect();
        let sees_everybody = self.frame.snapshot.coverage.fully_observed();
        let locks = &answer.locks;
        let counts = Counts::new(self, locks, &sessions);
        let started_anew = self.started_anew(locks, waited_for);
        let said: Vec<_> = self.frame.rows.iter().map(|row| self.waiting(row, answer)).collect();
        for (row, waiting) in self.frame.rows.iter_mut().zip(said) {
            row.session_context.waiters = counts.of(row);
            let Some(Waiting { waits, mut status, elapsed_ms }) = waiting else {
                if counts.is_free(row) && !(waits_for_storage(row) && started_anew.contains(&row.key.session)) {
                    row.blocking_status = ActivityBlockingStatus::Known;
                    row.waiting_on_lock = Some(false);
                }
                continue;
            };
            let blockers: BTreeMap<_, _> = waits.iter().map(|wait| (&wait.blocker, wait)).collect();
            if blockers.len() > MAX_OWNERS {
                status = ActivityBlockingStatus::Unknown;
            }
            let mut owners = vec![];
            for (blocker, wait) in blockers.into_iter().take(MAX_OWNERS) {
                owners.push(sessions.get(blocker).cloned().unwrap_or_else(|| ActivityWaitOwner::Transaction {
                    native_id: blocker.clone(),
                    owner: TransactionWaitOwner::Active,
                }));
                let why = match &wait.blocker_node {
                    _ if sessions.contains_key(blocker) => None,
                    Some(node) if are_two(&self.node, node) => Some(DerivedUnseen::OnNode { node: node.clone() }),
                    Some(_) if sees_everybody && self.node != UNNAMED => Some(DerivedUnseen::NoSessionShowsIt),
                    _ => None,
                };
                row.session_context.unseen_owners.extend(why.map(|why| (blocker.clone(), why)));
            }
            let session = row.key.session.id.clone();
            let wait = row.wait.get_or_insert_with(|| ActivityWait {
                class: None,
                identified_resources: vec![],
                native_type: None,
                elapsed_ms: None,
                owners: vec![],
                resources: None,
            });
            wait.elapsed_ms = elapsed_ms;
            wait.owners = owners;
            wait.resources = waits.first().map(|first| {
                vec![LockWait {
                    session,
                    resource: first.is_advisory.then(|| "advisory".into()),
                    object: first.object.clone(),
                    index: first.index.clone(),
                    ..LockWait::default()
                }]
            });
            row.waiting_on_lock = Some(true);
            row.blocking_status = status;
        }
        self.frame.context.observed_until.clone_from(&locks.at);
        self.frame.snapshot.observed_until.clone_from(&locks.at);
    }

    /// `None` if the answer doesn't show that this request waits.
    fn waiting<'a>(&self, row: &BackendPoint, answer: &'a Answer) -> Option<Waiting<'a>> {
        row.key.request.as_ref()?;
        let locks = &answer.locks;
        let sampled = answer.samples.iter().find(|sample| self.is_about(sample, row, locks));
        let Some(own) = transaction(row) else {
            return self.nameless(sampled.filter(|_| writes_alone(row))?, answer);
        };
        let mut waits: Vec<_> = locks.waits.iter().filter(|wait| wait.waiter.as_deref() == Some(own)).collect();
        waits.sort_by_key(|wait| Reverse(wait.longest_ms));
        let leaves_out = locks.too_many_locks.contains(own);
        let Some(first) = waits.first() else {
            // The view had to leave out what it waits for. Only the history knows that it waits.
            let unknown = Waiting { waits, status: ActivityBlockingStatus::Unknown, elapsed_ms: None };
            return (leaves_out && sampled.is_some()).then_some(unknown);
        };
        let elapsed_ms = Some(first.longest_ms);
        let status = if leaves_out { ActivityBlockingStatus::Unknown } else { ActivityBlockingStatus::Known };
        // The poll saw what the session did before this wait.
        self.had_begun(first, locks).then_some(Waiting { waits, status, elapsed_ms })
    }

    /// The view counts the statements that wait in a part of a table, and the history says which sessions do. If everybody
    /// there waits for one transaction, each of them does. A transaction with too many locks can wait there too without
    /// being listed, but it has a name.
    fn nameless<'a>(&self, sampled: &Sample, answer: &'a Answer) -> Option<Waiting<'a>> {
        let locks = &answer.locks;
        let here = || locks.waits.iter().filter(|wait| wait.tablet == sampled.tablet);
        let nameless = || here().filter(|wait| wait.waiter.is_none());
        let shortest = nameless().map(|wait| wait.shortest_ms).min()?;
        let is_here = |row: &&BackendPoint| {
            let of_this_part = |sample: &&Sample| sample.tablet == sampled.tablet;
            writes_alone(row) && answer.samples.iter().filter(of_this_part).any(|one| self.is_about(one, row, locks))
        };
        let named_here = self.frame.rows.iter().filter(is_here).count();
        let counted: usize = nameless().map(|wait| wait.statements as usize).sum();
        let blockers: BTreeSet<_> = here().map(|wait| &wait.blocker).collect();
        let has_everybody = locks.is_complete && named_here <= counted;
        let elapsed_ms = has_everybody.then_some(shortest);
        Some(if has_everybody && blockers.len() == 1 {
            Waiting { waits: nameless().take(1).collect(), status: ActivityBlockingStatus::Concluded, elapsed_ms }
        } else {
            Waiting { waits: vec![], status: ActivityBlockingStatus::Unknown, elapsed_ms }
        })
    }

    /// The history has a sample of this request, from the moment of the view.
    fn is_about(&self, sample: &Sample, row: &BackendPoint, locks: &LockWaits) -> bool {
        let Some(request) = &row.key.request else { return false };
        let times = [&sample.at, &request.generation, &locks.at].map(|at| UtcInstant::parse(at));
        let [Ok(sampled), Ok(began), Ok(viewed)] = times else { return false };
        row.key.session.id == session_id(&self.node, &sample.pid)
            && sampled >= began
            && (sampled.datetime() - viewed.datetime()).abs() <= SAME_MOMENT
    }

    fn had_begun(&self, wait: &Wait, locks: &LockWaits) -> bool {
        let [Ok(viewed), Ok(polled)] = [&locks.at, &self.frame.snapshot.at].map(|at| UtcInstant::parse(at)) else {
            return false;
        };
        let waited = i64::try_from(wait.longest_ms.get()).ok().and_then(chrono::Duration::try_milliseconds);
        waited.is_some_and(|waited| viewed.datetime() - polled.datetime() <= waited)
    }

    fn harmless(&self, last: &LastAnswer) -> impl Iterator<Item = ActivityKey> {
        let is_free = |row: &&BackendPoint| row.waiting_on_lock == Some(false) && writes_alone(row);
        self.frame.rows.iter().filter(is_free).map(|row| &row.key).filter(|key| !last.knows(key)).cloned()
    }
}

/// How many wait for each transaction, and what the view says about those that it doesn't list.
struct Counts<'a> {
    locks: &'a LockWaits,
    /// Nobody who waits can have been left out.
    has_everybody: bool,
    /// Each transaction that somebody waits for is known to belong to a session. A session can have two transactions and
    /// show only one of them. So if one belongs to nobody, nobody of this node is known to be free of waiters.
    knows_everybody: bool,
}

impl<'a> Counts<'a> {
    fn new(poll: &Polled, locks: &'a LockWaits, sessions: &BTreeMap<String, ActivityWaitOwner>) -> Self {
        let rows = &poll.frame.rows;
        // Only a transaction that runs something can wait.
        let is_idle = |own: &String| rows.iter().any(|row| row.idle && transaction(row) == Some(own));
        let is_elsewhere = |wait: &Wait| wait.blocker_node.as_deref().is_some_and(|node| are_two(&poll.node, node));
        let is_known = |wait: &Wait| sessions.contains_key(&wait.blocker) || is_elsewhere(wait);
        Self {
            locks,
            has_everybody: locks.is_complete && locks.too_many_locks.iter().all(is_idle),
            knows_everybody: locks.waits.iter().all(is_known),
        }
    }

    /// `None` if nobody is known to wait for it and somebody can.
    fn of(&self, row: &BackendPoint) -> Option<CountedWaiters> {
        let mine = || self.locks.waits.iter().filter(|wait| Some(wait.blocker.as_str()) == transaction(row));
        // One transaction can wait in several parts of a table.
        let named: BTreeSet<_> = mine().filter_map(|wait| wait.waiter.as_ref()).collect();
        let nameless: u32 = mine().filter(|wait| wait.waiter.is_none()).map(|wait| wait.statements).sum();
        let at_least = nameless + named.len() as u32;
        let counted = CountedWaiters { at_least, longest_ms: mine().map(|wait| wait.longest_ms).max() };
        (at_least > 0 || self.has_everybody && self.knows_everybody).then_some(counted)
    }

    /// The request is known to wait for no lock.
    fn is_free(&self, row: &BackendPoint) -> bool {
        let is_nameless = |wait: &Wait| wait.waiter.is_none();
        self.locks.is_complete
            && row.key.request.is_some()
            && match transaction(row) {
                Some(own) => {
                    !self.locks.too_many_locks.contains(own)
                        && !self.locks.waits.iter().any(|wait| wait.waiter.as_deref() == Some(own))
                }
                None => !waits_for_storage(row) || !self.locks.waits.iter().any(is_nameless),
            }
    }
}

fn transaction(row: &BackendPoint) -> Option<&str> {
    row.session_context.transaction.as_deref()
}

fn waits_for_storage(row: &BackendPoint) -> bool {
    row.key.request.is_some() && native_type(row).is_some_and(|wait| wait.starts_with(STORAGE_WAIT))
}

/// A statement that changes a single row has no transaction, and it shows the same whether it waits for a lock or writes.
fn writes_alone(row: &BackendPoint) -> bool {
    row.key.request.is_some() && transaction(row).is_none() && native_type(row) == Some(WRITE)
}

fn native_type(row: &BackendPoint) -> Option<&str> {
    row.wait.as_ref()?.native_type.as_deref()
}

#[cfg(test)]
mod tests;
