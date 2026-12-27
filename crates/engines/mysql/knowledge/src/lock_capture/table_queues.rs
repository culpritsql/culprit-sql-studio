//! For whom the sessions of a poll wait that wait for the definition of a table, or for another metadata lock. One statement
//! says it for all of them.
use super::{
    Blocker, Front, InFront, Locks, Party, Proof, SESSIONS, awaited, by_object, contested_locks_sql, in_front, proofs,
    queues::{AheadOf, MAX_AHEAD, MAX_ROWS, who_counts},
};
use crate::{
    activity::metadata_wait_states,
    invalid,
    metadata_locks::conflicts::Listed,
    reads::{Flavor, NativeEvidenceRow, row_enabled, row_integer},
};
use culprit_model::{NativeIdentity, Result};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

/// What the answer calls a session that waits for such a lock although the server's list has no request of it.
const UNLISTED: &str = "UNLISTED";
/// The question has no values, so the driver sends it as it is.
pub(crate) const QUERIES: u32 = 1;
/// One more than is named, so that it shows if there are too many.
const LOOKED_AT: usize = MAX_AHEAD + 1;

/// Everybody with a lock that somebody waits for, everybody who waits, and whether the server lists such locks at all.
///
/// Its list has only the locks for which somebody asked since it was turned on. Whoever has waited for longer is in the
/// answer as [`UNLISTED`]. Those who have a lock come first, because the list of the others is as long as the queue.
pub(crate) fn sql(flavor: Flavor, version: &str) -> String {
    let contested = contested_locks_sql(flavor, version);
    let Locks { requests, .. } = Locks::of(flavor, Listed::of(flavor, version));
    let states = metadata_wait_states();
    format!(
        "/* culprit */ SELECT i.listed,q.session,q.thread,q.resource,q.object,q.mode,q.status
 FROM (SELECT COALESCE(MAX(ENABLED),'NO') AS listed FROM performance_schema.setup_instruments WHERE NAME='wait/lock/metadata/sql/mdl') i
 LEFT JOIN ({contested}
 UNION ALL SELECT t.PROCESSLIST_ID,t.THREAD_ID,NULL,NULL,NULL,'{UNLISTED}' FROM {SESSIONS} t
 LEFT JOIN {requests} n ON n.OWNER_THREAD_ID=t.THREAD_ID WHERE t.PROCESSLIST_STATE IN ({states}) AND n.OWNER_THREAD_ID IS NULL
 ORDER BY status LIMIT {MAX_ROWS}) q ON i.listed='YES'"
    )
}

/// What the poll learns about those who wait, by their threads.
#[derive(Default)]
pub(crate) struct TableQueues {
    pub waits: BTreeMap<u64, TableWait>,
    /// Whoever waits although the server doesn't list the request.
    pub unlisted: BTreeSet<u64>,
    /// The answer was full, so somebody can have more in front than it says.
    pub cut: bool,
}

/// What one session waits for.
pub(crate) struct TableWait {
    pub place: NativeIdentity,
    pub kind: Option<String>,
    pub object: Option<String>,
    pub mode: Option<String>,
    /// Who has the lock, or who comes first if nobody has it. Whoever may only be in the way isn't among them, unless
    /// nobody else can be. A few more than are named.
    pub ahead: Vec<AheadOf>,
    /// How it's known of them. `None` if the server's list has nobody who can be in the way.
    pub proof: Option<Proof>,
}

/// `None` if the server doesn't list such locks. `waiting` are the threads that the poll asks about, and `rank` puts those
/// who are more likely to be named first.
pub(crate) fn decode<Rank: Ord>(
    rows: &[impl NativeEvidenceRow],
    flavor: Flavor,
    version: &str,
    waiting: &BTreeSet<u64>,
    rank: impl Fn(u64) -> Rank,
) -> Result<Option<TableQueues>> {
    if !row_enabled(rows.first().ok_or_else(invalid)?, "listed")? {
        return Ok(None);
    }
    let mut queues = TableQueues { cut: rows.len() >= MAX_ROWS, ..TableQueues::default() };
    let mut listed = Vec::new();
    for row in rows {
        match row.native_text("status")?.as_deref() {
            // Nobody waits.
            None => {}
            Some(UNLISTED) => _ = queues.unlisted.insert(row_integer(row, "thread")?),
            Some(_) => listed.push(row),
        }
    }
    let objects = by_object(listed)?;
    let mut requests = BTreeMap::<u64, Vec<Request<'_>>>::new();
    for ((kind, object), locks) in &objects {
        for ((status, mode), parties) in locks {
            let asked = parties.iter().filter_map(|party| party.thread).filter(|thread| waiting.contains(thread));
            let asked: BTreeSet<_> = asked.filter(|_| status == "PENDING").collect();
            if asked.is_empty() {
                continue;
            }
            let in_front = fronts(locks, Listed::of(flavor, version), mode, &rank)?;
            for thread in asked {
                let of_others = in_front.iter().filter(|front| front.party.thread != Some(thread));
                let fronts = of_others.take(LOOKED_AT).copied().collect();
                requests.entry(thread).or_default().push(Request { kind, object: object.as_deref(), mode, fronts });
            }
        }
    }
    queues.waits =
        requests.into_iter().filter_map(|(thread, of)| Some((thread, TableWait::of(thread, &of)?))).collect();
    Ok(Some(queues))
}

/// One request of a session, and who is or may be in front of it. A session can have several: a `FLUSH` waits for all tables
/// at once, and whoever opens flushed tables waits for one of them.
struct Request<'r> {
    kind: &'r str,
    object: Option<&'r str>,
    mode: &'r str,
    fronts: Vec<InFrontOf>,
}

#[derive(Clone, Copy)]
struct InFrontOf {
    party: Party,
    /// Whether the two locks say so.
    certain: bool,
    has_the_lock: bool,
}

/// Everybody in front of a request for `mode`: first whoever is so for certain, then whoever has the lock.
fn fronts<Rank: Ord>(
    locks: &BTreeMap<(String, String), Vec<Party>>,
    listed: Listed,
    mode: &str,
    rank: impl Fn(u64) -> Rank,
) -> Result<Vec<InFrontOf>> {
    let mut found = BTreeMap::<Party, (bool, bool)>::new();
    for ((status, lock), parties) in locks {
        let Some((why, certain)) = in_front(listed, status, lock, mode)? else { continue };
        for party in parties {
            // It can have several locks on the same object. The one that says most counts.
            let known = found.entry(*party).or_default();
            *known = (*known).max((certain, why == InFront::HasTheLock));
        }
    }
    let front = |(party, (certain, has_the_lock))| InFrontOf { party, certain, has_the_lock };
    let mut fronts: Vec<_> = found.into_iter().map(front).collect();
    fronts.sort_by_cached_key(|front| {
        (Reverse((front.certain, front.has_the_lock)), front.party.thread.map(&rank), front.party)
    });
    Ok(fronts)
}

impl Request<'_> {
    /// What it waits for, on which object and in which way, as people are told.
    fn awaited(&self) -> [Option<String>; 3] {
        awaited(self.kind.to_owned(), self.object.map(str::to_owned), self.mode)
    }
}

impl TableWait {
    /// `None` without a request.
    fn of(thread: u64, requests: &[Request<'_>]) -> Option<Self> {
        let are_in_the_way = |request: &&Request<'_>| !request.fronts.is_empty();
        let mut waits: Vec<_> = requests.iter().filter(are_in_the_way).collect();
        if waits.is_empty() {
            waits = requests.iter().collect();
        }
        let first = waits.first()?;
        let [kind, object, mode] = first.awaited();
        let object = object.filter(|_| waits.iter().all(|other| other.object == first.object));
        let place = object.as_deref().or(kind.as_deref()).unwrap_or(first.kind);
        let place = NativeIdentity::new(place).qualified("metadata_lock", first.kind.to_owned());

        let objects: Vec<_> = waits.iter().map(|request| request.awaited()[1].clone()).collect();
        let of_each = || {
            let each = waits.iter().zip(&objects);
            each.flat_map(|(request, object)| request.fronts.iter().map(move |front| (object.as_deref(), front)))
        };
        let as_front = |(object, front): (_, &InFrontOf)| Front {
            waiting: thread,
            front: Blocker::Session(front.party.session),
            object,
            listed: front.certain,
        };
        let proofs = proofs(&of_each().map(as_front).collect::<Vec<_>>());
        let mut seen = BTreeSet::new();
        let named = of_each().zip(&proofs).filter(|(_, proof)| **proof != Proof::Unclear);
        let named = named.map(|((_, front), _)| front).filter(|front| seen.insert(front.party));
        let ahead: Vec<_> = named
            .map(|front| AheadOf {
                blocker: Some(Blocker::Session(front.party.session)),
                thread: front.party.thread,
                waits_too: !front.has_the_lock,
                place: Some(place.clone()),
                kind: kind.clone(),
                object: object.clone(),
                index: None,
            })
            .collect();
        let ahead = who_counts(&ahead).into_iter().cloned().collect();
        let doubt = |proof: &&Proof| match proof {
            Proof::Listed => 0,
            Proof::OnlyCandidate => 1,
            Proof::Unclear => 2,
        };
        let proof = proofs.iter().max_by_key(doubt).copied();
        Some(Self { place, kind, object, mode, ahead, proof })
    }
}

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod test_support {
    use crate::reads::session::{Rec, Value};

    pub(crate) fn is_the_question(sql: &str) -> bool {
        sql.contains(&format!("'{}'", super::UNLISTED))
    }

    /// The server lists these locks, and nobody in its list can be in the way.
    pub(crate) fn nobody() -> Vec<Rec> {
        let nothing = ["session", "thread", "resource", "object", "mode", "status"].map(|name| (name, Value::Null));
        vec![Rec::from_values([("listed", "YES".into())].into_iter().chain(nothing).collect())]
    }
}

#[cfg(test)]
mod tests;
