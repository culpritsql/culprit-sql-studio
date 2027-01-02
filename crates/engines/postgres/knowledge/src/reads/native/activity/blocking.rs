//! Follow only native blocker identities reached from this database's observed waiters.
use super::*;
use crate::{
    family::{activity::withheld, session::parts::Parts},
    prepared_transactions,
};
use crate::relation_locks::PostgresLockPoint;
use culprit_protocol::activity::{AnswerPart, LockWait};
pub mod capture;
pub mod relation_locks;
#[cfg(test)]
mod tests;

/// The oldest release whose `pg_locks` says since when a session waits.
pub(in crate::reads) const MIN_LOCK_VERSION: u32 = 140_000;

pub trait DatabaseOid {
    fn to_oid_string(&self) -> String;
}

impl DatabaseOid for u32 {
    fn to_oid_string(&self) -> String {
        self.to_string()
    }
}

impl DatabaseOid for str {
    fn to_oid_string(&self) -> String {
        self.to_owned()
    }
}

pub struct BlockingReadOptions<'a, D: ?Sized = str> {
    pub minimum_request_age_ms: u32,
    pub version: u32,
    pub database_oid: &'a D,
    pub max_snapshot_rows: usize,
}

/// What a walk from the waiting sessions to those that block them has found out.
#[derive(Debug)]
pub struct BlockingWalk {
    pub status: BlockingClosureStatus,
    /// The waiting sessions whose blockers were asked for, as places in the frame.
    pub asked: BTreeSet<usize>,
    /// So many others wait as well, and nobody asked for whom.
    pub not_asked: usize,
    /// So many others are in the way too and have no row, because the walk had reached a limit.
    pub left_out: usize,
}

struct Closure {
    by_pid: BTreeMap<u32, usize>,
    pending: BTreeSet<usize>,
    /// They wait too, but others come first.
    postponed: BTreeSet<usize>,
    visited: BTreeSet<usize>,
    looked_up: BTreeSet<u32>,
    /// Everybody that the server named.
    named: BTreeSet<u32>,
    status: BlockingClosureStatus,
}
struct OwnerContext {
    record: ActivityRecord,
    waiters: BTreeSet<u32>,
}
struct Owners {
    pids: BTreeSet<u32>,
    /// The session waits for these too, but one wait has no room for them.
    others: BTreeSet<u32>,
}
type Edges = BTreeMap<u32, Owners>;

/// The owners that no row of `frame` describes: a session it couldn't match, or a prepared transaction.
pub fn unresolved_owners(frame: &ActivityFrame) -> Vec<ActivityWaitOwner> {
    frame
        .records
        .iter()
        .filter_map(|record| record.facts.as_ref())
        .flat_map(|facts| facts.wait.iter().flat_map(|wait| &wait.owners))
        .filter(|owner| owner.session().is_none())
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

impl Closure {
    fn new<D: ?Sized>(frame: &ActivityFrame, options: &BlockingReadOptions<'_, D>) -> Result<Self> {
        let by_pid = by_pid(frame)?;
        let mut pending = BTreeSet::new();
        for (index, row) in frame.records.iter().enumerate() {
            if row.row.text("wait_event_type").as_deref() == Some("Lock")
                && row.facts.as_ref().is_some_and(|facts| {
                    facts.scope != ActivityScopeBasis::OtherDatabase
                        && facts.elapsed_ms.is_some_and(|age| age.get() >= options.minimum_request_age_ms.into())
                })
            {
                pending.insert(index);
            }
        }
        Ok(Self {
            by_pid,
            pending,
            postponed: BTreeSet::new(),
            visited: BTreeSet::new(),
            looked_up: BTreeSet::new(),
            named: BTreeSet::new(),
            status: BlockingClosureStatus::Observed,
        })
    }

    /// The first limit that the walk meets is the one that it names.
    fn limit(&mut self, status: BlockingClosureStatus) {
        if self.status == BlockingClosureStatus::Observed {
            self.status = status;
        }
    }

    /// Whom to ask about next, those that are first in line before the others. A walk can't ask about more than
    /// `MAX_BLOCKING_LOOKUPS` sessions. So a question takes at most half of the free places, because whoever blocks these
    /// sessions can wait for somebody too. When no such chain is left, the others get all places that are still free.
    fn choose(&mut self, frame: &ActivityFrame) {
        let mut places = (MAX_BLOCKING_LOOKUPS as usize).saturating_sub(self.visited.len());
        if self.pending.is_empty() {
            self.pending = std::mem::take(&mut self.postponed);
        } else {
            places = places.div_ceil(2);
        }
        if self.pending.len() <= places {
            return;
        }
        let waiting = self.pending.iter().filter_map(|at| Some((*at, frame.records[*at].facts.as_ref()?)));
        let (first, behind) = shared::by_place_in_line(waiting);
        let chosen: BTreeSet<_> = first.into_iter().chain(behind).take(places).collect();
        self.postponed.extend(self.pending.difference(&chosen));
        self.pending = chosen;
    }

    /// Whose sessions to read. Those that block most of the others come first if there isn't room for all.
    fn select(&mut self, frame: &ActivityFrame, edges: &Edges, max_rows: usize) -> BTreeSet<u32> {
        for owners in edges.values() {
            self.named.extend(owners.pids.iter().chain(&owners.others).filter(|pid| **pid != 0));
        }
        let mut blocked = BTreeMap::<u32, usize>::new();
        for owner in edges.values().flat_map(|owners| &owners.pids).filter(|pid| **pid != 0) {
            *blocked.entry(*owner).or_default() += 1;
        }
        let mut owners: Vec<_> = blocked.into_iter().collect();
        owners.sort_by_key(|(_, waiters)| std::cmp::Reverse(*waiters));
        let mut room = max_rows.saturating_sub(frame.records.len());
        let mut selected = BTreeSet::new();
        for (owner, _) in owners {
            let is_new = !self.by_pid.contains_key(&owner);
            if !self.looked_up.contains(&owner) && self.looked_up.len() >= MAX_BLOCKING_LOOKUPS as usize {
                self.limit(BlockingClosureStatus::LookupLimit);
            } else if is_new && room == 0 {
                self.limit(BlockingClosureStatus::ParticipantLimit);
            } else {
                room -= usize::from(is_new);
                self.looked_up.insert(owner);
                selected.insert(owner);
            }
        }
        selected
    }

    fn attach(&mut self, frame: &mut ActivityFrame, edges: Edges, contexts: BTreeMap<u32, OwnerContext>) -> Result<()> {
        self.visited.append(&mut self.pending);
        for (waiter, owners) in edges {
            let index = *self.by_pid.get(&waiter).ok_or_else(invalid)?;
            let mut waits = Vec::new();
            let mut unseen = BTreeMap::new();
            for owner in owners.pids {
                if owner == 0 {
                    waits.push(prepared_transactions::any());
                    continue;
                }
                let mut generation = None;
                if let Some(context) = contexts.get(&owner).filter(|context| context.waiters.contains(&waiter)) {
                    let observed = context.record.facts.as_ref();
                    unseen.extend(withheld(&context.record.row).map(|why| (owner.to_string(), why)));
                    if let Some(existing) = self.by_pid.get(&owner) {
                        if let Some(current) = observed
                            && frame.records[*existing].facts.as_ref().is_some_and(|before| before.key == current.key)
                        {
                            generation = Some(current.key.session.generation.clone());
                        }
                    } else if let Some(current) = observed {
                        generation = Some(current.key.session.generation.clone());
                        let next = frame.records.len();
                        frame.records.push(ActivityRecord {
                            facts: context.record.facts.clone(),
                            row: context.record.row.clone(),
                            sql: shared::NOT_ASKED,
                        });
                        self.by_pid.insert(owner, next);
                    }
                }
                if generation.is_some()
                    && let Some(owner_index) = self.by_pid.get(&owner).filter(|index| !self.visited.contains(index))
                    && frame.records[*owner_index].row.text("wait_event_type").as_deref() == Some("Lock")
                {
                    if let Some(facts) = frame.records[*owner_index].facts.as_mut() {
                        facts.blocking_status = ActivityBlockingStatus::Unknown;
                    }
                    self.pending.insert(*owner_index);
                }
                waits.push(ActivityWaitOwner::Session { id: owner.to_string(), generation });
            }
            if let Some(facts) = frame.records[index].facts.as_mut() {
                if owners.others.is_empty() {
                    facts.blocking_status = ActivityBlockingStatus::Known;
                } else {
                    self.limit(BlockingClosureStatus::LookupLimit);
                }
                facts.wait.as_mut().ok_or_else(invalid)?.owners = waits;
                facts.session_context.unseen_owners.append(&mut unseen);
            }
        }
        Ok(())
    }
}

/// Asks whom the waiting sessions of `frame` wait for, and whom those wait for, until the end of each chain. It adds the
/// blockers that `frame` doesn't have. It stays within its limits and says what it left out. Only a read that fails ends
/// it.
pub async fn observe_blocking<R: QueryRead, D: DatabaseOid + ?Sized>(
    reader: &mut R,
    frame: &mut ActivityFrame,
    options: BlockingReadOptions<'_, D>,
) -> Result<BlockingWalk> {
    let mut closure = Closure::new(frame, &options)?;
    for index in &closure.pending {
        if let Some(facts) = frame.records[*index].facts.as_mut() {
            facts.blocking_status = ActivityBlockingStatus::Unknown;
        }
    }
    for _ in 0..MAX_BLOCKING_DEPTH {
        closure.choose(frame);
        if closure.pending.is_empty() {
            break;
        }
        let targets = selectors(frame, &closure.pending)?;
        let expected =
            closure.pending.iter().map(|index| pid(&frame.records[*index].row)).collect::<Result<BTreeSet<_>>>()?;
        let sql = crate::backend_activity::blocking_edges_sql();
        let edges = decode_edges(
            reader
                .query_array_rows(
                    &sql,
                    culprit_protocol::text_query::ArrayParameter::Text(targets.clone()),
                    expected.len(),
                )
                .await?,
            &expected,
            &closure.by_pid,
        )?;
        let selected = closure.select(frame, &edges, options.max_snapshot_rows);
        let contexts = owner_context(reader, frame, &targets, &edges, &selected, &options).await?;
        closure.attach(frame, edges, contexts)?;
    }
    if !closure.postponed.is_empty() {
        closure.limit(BlockingClosureStatus::LookupLimit);
    }
    if !closure.pending.is_empty() {
        closure.limit(BlockingClosureStatus::DepthLimit);
    }
    culprit_protocol::activity::ActivityIndex::new(&frame.observations())?;
    let has_no_row = |pid: &&u32| !closure.by_pid.contains_key(pid) && !closure.looked_up.contains(pid);
    Ok(BlockingWalk {
        status: closure.status,
        not_asked: closure.pending.len() + closure.postponed.len(),
        left_out: closure.named.iter().filter(has_no_row).count(),
        asked: closure.visited,
    })
}

/// Says which prepared transactions the sessions of `frame` wait for, if they wait for one.
pub async fn name_prepared<R: QueryRead>(reader: &mut R, frame: &mut ActivityFrame, parts: &mut Parts) -> Result<()> {
    let rows = frame.records.iter_mut().filter_map(|row| row.facts.as_mut());
    let waiting = prepared_transactions::behind_unnamed(rows);
    if !waiting.is_empty() {
        parts.ask(AnswerPart::TransactionName, prepared_transactions::name(reader, waiting)).await?;
    }
    Ok(())
}

fn by_pid(frame: &ActivityFrame) -> Result<BTreeMap<u32, usize>> {
    let mut by_pid = BTreeMap::new();
    for (index, record) in frame.records.iter().enumerate() {
        if by_pid.insert(pid(&record.row)?, index).is_some() {
            return Err(invalid());
        }
    }
    Ok(by_pid)
}

fn pid(row: &Row) -> Result<u32> {
    text(row, "pid")?.parse().map_err(|_| invalid())
}
fn selectors(frame: &ActivityFrame, indices: &BTreeSet<usize>) -> Result<Vec<String>> {
    let rows = indices.iter().map(|index| selector(&frame.records[*index])).collect::<Result<Vec<_>>>()?;
    Ok(crate::family::activity::target_params(&rows))
}
/// One wait keeps at most as many owners as the walk may look up. The sessions in `known` come first, because they need no
/// place of their own.
fn decode_edges(rows: Vec<Row>, expected: &BTreeSet<u32>, known: &BTreeMap<u32, usize>) -> Result<Edges> {
    let mut edges = BTreeMap::new();
    for row in rows {
        let waiter = pid(&row)?;
        let owners: BTreeSet<u32> = serde_json::from_str(&text(&row, "owners")?).map_err(|_| invalid())?;
        let (first, others): (Vec<_>, Vec<_>) =
            owners.into_iter().partition(|owner| *owner == 0 || known.contains_key(owner));
        let mut owners = first.into_iter().chain(others);
        let pids = owners.by_ref().take(MAX_BLOCKING_LOOKUPS as usize).collect();
        if !expected.contains(&waiter) || edges.insert(waiter, Owners { pids, others: owners.collect() }).is_some() {
            return Err(invalid());
        }
    }
    Ok(edges)
}
async fn owner_context<R: QueryRead, D: DatabaseOid + ?Sized>(
    reader: &mut R,
    frame: &ActivityFrame,
    targets: &[String],
    edges: &Edges,
    owners: &BTreeSet<u32>,
    options: &BlockingReadOptions<'_, D>,
) -> Result<BTreeMap<u32, OwnerContext>> {
    if owners.is_empty() {
        return Ok(BTreeMap::new());
    }
    let sql = crate::backend_activity::blocking_owner_context_sql(options.version, owners);
    let database_oid = options.database_oid.to_oid_string();
    let observed = observe_limited_array(
        reader,
        &sql,
        culprit_protocol::text_query::ArrayParameter::Text(targets.to_vec()),
        &database_oid,
        owners.len(),
    )
    .await?;
    if UtcInstant::parse(&observed.at)? < UtcInstant::parse(&frame.at)? {
        return Err(CollectionStop::SourceChanged.error());
    }
    if observed.native_rows as usize > owners.len() {
        return Err(invalid());
    }
    let mut result = BTreeMap::new();
    for record in observed.records {
        let id = pid(&record.row)?;
        let waiters: Vec<u32> = serde_json::from_str(&text(&record.row, "blocking_waiters")?).map_err(|_| invalid())?;
        if !owners.contains(&id)
            || waiters.is_empty()
            || waiters.len() > MAX_BLOCKING_LOOKUPS as usize
            // Someone else can have come to block one of them since the first question.
            || waiters.iter().any(|waiter| !edges.contains_key(waiter))
            || result.insert(id, OwnerContext { record, waiters: waiters.into_iter().collect() }).is_some()
        {
            return Err(invalid());
        }
    }
    Ok(result)
}

/// The lock that `session` waits for.
pub(in crate::reads) fn lock_wait(row: &Row, session: String) -> LockWait<PostgresLockPoint> {
    LockWait {
        session,
        mode: row.text("mode"),
        resource: row.text("locktype"),
        object: row.text("object"),
        index: row.text("index_name"),
        native: None,
    }
}

/// Names what the waiting sessions of a finished walk wait for.
pub async fn name_locks<R: QueryRead>(
    reader: &mut R,
    frame: &mut ActivityFrame,
    version: u32,
    visited: &BTreeSet<usize>,
) -> Result<()> {
    if visited.is_empty() || version < MIN_LOCK_VERSION {
        return Ok(());
    }
    let by_pid = by_pid(frame)?;
    let lock_targets = selectors(frame, visited)?;
    let sql = crate::backend_activity::blocking_lock_resources_sql();
    for row in reader
        .query_array_rows(&sql, culprit_protocol::text_query::ArrayParameter::Text(lock_targets), visited.len())
        .await?
    {
        let pid = pid(&row)?;
        let index = *by_pid.get(&pid).filter(|index| visited.contains(index)).ok_or_else(invalid)?;
        let resource = lock_wait(&row, pid.to_string());
        if let Some(wait) = frame.records[index].facts.as_mut().and_then(|facts| facts.wait.as_mut()) {
            wait.elapsed_ms = optional_counter(&row, "elapsed_ms")?;
            wait.resources.get_or_insert_with(Vec::new).push(resource.clone());
        }
        frame.locks.push(resource);
    }
    Ok(())
}
