//! Follow only native blocker identities reached from this database's observed waiters.
use super::*;
pub mod capture;
mod relation_locks;

/// The oldest release whose `pg_locks` says since when a session waits.
pub(in crate::reads) const MIN_LOCK_VERSION: u32 = 140_000;

#[derive(Clone, Copy)]
pub enum LockProjection {
    Labels,
    FocusedRelations,
}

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
    pub lock_projection: LockProjection,
}

struct Closure {
    by_pid: BTreeMap<u32, usize>,
    pending: BTreeSet<usize>,
    visited: BTreeSet<usize>,
    looked_up: BTreeSet<u32>,
}
struct OwnerContext {
    record: ActivityRecord,
    waiters: BTreeSet<u32>,
}
type Edges = BTreeMap<u32, BTreeSet<u32>>;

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
        let mut by_pid = BTreeMap::new();
        let mut pending = BTreeSet::new();
        for (index, row) in frame.records.iter().enumerate() {
            if by_pid.insert(pid(&row.row)?, index).is_some() {
                return Err(invalid());
            }
            if row.row.text("wait_event_type").as_deref() == Some("Lock")
                && row.facts.as_ref().is_some_and(|facts| {
                    facts.scope != ActivityScopeBasis::OtherDatabase
                        && facts
                            .elapsed_ms
                            .as_deref()
                            .and_then(|age| age.parse::<u64>().ok())
                            .is_some_and(|age| age >= options.minimum_request_age_ms.into())
                })
            {
                pending.insert(index);
            }
        }
        Ok(Self { by_pid, pending, visited: BTreeSet::new(), looked_up: BTreeSet::new() })
    }

    fn attach(
        &mut self,
        frame: &mut ActivityFrame,
        edges: Edges,
        contexts: BTreeMap<u32, OwnerContext>,
        max_rows: usize,
    ) -> Result<bool> {
        self.visited.append(&mut self.pending);
        let mut limited = false;
        for (waiter, owners) in edges {
            let index = *self.by_pid.get(&waiter).ok_or_else(invalid)?;
            let mut waits = Vec::new();
            for owner in owners {
                if owner == 0 {
                    waits.push(ActivityWaitOwner::Transaction {
                        native_id: "0".into(),
                        owner: TransactionWaitOwner::Prepared,
                    });
                    continue;
                }
                let mut generation = None;
                if let Some(context) = contexts.get(&owner).filter(|context| context.waiters.contains(&waiter)) {
                    let observed = context.record.facts.as_ref();
                    if let Some(existing) = self.by_pid.get(&owner) {
                        if let Some(current) = observed
                            && frame.records[*existing].facts.as_ref().is_some_and(|before| before.key == current.key)
                        {
                            generation = Some(current.key.session.generation.clone());
                        }
                    } else if let Some(current) = observed {
                        if frame.records.len() >= max_rows {
                            limited = true;
                        } else {
                            generation = Some(current.key.session.generation.clone());
                            let next = frame.records.len();
                            frame.records.push(ActivityRecord {
                                facts: context.record.facts.clone(),
                                row: context.record.row.clone(),
                                sql: None,
                            });
                            self.by_pid.insert(owner, next);
                        }
                    }
                }
                if generation.is_some()
                    && let Some(owner_index) = self.by_pid.get(&owner).filter(|index| !self.visited.contains(index))
                    && frame.records[*owner_index].row.text("wait_event_type").as_deref() == Some("Lock")
                {
                    self.pending.insert(*owner_index);
                }
                waits.push(ActivityWaitOwner::Session { id: owner.to_string(), generation });
            }
            if let Some(facts) = frame.records[index].facts.as_mut() {
                facts.blocking_status = ActivityBlockingStatus::Known;
                facts.wait.as_mut().ok_or_else(invalid)?.owners = waits;
            }
        }
        Ok(limited)
    }
}

pub async fn blockers<R: QueryRead, D: DatabaseOid + ?Sized>(
    reader: &mut R,
    frame: &mut ActivityFrame,
    options: BlockingReadOptions<'_, D>,
) -> Result<()> {
    let closure = observe_blocking(reader, frame, options).await?;
    if closure.is_limited() { Err(CollectionStop::RowLimit.error()) } else { Ok(()) }
}

/// The same native traversal can retain a bounded positive prefix; native read failures still abort it.
pub async fn observe_blocking<R: QueryRead, D: DatabaseOid + ?Sized>(
    reader: &mut R,
    frame: &mut ActivityFrame,
    options: BlockingReadOptions<'_, D>,
) -> Result<BlockingClosureStatus> {
    let mut closure = Closure::new(frame, &options)?;
    let mut status = BlockingClosureStatus::Observed;
    for _ in 0..MAX_BLOCKING_DEPTH {
        if closure.pending.is_empty() {
            break;
        }
        if closure.pending.len() + closure.visited.len() > MAX_BLOCKING_LOOKUPS as usize {
            status = BlockingClosureStatus::LookupLimit;
            break;
        }
        let targets = selectors(frame, &closure.pending)?;
        let expected =
            closure.pending.iter().map(|index| pid(&frame.records[*index].row)).collect::<Result<BTreeSet<_>>>()?;
        for index in &closure.pending {
            if let Some(facts) = frame.records[*index].facts.as_mut() {
                facts.blocking_status = ActivityBlockingStatus::Unknown;
            }
        }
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
        )?;
        let owners = edges.values().flatten().copied().filter(|id| *id != 0).collect::<BTreeSet<_>>();
        closure.looked_up.extend(&owners);
        if closure.looked_up.len() > MAX_BLOCKING_LOOKUPS as usize {
            closure.attach(frame, edges, BTreeMap::new(), options.max_snapshot_rows)?;
            status = BlockingClosureStatus::LookupLimit;
            break;
        }
        let remaining = options.max_snapshot_rows.saturating_sub(frame.records.len());
        let mut newly_selected = 0usize;
        let selected = owners
            .iter()
            .copied()
            .filter(|owner| {
                if closure.by_pid.contains_key(owner) {
                    return true;
                }
                if newly_selected >= remaining {
                    return false;
                }
                newly_selected += 1;
                true
            })
            .collect::<BTreeSet<_>>();
        let contexts = owner_context(reader, frame, &targets, &edges, &selected, &options).await?;
        if closure.attach(frame, edges, contexts, options.max_snapshot_rows)? || selected.len() != owners.len() {
            status = BlockingClosureStatus::ParticipantLimit;
            break;
        }
    }
    if !closure.pending.is_empty() && status == BlockingClosureStatus::Observed {
        status = BlockingClosureStatus::DepthLimit;
    }
    culprit_protocol::activity::ActivityIndex::new(&frame.observations())?;
    if status == BlockingClosureStatus::Observed && !closure.visited.is_empty() && options.version >= MIN_LOCK_VERSION {
        match options.lock_projection {
            LockProjection::FocusedRelations => {
                if relation_locks::read(reader, frame, &closure.by_pid, &closure.visited).await? {
                    status = BlockingClosureStatus::LockEvidenceLimit;
                }
            }
            LockProjection::Labels => lock_resources(reader, frame, &closure.by_pid, &closure.visited).await?,
        }
    }
    Ok(status)
}

fn pid(row: &Row) -> Result<u32> {
    text(row, "pid")?.parse().map_err(|_| invalid())
}
fn selectors(frame: &ActivityFrame, indices: &BTreeSet<usize>) -> Result<Vec<String>> {
    let rows = indices.iter().map(|index| selector(&frame.records[*index])).collect::<Result<Vec<_>>>()?;
    Ok(crate::family::activity::target_params(&rows))
}
fn decode_edges(rows: Vec<Row>, expected: &BTreeSet<u32>) -> Result<Edges> {
    let mut edges = BTreeMap::new();
    for row in rows {
        let waiter = pid(&row)?;
        let owners: Vec<u32> = serde_json::from_str(&text(&row, "owners")?).map_err(|_| invalid())?;
        if owners.len() > MAX_BLOCKING_LOOKUPS as usize {
            return Err(CollectionStop::RowLimit.error());
        }
        if !expected.contains(&waiter) || edges.insert(waiter, owners.into_iter().collect()).is_some() {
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
    let mut result = BTreeMap::new();
    for record in observed.records {
        let id = pid(&record.row)?;
        let waiters: Vec<u32> = serde_json::from_str(&text(&record.row, "blocking_waiters")?).map_err(|_| invalid())?;
        if !owners.contains(&id)
            || waiters.is_empty()
            || waiters.len() > MAX_BLOCKING_LOOKUPS as usize
            || waiters.iter().any(|waiter| !edges.get(waiter).is_some_and(|owners| owners.contains(&id)))
            || result.insert(id, OwnerContext { record, waiters: waiters.into_iter().collect() }).is_some()
        {
            return Err(invalid());
        }
    }
    Ok(result)
}

async fn lock_resources<R: QueryRead>(
    reader: &mut R,
    frame: &mut ActivityFrame,
    by_pid: &BTreeMap<u32, usize>,
    visited: &BTreeSet<usize>,
) -> Result<()> {
    let lock_targets = selectors(frame, visited)?;
    let sql = crate::backend_activity::blocking_lock_resources_sql();
    for row in reader
        .query_array_rows(&sql, culprit_protocol::text_query::ArrayParameter::Text(lock_targets), visited.len())
        .await?
    {
        let pid = pid(&row)?;
        let index = *by_pid.get(&pid).filter(|index| visited.contains(index)).ok_or_else(invalid)?;
        let resource = culprit_protocol::activity::LockWait {
            session: pid.to_string(),
            mode: row.text("mode"),
            resource: row.text("locktype"),
            object: row.text("object"),
            index: row.text("index_name"),
            native: None,
        };
        if let Some(wait) = frame.records[index].facts.as_mut().and_then(|facts| facts.wait.as_mut()) {
            wait.elapsed_ms = optional_counter(&row, "elapsed_ms")?;
            wait.resources.get_or_insert_with(Vec::new).push(resource.clone());
        }
        frame.locks.push(resource);
    }
    Ok(())
}
