//! Which prepared transaction has the lock that somebody waits for. No session works in a transaction that was prepared
//! for a two-phase commit, so `pg_blocking_pids` says 0 for every one of them.
use crate::{
    family::{
        activity::{BOUND_TARGETS_CTE, detail_target, target_params},
        activity_point::BackendSample,
    },
    row_helpers::text,
    secondary_recovery::PostgresRelationLockMode,
};
use culprit_model::{
    Result,
    derived_diagnosis::{DerivedUnseen, PreparedTransaction},
};
use culprit_postgres_portable::PROFILE;
use culprit_protocol::{
    ActivityWaitOwner, MAX_BLOCKING_LOOKUPS, TransactionWaitOwner,
    activity::ActivityPoint,
    text_query::{ArrayParameter, QueryRead, Row},
};
use std::collections::BTreeMap;

type Point<L> = ActivityPoint<BackendSample, L>;

/// Behind more locks of prepared transactions than this, nobody finds out which one it is.
const MAX_LOCKS: usize = 512;

/// The number that the server gives every one of them.
pub(crate) const ANY: &str = "0";

/// A prepared transaction, as `pg_blocking_pids` names it.
pub(crate) fn any() -> ActivityWaitOwner {
    prepared(ANY.into())
}

fn prepared(native_id: String) -> ActivityWaitOwner {
    ActivityWaitOwner::Transaction { native_id, owner: TransactionWaitOwner::Prepared }
}

/// The locks of prepared transactions on exactly what the sessions in `$1` wait for.
///
/// `pg_locks` has no session for such a lock, only the number of the transaction within the session that prepared it. Two
/// sessions can have used the same one. Each transaction also has a lock on its own ID, and `pg_prepared_xacts` has the
/// name to that ID.
pub(crate) fn holders_sql() -> String {
    let what = |lock: &str| {
        let columns =
            ["database", "relation", "page", "tuple", "virtualxid", "transactionid", "classid", "objid", "objsubid"];
        columns.map(|column| format!("{lock}.{column}")).join(",")
    };
    format!(
        "WITH {BOUND_TARGETS_CTE},
locks AS MATERIALIZED (SELECT l.* FROM pg_catalog.pg_locks l WHERE l.pid IS NULL OR NOT l.granted),
waits AS MATERIALIZED (SELECT l.* FROM targets t JOIN pg_catalog.pg_stat_activity a ON a.pid=t.pid AND a.backend_start=t.backend_start AND a.query_start IS NOT DISTINCT FROM t.query_start
 JOIN locks l ON l.pid=a.pid AND NOT l.granted),
named AS MATERIALIZED (SELECT l.virtualtransaction,p.transaction,p.gid FROM locks l JOIN pg_catalog.pg_prepared_xacts p ON p.transaction=l.transactionid
 WHERE l.pid IS NULL AND l.granted AND l.locktype='transactionid')
SELECT w.pid::text AS pid,w.mode AS wanted,w.transactionid::text AS waited,h.mode AS granted,h.virtualtransaction AS number,n.transaction::text AS xid,n.gid
FROM waits w JOIN locks h ON h.pid IS NULL AND h.granted AND h.locktype=w.locktype AND ROW({}) IS NOT DISTINCT FROM ROW({})
LEFT JOIN named n ON n.virtualtransaction=h.virtualtransaction
ORDER BY w.pid,n.transaction::text LIMIT {}",
        what("h"),
        what("w"),
        MAX_LOCKS + 1
    )
}

/// Those who wait for a prepared transaction that nobody has named yet.
pub(crate) fn behind_unnamed<'r, L>(rows: impl Iterator<Item = &'r mut Point<L>>) -> Vec<&'r mut Point<L>> {
    let is_any = |row: &Point<L>| row.wait.iter().flat_map(|wait| &wait.owners).any(|owner| *owner == any());
    rows.filter(|row| is_any(row)).collect()
}

/// Everybody who asks for blockers gets the names from here, and asks only if somebody is `behind_unnamed`. The answer only
/// adds to what is known: without it, they still wait for a prepared transaction.
pub(crate) async fn name<R: QueryRead, L>(reader: &mut R, mut waiting: Vec<&mut Point<L>>) -> Result<()> {
    if waiting.is_empty() {
        return Ok(());
    }
    let request = |row: &Point<L>| row.key.request.as_ref().map(|request| request.generation.clone());
    let targets =
        waiting.iter().map(|row| detail_target(&row.key, request(row).as_deref())).collect::<Result<Vec<_>>>()?;
    let parameters = ArrayParameter::Text(target_params(&targets));
    let rows = reader.query_array_rows(&holders_sql(), parameters, MAX_LOCKS + 1).await?;
    let mut held = BTreeMap::<String, Vec<Held>>::new();
    for row in rows.iter().take(MAX_LOCKS) {
        held.entry(text(row, "pid")?).or_default().push(Held::decode(row)?);
    }
    for row in &mut waiting {
        let in_front = in_front(held.get(&row.key.session.id).map_or(&[], Vec::as_slice));
        apply(row, in_front, rows.len() > MAX_LOCKS);
    }
    Ok(())
}

/// The question failed, and nobody can say it anywhere else.
pub(crate) fn not_told<L>(waiting: Vec<&mut Point<L>>) {
    for row in waiting {
        let unseen = DerivedUnseen::Prepared(PreparedTransaction::NotTold);
        row.session_context.unseen_owners.insert(ANY.into(), unseen);
    }
}

/// One lock of a prepared transaction on what a session waits for.
struct Held {
    /// `None` if this release has a mode that nobody knows here.
    conflicts: Option<bool>,
    /// The transaction for whose end the session waits, if it waits for a row.
    waited: Option<String>,
    number: String,
    /// The ID and the name of a transaction with this number. `None` if it ended while the server looked.
    named: Option<(String, String)>,
}

impl Held {
    fn decode(row: &Row) -> Result<Self> {
        let mode = |name| text(row, name).map(|raw| PostgresRelationLockMode::from_native(&raw));
        Ok(Self {
            conflicts: mode("wanted")?.conflicts_with(&mode("granted")?),
            waited: row.text("waited"),
            number: text(row, "number")?,
            named: row.text("xid").zip(row.text("gid")),
        })
    }
}

/// The transactions in front of one session.
#[derive(Default)]
struct InFront {
    named: BTreeMap<String, String>,
    /// One more is there, and several fit.
    is_unclear: bool,
}

fn in_front(held: &[Held]) -> InFront {
    let mut fitting = BTreeMap::<&str, BTreeMap<&str, &str>>::new();
    let mut in_front = InFront::default();
    for lock in held {
        match lock.conflicts {
            Some(true) => {}
            Some(false) => continue,
            None => in_front.is_unclear = true,
        }
        let named = lock.named.as_ref().map(|(id, name)| (id.as_str(), name.as_str()));
        fitting.entry(&lock.number).or_default().extend(named);
    }
    let waited = held.iter().find_map(|lock| lock.waited.as_deref());
    for mut named in fitting.into_values() {
        // The ID that the session waits for tells two of them apart, except for a change after a savepoint. That one has
        // an ID of its own.
        if waited.is_some_and(|waited| named.contains_key(waited)) {
            named.retain(|id, _| Some(*id) == waited);
        }
        match named.len() {
            0 => {}
            1 => in_front.named.extend(named.into_iter().map(|(id, name)| (id.to_owned(), name.to_owned()))),
            _ => in_front.is_unclear = true,
        }
    }
    in_front
}

fn apply<L>(row: &mut Point<L>, InFront { named, is_unclear }: InFront, is_cut: bool) {
    let Some(wait) = &mut row.wait else { return };
    let Some(at) = wait.owners.iter().position(|owner| *owner == any()) else { return };
    let has_room = wait.owners.len() + named.len() <= MAX_BLOCKING_LOOKUPS as usize;
    let is_unclear = is_unclear || is_cut || !has_room;
    let unseen = &mut row.session_context.unseen_owners;
    let mut owners = Vec::new();
    if is_unclear || named.is_empty() {
        let known = if is_unclear { PreparedTransaction::OneOfSeveral } else { PreparedTransaction::Ended };
        unseen.insert(ANY.into(), DerivedUnseen::Prepared(known));
        owners.push(any());
    }
    for (id, name) in named.into_iter().filter(|_| has_room) {
        // A number alone would look like one of a session.
        let id = format!("xid {id}");
        let known = match PROFILE.grammar().text_literal(&name) {
            Some(name) => PreparedTransaction::named(name, ["COMMIT PREPARED", "ROLLBACK PREPARED"]),
            None => PreparedTransaction::NotTold,
        };
        unseen.insert(id.clone(), DerivedUnseen::Prepared(known));
        owners.push(prepared(id));
    }
    wait.owners.splice(at..=at, owners);
}

/// A live view has one line for a blocker, so there the name stands beside the number. Returns why one has none.
pub(crate) fn put_names_into_ids<L>(row: &mut Point<L>) -> Option<PreparedTransaction> {
    let mut unnamed = None;
    for owner in row.wait.iter_mut().flat_map(|wait| &mut wait.owners) {
        let ActivityWaitOwner::Transaction { native_id, owner: TransactionWaitOwner::Prepared } = owner else {
            continue;
        };
        match row.session_context.unseen_owners.get(native_id) {
            Some(DerivedUnseen::Prepared(PreparedTransaction::Named { name, .. })) => {
                *native_id = format!("{native_id} ({name})");
            }
            Some(DerivedUnseen::Prepared(why)) => unnamed = Some(why.clone()),
            _ => {}
        }
    }
    unnamed
}

#[cfg(test)]
mod tests;
