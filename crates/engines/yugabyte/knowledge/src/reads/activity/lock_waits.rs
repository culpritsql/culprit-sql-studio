//! Who waits for whom in the whole cluster, as YugabyteDB's lock view and its session history say it.
//!
//! `yb_lock_status` reads the locks of every node. It names transactions and never their sessions. A statement that changes
//! a single row can run without a transaction, and then it has no name there at all. That its session waits is only in the
//! [session history](https://docs.yugabyte.com/stable/launch-and-manage/monitor-and-alert/active-session-history-monitor/)
//! of the node that leads this part of the table: `ConflictResolution_WaitOnConflictingTxns` is "a read/write RPC is waiting
//! for conflicting transactions to complete".
//!
//! Medians on YugabyteDB 2026.1.2 with one node and up to 140 sessions, and the slowest of 15, in milliseconds:
//!
//! | open transactions, statements that wait | the lock view | the history | the poll next to it |
//! |---|---|---|---|
//! | 0, 0 | 3.4, 4.4 | 0.1, 0.3 | 2.7, 3.3 |
//! | 14 with up to 3,000 rows each, 6 | 26, 59 | 0.2, 0.5 | 16, 32 |
//! | 74, 6 | 22, 27 | 0.3, 0.6 | 44, 98 |
//! | 74, 66 | 28, 33 | 1.4, 147 | 79, 110 |
use crate::{activity::node_id, family::iso_micros, own_node::OwnNode};
use culprit_model::{Counter, Result, time::canonical_time};
use culprit_protocol::{
    CollectionStop,
    text_query::{ArrayParameter, QueryRead, Row},
};
use std::collections::BTreeSet;

/// So many of the node's own transactions at most are asked for by name, so that no limit of the view hides them.
pub(super) const MAX_ASKED: usize = 12;
/// The view leaves transactions out from here on. Its own limit is 16, and it counts a statement without a transaction as
/// one too.
const MAX_TRANSACTIONS: usize = 200;
/// Its own limit is 200. One node with 140 sessions and 12 transactions of 3,000 rows answered in 28 to 73 ms then, and in
/// 14 to 56 ms with this one.
const MAX_LOCKS_IN_A_TABLET: usize = 64;
/// The view leaves out what is younger than a second, unless this says otherwise.
const SETTINGS: [(&str, usize); 3] = [
    ("yb_locks_min_txn_age", 0),
    ("yb_locks_max_transactions", MAX_TRANSACTIONS),
    ("yb_locks_txn_locks_per_tablet", MAX_LOCKS_IN_A_TABLET),
];
const MAX_WAITS: usize = 256;
/// The history has no more than 500 samples of each second.
const MAX_SAMPLES: usize = 500;
/// The history names a tablet by so many of its first characters.
const TABLET: usize = 15;
/// The kind of a lock that the application takes by a number of its own.
const ADVISORY: &str = "advisory";

/// One transaction, or statements without one, that wait for the same transaction in the same part of an object.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Wait {
    /// `None` for statements that change a single row and run without a transaction.
    pub waiter: Option<String>,
    pub blocker: String,
    /// The node that the session of the blocker is connected to.
    pub blocker_node: Option<String>,
    pub tablet: String,
    pub statements: u32,
    pub longest_ms: Counter,
    pub shortest_ms: Counter,
    /// The lock is one that the application took by a number.
    pub is_advisory: bool,
    pub object: Option<String>,
    pub index: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct LockWaits {
    pub at: String,
    pub waits: Vec<Wait>,
    /// The view had room for everybody, and every wait in it can be true.
    pub is_complete: bool,
    /// These hold so many locks in one tablet that the view can leave out that they wait there.
    pub too_many_locks: BTreeSet<String>,
}

impl LockWaits {
    pub fn has_waits_for(&self, transaction: &str) -> bool {
        self.waits.iter().any(|wait| wait.blocker == transaction)
    }

    /// Together with a view from a moment before. Each of the two can miss those that the other one has.
    pub fn and_earlier(mut self, earlier: Self) -> Self {
        let missing: Vec<_> = earlier.waits.into_iter().filter(|wait| !self.has_waits_for(&wait.blocker)).collect();
        self.waits.extend(missing);
        self.is_complete &= earlier.is_complete;
        self.too_many_locks.extend(earlier.too_many_locks);
        self
    }
}

/// A session of this node that waited for a transaction when the history looked at it.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Sample {
    pub pid: String,
    pub tablet: String,
    pub at: String,
}

/// A session can raise the limits of the view for one statement without any right. A server that doesn't know one of the
/// settings gives no row for it, and then nobody knows what the view left out.
pub(super) fn lock_waits_sql() -> String {
    let settings = SETTINGS.map(|(name, value)| format!("('{name}','{value}')")).join(",");
    format!(
        "WITH asked AS MATERIALIZED (SELECT pg_catalog.count(pg_catalog.set_config(s.name,w.setting,true)) AS settings
            FROM (VALUES {settings}) w(name,setting) JOIN pg_catalog.pg_settings s ON s.name=w.name),
         own AS MATERIALIZED (SELECT l.* FROM asked CROSS JOIN pg_catalog.unnest($1::text[]::uuid[]) t(id)
            CROSS JOIN LATERAL pg_catalog.yb_lock_status(NULL::oid,CASE WHEN asked.settings>=0 THEN t.id END) l),
         whole AS MATERIALIZED (SELECT l.* FROM asked CROSS JOIN LATERAL pg_catalog.yb_lock_status(NULL::oid,
            CASE WHEN asked.settings<0 THEN '00000000-0000-0000-0000-000000000000'::uuid END) l),
         locks AS MATERIALIZED (SELECT * FROM own UNION ALL SELECT w.* FROM whole w
            WHERE w.transaction_id IS NULL OR NOT EXISTS (SELECT 1 FROM own o WHERE o.transaction_id=w.transaction_id)),
         seen AS MATERIALIZED (SELECT pg_catalog.count(DISTINCT transaction_id)+pg_catalog.count(*) FILTER (
               WHERE transaction_id IS NULL AND NOT granted AND locktype IN ('relation','{ADVISORY}')) AS transactions,
            pg_catalog.clock_timestamp() AS now FROM whole),
         large AS (SELECT DISTINCT transaction_id AS id FROM locks WHERE transaction_id IS NOT NULL
            GROUP BY transaction_id,tablet_id HAVING pg_catalog.count(*)>={MAX_LOCKS_IN_A_TABLET}),
         waits AS MATERIALIZED (SELECT l.transaction_id AS waiter,pg_catalog.left(l.tablet_id,{TABLET}) AS tablet,
               b.id AS blocker,l.locktype,l.relation,pg_catalog.count(*) AS statements,
               pg_catalog.min(l.waitstart) AS first,pg_catalog.max(l.waitstart) AS last
            FROM locks l CROSS JOIN LATERAL pg_catalog.unnest(l.blocked_by) b(id)
            WHERE NOT l.granted AND l.locktype IN ('relation','{ADVISORY}')
               AND l.database=(SELECT d.oid FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database())
            GROUP BY 1,2,3,4,5),
         objects AS MATERIALIZED (SELECT r.relation,(SELECT i.indrelid FROM pg_catalog.pg_index i WHERE i.indexrelid=r.relation) AS parent
            FROM (SELECT DISTINCT relation FROM waits WHERE relation IS NOT NULL) r),
         names AS MATERIALIZED (SELECT o.relation,
               (SELECT n.nspname||'.'||c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n
                  ON n.oid=c.relnamespace WHERE c.oid=COALESCE(o.parent,o.relation)) AS object,
               CASE WHEN o.parent IS NOT NULL THEN
                  (SELECT c.relname FROM pg_catalog.pg_class c WHERE c.oid=o.relation) END AS index
            FROM objects o)
         SELECT {at} AS observed_at,asked.settings::text AS settings,seen.transactions::text AS transactions,
            (SELECT pg_catalog.string_agg(id::text,',') FROM large) AS too_many_locks,
            w.waiter::text AS waiter,w.tablet,w.blocker::text AS blocker,w.locktype AS kind,
            CASE WHEN w.waiter IS NULL THEN w.statements ELSE 1 END::text AS statements,
            {longest} AS longest_ms,{shortest} AS shortest_ms,n.object,n.index,
            (SELECT pg_catalog.min(g.node::text) FROM locks g WHERE g.granted AND g.transaction_id=w.blocker) AS blocker_node
         FROM asked CROSS JOIN seen LEFT JOIN waits w ON true LEFT JOIN names n ON n.relation=w.relation
         ORDER BY w.waiter NULLS LAST,w.statements DESC,w.first LIMIT {}",
        MAX_WAITS + 1,
        at = iso_micros("seen.now"),
        longest = elapsed("w.first"),
        shortest = elapsed("w.last"),
    )
}

/// Another node wrote the start of the wait, and its clock can be ahead.
fn elapsed(since: &str) -> String {
    format!("GREATEST(floor(extract(epoch FROM seen.now-{since})*1000),0)::bigint::text")
}

pub(super) fn samples_sql(node: OwnNode) -> String {
    format!(
        "SELECT DISTINCT ON (h.pid) h.pid::text AS pid,h.wait_event_aux AS tablet,{} AS sampled_at
         FROM pg_catalog.yb_active_session_history h
         WHERE h.sample_time>=pg_catalog.clock_timestamp()-interval '2 seconds'
            AND h.wait_event='ConflictResolution_WaitOnConflictingTxns'
            AND h.top_level_node_id={}
         ORDER BY h.pid,h.sample_time DESC LIMIT {}",
        iso_micros("h.sample_time"),
        node.uuid(),
        MAX_SAMPLES + 1
    )
}

/// `own` are transactions of this node.
pub(super) async fn read_lock_waits<R: QueryRead>(reader: &mut R, own: Vec<String>) -> Result<LockWaits> {
    let rows = reader.query_array_rows(&lock_waits_sql(), ArrayParameter::Text(own), MAX_WAITS + 1).await?;
    let first = rows.first().ok_or_else(invalid)?;
    let has_room = rows.len() <= MAX_WAITS
        && number::<usize>(first, "settings")? == SETTINGS.len()
        && number::<usize>(first, "transactions")? < MAX_TRANSACTIONS;
    let large = first.text("too_many_locks").unwrap_or_default();
    let too_many_locks = large.split(',').filter(|id| !id.is_empty()).map(uuid).collect::<Result<_>>()?;
    let (mut waits, mut wrong) = (Vec::with_capacity(rows.len()), None);
    for row in rows.iter().filter(|row| row.text("blocker").is_some()) {
        match Wait::decode(row) {
            Ok(wait) => waits.push(wait),
            Err(error) => wrong = Some(error),
        }
    }
    let is_complete = has_room && wrong.is_none();
    if let Some(error) = wrong.filter(|_| waits.is_empty()) {
        return Err(error);
    }
    Ok(LockWaits { at: canonical_time(&text(first, "observed_at")?)?, waits, is_complete, too_many_locks })
}

/// `None` if there were more than the read takes.
pub(super) async fn read_samples<R: QueryRead>(reader: &mut R, node: OwnNode) -> Result<Option<Vec<Sample>>> {
    let rows = reader.query(&samples_sql(node), MAX_SAMPLES + 1).await?;
    let samples = rows.iter().map(Sample::decode).collect::<Result<Vec<_>>>()?;
    Ok(Some(samples).filter(|samples| samples.len() <= MAX_SAMPLES))
}

impl Wait {
    fn decode(row: &Row) -> Result<Self> {
        let optional = |name: &str| row.text(name).filter(|value| !value.is_empty());
        Ok(Self {
            waiter: row.text("waiter").as_deref().map(uuid).transpose()?,
            blocker: uuid(&text(row, "blocker")?)?,
            blocker_node: optional("blocker_node").as_deref().map(uuid).transpose()?,
            tablet: text(row, "tablet")?,
            statements: number(row, "statements")?,
            longest_ms: Counter::new(number(row, "longest_ms")?),
            shortest_ms: Counter::new(number(row, "shortest_ms")?),
            is_advisory: text(row, "kind")? == ADVISORY,
            object: optional("object"),
            index: optional("index"),
        })
    }
}

impl Sample {
    fn decode(row: &Row) -> Result<Self> {
        Ok(Self {
            pid: number::<u32>(row, "pid")?.to_string(),
            tablet: text(row, "tablet")?,
            at: canonical_time(&text(row, "sampled_at")?)?,
        })
    }
}

/// Transactions and nodes are written alike.
fn uuid(value: &str) -> Result<String> {
    node_id(value).ok_or_else(invalid)
}

fn text(row: &Row, name: &str) -> Result<String> {
    row.value(name).flatten().map(str::to_owned).ok_or_else(invalid)
}

fn number<T: std::str::FromStr>(row: &Row, name: &str) -> Result<T> {
    text(row, name)?.parse().map_err(|_| invalid())
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
