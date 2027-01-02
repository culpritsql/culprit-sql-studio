//! Who waits for whom among the sessions that the server hides from this login.
//!
//! Without `pg_read_all_stats` a login learns of the sessions of others only whose they are. But `pg_locks` and
//! `pg_blocking_pids` hide nothing, so a chain is there with the names of everybody in it.
//! https://www.postgresql.org/docs/current/monitoring-stats.html#MONITORING-STATS-VIEWS
use super::native::activity::{ActivityFrame, lock_wait, project};
use crate::{
    backend_activity::{ActivityRecord, LOCK_OBJECT, LOCK_OBJECT_JOINS, LOCK_WAITED_MS},
    family::{
        activity::{LOCK_TABLE_SIZE, MAX_POSSIBLE_LOCKS, optional_counter},
        session::{IS_HIDDEN, own_name, unseen_sessions},
    },
    prepared_transactions::{self, ANY},
    relation_locks::PostgresLockPoint,
};
use culprit_model::{Profile, Result, i18n::ReportText, plan::PayloadUnavailable};
use culprit_protocol::{
    CollectionStop, MAX_BLOCKING_LOOKUPS, Session,
    activity::{ActivityWaitOwner, LockWait},
    text_query::{ArrayParameter, QueryRead, Row},
};
use std::collections::BTreeSet;

/// Room for those who wait and for those whom they wait for.
const MOST_SESSIONS: usize = 4 * MAX_BLOCKING_LOOKUPS as usize;

#[derive(Default)]
pub(super) struct Unseen {
    pub sessions: Vec<Session>,
    pub locks: Vec<LockWait<PostgresLockPoint>>,
    /// So many of them wait. `sessions` can have fewer.
    pub waiting: usize,
}

/// What a view without the hidden sessions of this database has to say, if there are any. A login that is the only one
/// there sees everybody without any right.
pub(super) async fn told(reader: &mut impl QueryRead, profile: &Profile) -> Result<Option<ReportText>> {
    let sql = format!(
        "SELECT count(*)::text AS hidden FROM pg_catalog.pg_stat_activity WHERE datname=pg_catalog.current_database() AND {IS_HIDDEN}"
    );
    let rows = reader.query(&sql, 1).await?;
    let hidden = rows.first().map(|row| optional_counter(row, "hidden")).transpose()?.flatten();
    match hidden.ok_or_else(|| CollectionStop::InvalidPage.error())?.get() {
        0 => Ok(None),
        hidden => Ok(Some(unseen_sessions(&own_name(reader, profile).await?, hidden))),
    }
}

/// The longest wait for each lock comes first. `$1` has those that a visible session waits for.
fn sql() -> String {
    format!(
        "WITH stamp AS (SELECT pg_catalog.clock_timestamp() AS at),
        waits AS MATERIALIZED (SELECT * FROM pg_catalog.pg_locks WHERE NOT granted AND pid IS NOT NULL AND {LOCK_TABLE_SIZE}<={MAX_POSSIBLE_LOCKS}),
        hidden AS MATERIALIZED (SELECT w.*,pg_catalog.pg_blocking_pids(w.pid) AS owners FROM (
            SELECT l.pid,l.waitstart,l.mode,l.locktype,l.relation,l.database,count(*) OVER () AS waiting,
                row_number() OVER (PARTITION BY pg_catalog.concat_ws(':',l.locktype,l.database,l.relation,l.page,l.tuple,l.virtualxid,l.transactionid,l.classid,l.objid,l.objsubid)
                    ORDER BY l.waitstart NULLS LAST,l.pid) AS place
            FROM waits l JOIN pg_catalog.pg_stat_activity a ON a.pid=l.pid
            WHERE a.backend_start IS NULL AND a.datid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())
            ORDER BY place,l.waitstart NULLS LAST,l.pid LIMIT {MAX_BLOCKING_LOOKUPS}) w),
        named AS (SELECT pid FROM hidden UNION SELECT unnest(owners) FROM hidden UNION SELECT unnest(CAST(CAST($1 AS text[]) AS int4[])))
        SELECT a.pid::text AS pid,a.datname AS database,a.usename AS username,a.application_name,a.state,
        CASE WHEN w.pid IS NOT NULL THEN 'Lock' END AS wait_event_type,
        pg_catalog.array_to_json(w.owners)::text AS owners,w.waiting::text AS waiting,{LOCK_WAITED_MS} AS elapsed_ms,
        w.mode,w.locktype,{LOCK_OBJECT}
        FROM named JOIN pg_catalog.pg_stat_activity a ON a.pid=named.pid LEFT JOIN hidden w ON w.pid=a.pid CROSS JOIN stamp
        {LOCK_OBJECT_JOINS}
        ORDER BY w.pid IS NULL,a.pid LIMIT {MOST_SESSIONS}"
    )
}

/// Adds whom they wait for to `owners`, and takes out those who have a name now.
pub(super) async fn read(
    reader: &mut impl QueryRead,
    shown: &ActivityFrame,
    owners: &mut Vec<ActivityWaitOwner>,
) -> Result<Unseen> {
    let mut unseen = Unseen::default();
    let waited_for = owners.iter().filter_map(|owner| match owner {
        ActivityWaitOwner::Session { id, .. } => Some(id.clone()),
        ActivityWaitOwner::Transaction { .. } | ActivityWaitOwner::Unknown { .. } => None,
    });
    let waited_for = ArrayParameter::Text(waited_for.collect());
    for row in reader.query_array_rows(&sql(), waited_for, MOST_SESSIONS).await? {
        unseen.add(row)?;
    }
    let shown: BTreeSet<_> = shown.records.iter().filter_map(|record| record.row.text("pid")).collect();
    unseen.sessions.retain(|session| !shown.contains(&session.id));
    let has_a_name = |id: &str| unseen.sessions.iter().any(|session| session.id == id);
    owners.retain(|owner| !matches!(owner, ActivityWaitOwner::Session { id, .. } if has_a_name(id)));
    let prepared = prepared_transactions::any();
    if !owners.contains(&prepared) && unseen.sessions.iter().any(|session| session.blocked_by.as_deref() == Some(ANY)) {
        owners.push(prepared);
    }
    Ok(unseen)
}

impl Unseen {
    fn add(&mut self, row: Row) -> Result<()> {
        let record = ActivityRecord { facts: None, row, sql: Err(PayloadUnavailable::Restricted) };
        let mut session = project(&record);
        if let Some(owners) = record.native_text("owners") {
            let owners: Vec<u32> = serde_json::from_str(&owners).map_err(|_| CollectionStop::InvalidPage.error())?;
            // A session that waits for a prepared transaction too has one that somebody can look at.
            session.blocked_by = owners.iter().max().map(u32::to_string);
            session.wait_ms = optional_counter(&record.row, "elapsed_ms")?.map(|waited| waited.get() as f64);
            self.waiting = optional_counter(&record.row, "waiting")?.map_or(0, |all| all.get() as usize);
            self.locks.push(lock_wait(&record.row, session.id.clone()));
        }
        self.sessions.push(session);
        Ok(())
    }
}
