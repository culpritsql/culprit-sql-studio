//! Describe the engine's lock recording settings and declared live/selected lock wait queries.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use culprit_check_kit::lock_advice::LockHolder;
use culprit_model::{
    NativeIdentity, Profile, Result, ServerInfo,
    catalog::Setting,
    format,
    i18n::{Message, MessageValue},
    message, t,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::MAX_BLOCKING_PARTICIPANTS;

use crate::{
    invalid,
    metadata_locks::conflicts::{Effect, Listed, QUEUED},
    reads::{Flavor, NativeEvidenceRow, row_enabled, row_integer, row_text},
};

pub const LATEST_INNODB_STATUS_SQL: &str = "SHOW ENGINE INNODB STATUS";
pub use crate::reads::session::VERSION_SQL;

pub const METADATA_INSTRUMENT: &str = "wait/lock/metadata/sql/mdl (performance_schema.setup_instruments)";
pub const METADATA_INSTRUMENT_SQL: &str =
    "SELECT ENABLED AS enabled FROM performance_schema.setup_instruments WHERE NAME='wait/lock/metadata/sql/mdl'";

/// MySQL 8.0+: performance_schema's lock views. Lock IDs are opaque and engine-scoped;
/// never parse their internal format or collect LOCK_DATA's key contents for resource identity.
pub const LOCK_WAITS_SQL: &str =
    "SELECT t.PROCESSLIST_ID AS session, b.PROCESSLIST_ID AS blocking, rl.LOCK_MODE AS mode,
       rl.LOCK_TYPE AS resource, CONCAT(rl.OBJECT_SCHEMA, '.', rl.OBJECT_NAME) AS object, rl.INDEX_NAME AS index_name,
       rl.ENGINE_LOCK_ID AS native_lock_id, rl.ENGINE AS native_engine
  FROM performance_schema.data_lock_waits w
  JOIN performance_schema.data_locks rl ON rl.ENGINE_LOCK_ID = w.REQUESTING_ENGINE_LOCK_ID AND rl.ENGINE = w.ENGINE
  JOIN performance_schema.threads t ON t.THREAD_ID = w.REQUESTING_THREAD_ID
  JOIN performance_schema.threads b ON b.THREAD_ID = w.BLOCKING_THREAD_ID";

/// MariaDB (and MySQL 5.7): InnoDB's own lock views in information_schema, which need PROCESS. The list of open
/// transactions is read once for each of its two joins: 5 to 7 ms with 3,000 of them, instead of 50.
pub const INNODB_LOCK_WAITS_SQL: &str = "SELECT r.trx_mysql_thread_id AS session, b.trx_mysql_thread_id AS blocking,
       l.lock_mode AS mode, l.lock_type AS resource, REPLACE(l.lock_table, '`', '') AS object, l.lock_index AS index_name,
       w.requested_lock_id AS native_lock_id, 'INNODB' AS native_engine
  FROM information_schema.INNODB_LOCK_WAITS w
  JOIN (SELECT trx_mysql_thread_id, trx_id, trx_requested_lock_id FROM information_schema.INNODB_TRX LIMIT 100000) r
    ON r.trx_requested_lock_id = w.requested_lock_id
  JOIN (SELECT trx_mysql_thread_id, trx_id FROM information_schema.INNODB_TRX LIMIT 100000) b
    ON b.trx_id = w.blocking_trx_id AND w.blocking_trx_id <> 0
  LEFT JOIN information_schema.INNODB_LOCKS l ON l.lock_id = w.requested_lock_id";

/// Every session with its number.
const SESSIONS: &str = "(SELECT THREAD_ID,PROCESSLIST_ID,PROCESSLIST_COMMAND FROM performance_schema.threads WHERE PROCESSLIST_ID>0 LIMIT 100000)";

/// Every lock on a table and every request for one.
const TABLE_LOCKS: &str = "(SELECT OBJECT_SCHEMA,OBJECT_NAME,OWNER_THREAD_ID,LOCK_TYPE,LOCK_STATUS FROM performance_schema.metadata_locks WHERE OBJECT_TYPE='TABLE' LIMIT 1000000)";

/// The type of the lock or request `b` of the session `bt`, and what has to be joined for it.
///
/// `LOCK TABLES … READ` has no name on MariaDB while it waits. Once it has its lock, MariaDB lists it as SHARED_READ, like
/// the one of any `SELECT`, and MySQL 5.7 does so for `READ LOCAL`. Only such a lock on the data outlives the statement
/// that opened the table. If the statement isn't known, nobody can tell.
fn listed_type(listed: Listed) -> (&'static str, &'static str) {
    match listed {
        Listed::Now => ("b.LOCK_TYPE", ""),
        Listed::AtFirst => (
            "CASE WHEN b.LOCK_TYPE='' THEN 'SHARED_READ_ONLY' WHEN b.LOCK_TYPE<>'SHARED_READ' OR r.thread IS NULL THEN b.LOCK_TYPE WHEN bt.PROCESSLIST_COMMAND='Sleep' OR s.END_EVENT_ID IS NOT NULL OR r.opened<=s.EVENT_ID THEN 'SHARED_READ_ONLY' WHEN s.THREAD_ID IS NULL THEN 'UNKNOWN' ELSE b.LOCK_TYPE END",
            "
 LEFT JOIN (SELECT OWNER_THREAD_ID AS thread,OBJECT_SCHEMA AS db,OBJECT_NAME AS name,MIN(OWNER_EVENT_ID) AS opened FROM performance_schema.table_handles WHERE EXTERNAL_LOCK='READ EXTERNAL' GROUP BY OWNER_THREAD_ID,OBJECT_SCHEMA,OBJECT_NAME LIMIT 100000) r ON r.thread=b.OWNER_THREAD_ID AND r.db=b.OBJECT_SCHEMA AND r.name=b.OBJECT_NAME
 LEFT JOIN (SELECT THREAD_ID,EVENT_ID,END_EVENT_ID FROM performance_schema.events_statements_current WHERE NESTING_EVENT_LEVEL=0 LIMIT 100000) s ON s.THREAD_ID=b.OWNER_THREAD_ID",
        ),
    }
}

/// Who is or may be in front of some threads that wait for a table: everybody with a lock on it that stops the request,
/// and everybody who waits as well and comes first. Bind the threads.
///
/// Every list is read once, so don't join the tables themselves. MariaDB has no index on them, and reads each again for
/// every row of another one. With 800 sessions, half of them in the queue of one table, a plain join took 0.5 to 1 s
/// there, where a question has 1 s for each statement. This one took 6 ms.
fn in_front_of(listed: Listed, waiters: usize) -> String {
    let request = match listed {
        Listed::Now => "LOCK_TYPE",
        Listed::AtFirst => "IF(LOCK_TYPE='','SHARED_READ_ONLY',LOCK_TYPE)",
    };
    let (lock, joins) = listed_type(listed);
    let waiters = vec!["?"; waiters].join(",");
    let held = listed.held().may_stop("blocker_mode", "mode");
    let queued = QUEUED.may_stop("blocker_mode", "mode");
    format!(
        "SELECT wt.PROCESSLIST_ID AS session,bt.PROCESSLIST_ID AS blocking,p.mode AS mode,'METADATA' AS resource,CONCAT(p.OBJECT_SCHEMA,'.',p.OBJECT_NAME) AS object,NULL AS index_name,NULL AS native_lock_id,NULL AS native_engine,p.OWNER_THREAD_ID AS requesting_native_thread,b.OWNER_THREAD_ID AS blocking_native_thread,{lock} AS blocker_mode,b.LOCK_STATUS AS blocker_status
 FROM (SELECT OBJECT_SCHEMA,OBJECT_NAME,OWNER_THREAD_ID,{request} AS mode FROM performance_schema.metadata_locks WHERE OBJECT_TYPE='TABLE' AND LOCK_STATUS='PENDING' AND OWNER_THREAD_ID IN ({waiters}) LIMIT 1000) p
 JOIN {TABLE_LOCKS} b ON b.OBJECT_SCHEMA=p.OBJECT_SCHEMA AND b.OBJECT_NAME=p.OBJECT_NAME AND b.OWNER_THREAD_ID<>p.OWNER_THREAD_ID
 JOIN {SESSIONS} wt ON wt.THREAD_ID=p.OWNER_THREAD_ID JOIN {SESSIONS} bt ON bt.THREAD_ID=b.OWNER_THREAD_ID{joins}
 HAVING blocker_status='GRANTED' AND {held} OR blocker_status='PENDING' AND {queued}"
    )
}

/// Every lock on the tables that somebody waits for, and every request for them. [`decode_table_waits`] says who is in
/// front of whom. As pairs, 400 sessions in one queue were minutes of work for the server. This took 5 ms.
pub fn contested_tables_sql(flavor: Flavor, version: &str) -> String {
    let (lock, joins) = listed_type(Listed::of(flavor, version));
    format!(
        "SELECT bt.PROCESSLIST_ID AS session,CONCAT(b.OBJECT_SCHEMA,'.',b.OBJECT_NAME) AS object,{lock} AS mode,b.LOCK_STATUS AS status
 FROM (SELECT DISTINCT OBJECT_SCHEMA,OBJECT_NAME FROM performance_schema.metadata_locks WHERE OBJECT_TYPE='TABLE' AND LOCK_STATUS='PENDING' LIMIT 100000) p
 JOIN {TABLE_LOCKS} b ON b.OBJECT_SCHEMA=p.OBJECT_SCHEMA AND b.OBJECT_NAME=p.OBJECT_NAME
 JOIN {SESSIONS} bt ON bt.THREAD_ID=b.OWNER_THREAD_ID{joins}"
    )
}

pub const LAST_STATEMENTS_SQLS: [&str; 2] = [
    "SELECT t.PROCESSLIST_ID AS id, s.SQL_TEXT AS sql_text
       FROM performance_schema.events_statements_current s
       JOIN performance_schema.threads t ON t.THREAD_ID = s.THREAD_ID
      WHERE t.PROCESSLIST_COMMAND = 'Sleep' AND s.SQL_TEXT IS NOT NULL",
    "SELECT t.PROCESSLIST_ID AS id, s.SQL_TEXT AS sql_text
       FROM performance_schema.events_statements_history s
       JOIN performance_schema.threads t ON t.THREAD_ID = s.THREAD_ID
      WHERE t.PROCESSLIST_COMMAND = 'Sleep' AND s.SQL_TEXT IS NOT NULL
      ORDER BY s.THREAD_ID, s.EVENT_ID DESC",
];

/// Bind `(local_datetime_string,)`.
pub fn printed_time_sql() -> String {
    format!(
        "SELECT DATE_FORMAT({}, '%Y-%m-%dT%H:%i:%sZ') AS at FROM (SELECT CAST(? AS DATETIME) AS printed) d",
        crate::server_clock::utc("d.printed")
    )
}

/// Bind `(since_seconds_i64,)`.
pub const CUTOFF_SQL: &str = "SELECT DATE_FORMAT(UTC_TIMESTAMP() - INTERVAL ? SECOND, '%Y-%m-%dT%H:%i:%sZ') AS cutoff";

/// Validate and convert a caller-supplied non-negative hour window to whole seconds for [`CUTOFF_SQL`].
pub fn cutoff_seconds(since_hours: f64) -> Result<i64> {
    if !since_hours.is_finite() || since_hours < 0.0 {
        return Err(crate::invalid());
    }
    let seconds = (since_hours * 3600.0).round();
    if !seconds.is_finite() || seconds < 0.0 || seconds > i64::MAX as f64 {
        return Err(crate::invalid());
    }
    Ok(seconds as i64)
}

#[derive(Clone)]
pub struct LockPair {
    pub session: u64,
    pub blocking: u64,
    pub mode: Option<String>,
    pub resource: Option<String>,
    pub object: Option<String>,
    pub index: Option<String>,
    pub identified_resource: Option<ObservedWaitResource>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LiveLockWait {
    pub session: String,
    pub mode: Option<String>,
    pub resource: Option<String>,
    pub object: Option<String>,
    pub index: Option<String>,
}

impl LockPair {
    pub fn lock_wait(&self) -> LiveLockWait {
        LiveLockWait {
            session: self.session.to_string(),
            mode: self.mode.clone(),
            resource: self.resource.clone(),
            object: self.object.clone(),
            index: self.index.clone(),
        }
    }
}

/// Where a server lists who waits for a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowLockList {
    /// MySQL from 8.0 on names the threads.
    PerformanceSchema,
    /// MariaDB and MySQL 5.7 name the transactions, and those name their sessions.
    InnoDb,
}

impl RowLockList {
    pub fn of(flavor: Flavor, version: &str) -> Self {
        let has_data_locks = flavor == Flavor::Mysql && flavor.version_at_least(version, [8, 0, 0]);
        if has_data_locks { Self::PerformanceSchema } else { Self::InnoDb }
    }

    pub fn sql(self) -> &'static str {
        match self {
            Self::PerformanceSchema => LOCK_WAITS_SQL,
            Self::InnoDb => INNODB_LOCK_WAITS_SQL,
        }
    }

    /// What finds the rows of one waiting session: its thread or its own number.
    pub fn waiter(self, session: u64, thread: u64) -> u64 {
        match self {
            Self::PerformanceSchema => thread,
            Self::InnoDb => session,
        }
    }

    /// Who one session waits for, with the threads and transactions of both. Bind its `waiter`.
    fn selected_sql(self, lookahead: usize) -> Result<String> {
        let (columns, joins, selector) = match self {
            Self::PerformanceSchema => (
                "w.REQUESTING_THREAD_ID AS requesting_native_thread,w.BLOCKING_THREAD_ID AS blocking_native_thread,w.REQUESTING_ENGINE_TRANSACTION_ID AS requesting_transaction_id,w.BLOCKING_ENGINE_TRANSACTION_ID AS blocking_transaction_id,",
                "",
                "w.REQUESTING_THREAD_ID",
            ),
            Self::InnoDb => (
                "wt.THREAD_ID AS requesting_native_thread,bt.THREAD_ID AS blocking_native_thread,r.trx_id AS requesting_transaction_id,b.trx_id AS blocking_transaction_id,",
                " JOIN performance_schema.threads wt ON wt.PROCESSLIST_ID=r.trx_mysql_thread_id JOIN performance_schema.threads bt ON bt.PROCESSLIST_ID=b.trx_mysql_thread_id",
                "r.trx_mysql_thread_id",
            ),
        };
        let projected = self.sql().strip_prefix("SELECT ").ok_or_else(invalid)?;
        Ok(format!("SELECT {columns}{projected}{joins} WHERE {selector}=? LIMIT {lookahead}"))
    }
}

pub fn decode_lock_row(row: &impl NativeEvidenceRow) -> Result<LockPair> {
    let identified_resource = row
        .native_text("native_lock_id")?
        .map(|id| {
            Ok::<_, culprit_model::Error>(ObservedWaitResource {
                kind: WaitResourceKind::DataLock,
                native: NativeIdentity::new(id).qualified("engine", row_text(row, "native_engine")?),
            })
        })
        .transpose()?;
    if identified_resource.as_ref().is_some_and(|resource| !resource.is_valid()) {
        return Err(invalid());
    }
    Ok(LockPair {
        session: row_integer(row, "session")?,
        blocking: row_integer(row, "blocking")?,
        mode: row.native_text("mode")?,
        resource: row.native_text("resource")?,
        object: row.native_text("object")?,
        index: row.native_text("index_name")?,
        identified_resource,
    })
}

pub fn decode_lock_rows(rows: &[impl NativeEvidenceRow]) -> Result<Vec<LockPair>> {
    rows.iter().map(decode_lock_row).collect()
}

/// A waiter queued behind several sessions is reported once per session ahead of it. The one it waits on directly is
/// the session that is itself waiting (next in the queue) if there is one, so chains read in queue order.
pub fn direct_blockers(pairs: &[(String, String)]) -> HashMap<String, String> {
    let waiting: HashSet<&str> = pairs.iter().map(|(session, _)| session.as_str()).collect();
    let mut out: HashMap<String, String> = HashMap::new();
    for (session, blocking) in pairs {
        if session.is_empty() || blocking.is_empty() || session == blocking {
            continue;
        }
        match out.get(session) {
            Some(current) if waiting.contains(current.as_str()) => {}
            _ => {
                out.insert(session.clone(), blocking.clone());
            }
        }
    }
    out
}

#[derive(Clone, Copy)]
pub enum SelectedLockFamily {
    /// Who has the row that one session waits for.
    Data,
    /// Who is in front of so many sessions that wait for a table.
    Metadata { waiters: usize },
}

/// Why one session is in front of another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InFront {
    HasTheLock,
    /// It waits as well, and its request comes first.
    ComesFirst,
}

/// How it is known that somebody is in front of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    /// The two locks say so.
    Listed,
    /// The lock may be in the way, and it's the only one in the server's list that can be. The list has only the locks that
    /// somebody took since [`METADATA_INSTRUMENT`] was turned on, and nothing says when that was. MariaDB and MySQL 5.7
    /// start with it off, so the lock that is really in the way can be missing.
    OnlyCandidate,
    /// So may others.
    Unclear,
}

#[derive(Clone)]
pub struct SelectedLockEdge {
    pub pair: LockPair,
    pub in_front: InFront,
    pub proof: Proof,
    pub waiter_thread: u64,
    pub owner_thread: u64,
    pub waiter_transaction: Option<String>,
    pub owner_transaction: Option<String>,
}

impl SelectedLockEdge {
    /// The number and the thread of the session that waits.
    pub fn waiter(&self) -> (u64, u64) {
        (self.pair.session, self.waiter_thread)
    }
    /// The same of the one in front of it.
    pub fn owner(&self) -> (u64, u64) {
        (self.pair.blocking, self.owner_thread)
    }
    pub fn same_point(&self, other: &Self) -> bool {
        self.in_front == other.in_front
            && self.pair.session == other.pair.session
            && self.pair.blocking == other.pair.blocking
            && self.waiter_thread == other.waiter_thread
            && self.owner_thread == other.owner_thread
            && self.waiter_transaction == other.waiter_transaction
            && self.owner_transaction == other.owner_transaction
            && self.pair.identified_resource == other.pair.identified_resource
            && self.pair.mode == other.pair.mode
            && self.pair.object == other.pair.object
            && self.pair.index == other.pair.index
            && self.pair.resource == other.pair.resource
    }
}

pub fn decode_instrument_enabled(row: &impl NativeEvidenceRow) -> Result<bool> {
    row_enabled(row, "enabled")
}

pub fn selected_lock_query(
    flavor: Flavor,
    version: &str,
    family: SelectedLockFamily,
    lookahead: usize,
) -> Result<String> {
    if lookahead == 0 || lookahead > MAX_BLOCKING_PARTICIPANTS as usize + 1 {
        return Err(invalid());
    }
    match family {
        SelectedLockFamily::Metadata { waiters } => {
            if waiters == 0 || waiters > MAX_BLOCKING_PARTICIPANTS as usize {
                return Err(invalid());
            }
            Ok(format!("{} LIMIT {lookahead}", in_front_of(Listed::of(flavor, version), waiters)))
        }
        SelectedLockFamily::Data => RowLockList::of(flavor, version).selected_sql(lookahead),
    }
}

pub fn decode_selected_edge(
    row: &impl NativeEvidenceRow,
    flavor: Flavor,
    version: &str,
    family: SelectedLockFamily,
) -> Result<SelectedLockEdge> {
    let pair = decode_lock_row(row)?;
    let waiter_thread = row_integer(row, "requesting_native_thread")?;
    let owner_thread = row_integer(row, "blocking_native_thread")?;
    if pair.session == 0
        || pair.blocking == 0
        || pair.session > u64::from(u32::MAX)
        || pair.blocking > u64::from(u32::MAX)
        || waiter_thread == 0
        || owner_thread == 0
    {
        return Err(invalid());
    }
    let transaction = |name| row.unsigned(name).map(|value| value.map(|value| value.to_string()));
    let (waiter_transaction, owner_transaction, (in_front, listed)) = match family {
        SelectedLockFamily::Metadata { .. } => (None, None, decode_in_front(row, Listed::of(flavor, version))?),
        SelectedLockFamily::Data => (
            transaction("requesting_transaction_id")?,
            transaction("blocking_transaction_id")?,
            (InFront::HasTheLock, true),
        ),
    };
    if matches!(family, SelectedLockFamily::Data)
        && RowLockList::of(flavor, version) == RowLockList::InnoDb
        && owner_transaction.as_deref().is_none_or(|id| id == "0")
    {
        return Err(invalid());
    }
    let proof = if listed { Proof::Listed } else { Proof::Unclear };
    Ok(SelectedLockEdge { pair, in_front, proof, waiter_thread, owner_thread, waiter_transaction, owner_transaction })
}

fn decode_in_front(row: &impl NativeEvidenceRow, listed: Listed) -> Result<(InFront, bool)> {
    let text = |name| row.native_text(name)?.ok_or_else(invalid);
    // The query left out whoever isn't in front.
    in_front(listed, &text("blocker_status")?, &text("blocker_mode")?, &text("mode")?)?.ok_or_else(invalid)
}

/// Why the owner of a lock or of an earlier request is in front of another request, and whether the two say so. `None`
/// if it isn't.
fn in_front(listed: Listed, status: &str, lock: &str, request: &str) -> Result<Option<(InFront, bool)>> {
    let (rules, in_front) = match status {
        "GRANTED" => (listed.held(), InFront::HasTheLock),
        "PENDING" => (QUEUED, InFront::ComesFirst),
        _ => return Err(invalid()),
    };
    Ok(match rules.effect(lock, request) {
        Effect::Waits => Some((in_front, true)),
        Effect::Unclear => Some((in_front, false)),
        Effect::GoesOn => None,
    })
}

/// For each (waiting session, session in front, whether the two locks say so) how that is known. Somebody has to be in the
/// way of a request that waits, so the only one that can be is likely to be the one.
pub fn proofs(waits: &[(u64, u64, bool)]) -> Vec<Proof> {
    let mut alone = HashMap::<u64, Option<u64>>::new();
    for &(waiting, front, _) in waits {
        alone.entry(waiting).and_modify(|only| *only = only.filter(|other| *other == front)).or_insert(Some(front));
    }
    let proof = |&(waiting, front, listed): &(u64, u64, bool)| match (listed, alone[&waiting] == Some(front)) {
        (true, _) => Proof::Listed,
        (false, true) => Proof::OnlyCandidate,
        (false, false) => Proof::Unclear,
    };
    waits.iter().map(proof).collect()
}

/// Who waits for whom on every table that somebody waits for.
#[derive(Default)]
pub struct TableWaits {
    pub pairs: Vec<LockPair>,
    /// The sessions among them that wait for the [only candidate](Proof::OnlyCandidate).
    pub likely: BTreeSet<u64>,
    /// Whether somebody else may be in the way whom these pairs don't name.
    pub unclear: bool,
}

/// The answer of [`contested_tables_sql`].
pub fn decode_table_waits(rows: &[impl NativeEvidenceRow], flavor: Flavor, version: &str) -> Result<TableWaits> {
    let listed = Listed::of(flavor, version);
    // Everybody with the same lock, or the same request, on the same table.
    let mut tables = BTreeMap::<String, BTreeMap<(String, String), Vec<u64>>>::new();
    for row in rows {
        let text = |name| row.native_text(name)?.ok_or_else(invalid);
        let same = tables.entry(text("object")?).or_default().entry((text("status")?, text("mode")?)).or_default();
        same.push(row_integer(row, "session")?);
    }
    let mut waits = Vec::new();
    for (table, locks) in &tables {
        for ((_, request), waiting) in locks.iter().filter(|((status, _), _)| status == "PENDING") {
            let mut fronts = BTreeMap::<u64, bool>::new();
            for ((status, lock), others) in locks {
                if let Some((_, certain)) = in_front(listed, status, lock, request)? {
                    others.iter().for_each(|other| *fronts.entry(*other).or_default() |= certain);
                }
            }
            for &session in waiting {
                let others = fronts.iter().filter(|(front, _)| **front != session);
                waits.extend(others.map(|(front, certain)| (session, *front, *certain, table, request)));
            }
        }
    }
    let sessions: Vec<_> = waits.iter().map(|(session, front, certain, ..)| (*session, *front, *certain)).collect();
    let (mut named, mut likely, mut unclear) = (Vec::new(), BTreeSet::new(), HashSet::new());
    for ((session, blocking, _, table, request), proof) in waits.into_iter().zip(proofs(&sessions)) {
        match proof {
            Proof::Listed => {}
            Proof::OnlyCandidate => {
                likely.insert(session);
            }
            Proof::Unclear => {
                unclear.insert(blocking);
                continue;
            }
        }
        named.push(LockPair {
            session,
            blocking,
            mode: Some(request.clone()),
            resource: Some("METADATA".into()),
            object: Some(table.clone()),
            index: None,
            identified_resource: None,
        });
    }
    for pair in &named {
        unclear.remove(&pair.blocking);
    }
    Ok(TableWaits { pairs: named, likely, unclear: !unclear.is_empty() })
}

pub fn metadata_instrument_off() -> String {
    t!("provider.mysql.locks.metadata_instrument_off")
}

/// Somebody else has a lock on the table, and the server's list doesn't say whether it's in the way.
pub fn unclear_lock() -> String {
    t!("provider.mysql.locks.unclear")
}

pub fn needs_process_privilege() -> Message {
    message!("provider.mysql.deadlocks.needs_process")
}

/// What is known about the time of the one deadlock that InnoDB keeps.
#[derive(Clone, Copy)]
pub enum LatestDeadlock {
    /// It belongs to the period that was asked for, or there is none in it.
    InTheWindow,
    /// Its time couldn't be converted from the server's time zone.
    Undated,
    /// The server didn't say when the period began.
    MaybeTooOld,
}

/// InnoDB keeps one deadlock.
pub fn only_the_latest(when: LatestDeadlock) -> Message {
    match when {
        LatestDeadlock::InTheWindow => message!("provider.mysql.deadlocks.only_the_latest"),
        LatestDeadlock::Undated => message!("provider.mysql.deadlocks.only_the_latest_undated"),
        LatestDeadlock::MaybeTooOld => message!("provider.mysql.deadlocks.only_the_latest_maybe_too_old"),
    }
}

pub fn log_next_waits(
    server: &ServerInfo,
    settings: &[Setting],
    slower_than: Option<f64>,
    profile: &Profile,
) -> LockHolder {
    let setting = |name: &str| settings.iter().find(|setting| setting.name.eq_ignore_ascii_case(name));
    let on = |name: &str| {
        setting(name).is_some_and(|setting| {
            matches!(setting.value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes")
        })
    };
    // A run worth logging: the bar asked for, else the second the slow-log finding suggests; never a raise.
    let seconds = slower_than.map_or(1.0, |ms| ms / 1_000.0);
    let current = setting("long_query_time").and_then(|s| s.value.trim().parse::<f64>().ok());
    let logging = on("slow_query_log") || on("log_slow_query");
    use culprit_model::SettingValue;
    let mut changes = Vec::new();
    if !logging {
        changes.push((
            "slow_query_log",
            SettingValue::static_fragment(culprit_mysql_portable::advice_fragments::SETTING_ON),
        ));
    }
    if current.is_none_or(|c| c > seconds) {
        let threshold = match slower_than {
            Some(_) => SettingValue::user(seconds.to_string()),
            None => SettingValue::number(1),
        };
        changes.push(("long_query_time", threshold));
    }
    let bar = format::digits(format!("{}", current.filter(|c| *c <= seconds).unwrap_or(seconds)));
    let keeps = |logging: &str| {
        let product = profile.product(&server.product);
        let name = product.map_or_else(|| profile.label(), |product| product.label);
        let keeps = t!("support.lock_holder.mysql.keeps", logging = logging, bar = &bar, server = name);
        // MariaDB writing its slow log to a table counts a statement's whole run as its lock time.
        if product.is_some_and(|product| product.slow_log_table_lock_time_counts_run) {
            [keeps, t!("check.config.slow_query_log.fix_cost.mariadb_lock_time")].join(" ")
        } else {
            keeps
        }
    };
    if changes.is_empty() {
        return LockHolder { lead: [t!("support.lock_holder.mysql.look"), keeps("already")].join(" "), sql: None };
    }
    let change = culprit_check_kit::settings::settings_change(server, &changes, profile);
    LockHolder {
        lead: [t!("support.lock_holder.logged_instead"), change.how, keeps("then")].join(" "),
        sql: change.sql,
    }
}

/// Explain how many statement measurements were withdrawn because the logged duration included the whole run.
fn inflated_lock_time_note(statements: usize) -> Message {
    message!("pipeline.note.mariadb_lock_time", n = statements, count = MessageValue::Digits(statements.to_string()))
}

/// A table-backed slow log can report the statement's whole duration as a lock wait.
/// Read the capture configuration once, before examining individual rows.
pub(crate) fn inflated_lock_time(
    server: culprit_model::ResolvedServer<'_>,
    settings: &[Setting],
) -> Option<culprit_check_kit::query_health::InflatedLockTime> {
    use culprit_check_kit::query_health::InflatedLockTime;
    if !server.product_descriptor()?.slow_log_table_lock_time_counts_run {
        return None;
    }
    let setting = |name| Setting::named(settings, name).map(|row| row.value.trim());
    let output = setting("log_output")?;
    let table = output.split(',').any(|entry| entry.trim().eq_ignore_ascii_case("TABLE"));
    let logging = ["slow_query_log", "log_slow_query"].iter().any(|name| {
        setting(name).is_some_and(|value| matches!(value.to_ascii_uppercase().as_str(), "1" | "TRUE" | "ON" | "YES"))
    });
    if !table || !logging {
        return None;
    }
    let logging_ms = crate::settings::slow_log_threshold_ms(settings);
    const WHOLE_RUN_SHARE: f64 = 0.99;
    const HEAVY_READS: f64 = 10_000.0;
    Some(InflatedLockTime::new(
        move |timing| {
            logging_ms.is_some_and(|threshold| timing.longest_or_mean_ms >= threshold)
                || (timing.recorded_lock_ms >= WHOLE_RUN_SHARE * timing.total_time_ms
                    && timing.reads_per_execution.is_some_and(|reads| reads >= HEAVY_READS))
        },
        inflated_lock_time_note,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::session::Rec;
    use std::collections::BTreeSet;

    /// Only MySQL from 8.0 on has the threads in the list. MySQL 5.7 was asked for them too and refused the read.
    #[test]
    fn each_release_is_asked_who_waits_for_a_row_with_the_columns_of_its_own_list() {
        for (version, list) in [
            ("8.4.6", RowLockList::PerformanceSchema),
            ("8.0.11", RowLockList::PerformanceSchema),
            ("5.7.44-log", RowLockList::InnoDb),
            ("11.8.9-MariaDB", RowLockList::InnoDb),
            ("5.5.5-10.6.24-MariaDB", RowLockList::InnoDb),
        ] {
            let flavor = Flavor::of_version(version);
            assert_eq!(RowLockList::of(flavor, version), list, "{version}");
            let sql = selected_lock_query(flavor, version, SelectedLockFamily::Data, 3).unwrap();
            let names_threads = list == RowLockList::PerformanceSchema;
            assert_eq!(sql.contains("FROM performance_schema.data_lock_waits w"), names_threads, "{version}: {sql}");
            assert_eq!(sql.contains("w.REQUESTING_THREAD_ID"), names_threads, "{version}: {sql}");
            assert_eq!(sql.contains("w.BLOCKING_ENGINE_TRANSACTION_ID"), names_threads, "{version}: {sql}");
            assert_eq!(sql.contains("r.trx_id AS requesting_transaction_id"), !names_threads, "{version}: {sql}");
            let (selector, bound) =
                if names_threads { ("w.REQUESTING_THREAD_ID", 70) } else { ("r.trx_mysql_thread_id", 7) };
            assert!(sql.ends_with(&format!(" WHERE {selector}=? LIMIT 3")), "{version}: {sql}");
            assert_eq!(list.waiter(7, 70), bound, "{version}");
        }
    }

    /// A lock on a table, or a request for one.
    fn listed(session: u64, mode: &str, status: &str) -> Rec {
        Rec::from_values(vec![
            ("session", session.into()),
            ("object", "shop.items".into()),
            ("mode", mode.into()),
            ("status", status.into()),
        ])
    }

    fn table_waits(rows: &[Rec], version: &str) -> (Vec<(u64, u64)>, bool) {
        let TableWaits { pairs, unclear, .. } = decode_table_waits(rows, Flavor::of_version(version), version).unwrap();
        (pairs.iter().map(|pair| (pair.session, pair.blocking)).collect(), unclear)
    }

    /// MariaDB lists an `ALTER` that stops every write like one that doesn't.
    #[test]
    fn the_only_session_that_can_be_in_the_way_is_named_and_a_second_one_is_called_unclear() {
        let alter = || listed(6, "SHARED_UPGRADABLE", "GRANTED");
        let update = || listed(5, "SHARED_WRITE", "PENDING");
        let maria = "11.8.9-MariaDB";
        assert_eq!(table_waits(&[alter(), update()], maria), (vec![(5, 6)], false));

        let dump = listed(7, "SHARED_READ_ONLY", "GRANTED");
        assert_eq!(table_waits(&[alter(), update(), dump], maria), (vec![(5, 7)], true));

        // Another request waits for the ALTER in any case, so it's named already.
        let drop = listed(8, "EXCLUSIVE", "PENDING");
        assert_eq!(table_waits(&[alter(), update(), drop], maria), (vec![(8, 6), (5, 8)], false));

        // MySQL from 8.0 on lists the lock that the ALTER has now, and this one lets the update through.
        assert_eq!(table_waits(&[alter(), update()], "8.4.6"), (vec![], false));
    }

    /// The server lists only the locks that were taken since its instrument was turned on, so exclusion proves nothing.
    #[test]
    fn a_holder_that_is_found_only_by_exclusion_is_likely_and_never_certain() {
        let update = listed(5, "SHARED_WRITE", "PENDING");
        for (version, holder, likely) in [
            ("11.8.9-MariaDB", "SHARED_NO_WRITE", true),
            ("5.7.44", "SHARED_UPGRADABLE", true),
            ("8.4.6", "SHARED_NEW", true),
            ("11.8.9-MariaDB", "SHARED_READ_ONLY", false),
            ("8.4.6", "SHARED_NO_WRITE", false),
        ] {
            let rows = [listed(6, holder, "GRANTED"), listed(5, "SHARED_WRITE", "PENDING")];
            let TableWaits { pairs, likely: found, .. } =
                decode_table_waits(&rows, Flavor::of_version(version), version).unwrap();
            assert_eq!(pairs.iter().map(|pair| pair.blocking).collect::<Vec<_>>(), [6], "{version} {holder}");
            assert_eq!(found, BTreeSet::from_iter(likely.then_some(5)), "{version} {holder}");
        }
        let nobody = decode_table_waits(&[update], Flavor::Mariadb, "11.8.9-MariaDB").unwrap();
        assert!(nobody.pairs.is_empty() && nobody.likely.is_empty() && !nobody.unclear);
    }

    /// A transaction that somebody left open, an `ALTER` that waits for it, and a crowd behind the `ALTER`.
    #[test]
    fn everybody_in_a_queue_waits_for_the_one_in_front_and_nobody_for_the_crowd() {
        for version in ["8.4.6", "5.7.44", "10.6.24-MariaDB"] {
            let mut rows = vec![listed(1, "SHARED_READ", "GRANTED"), listed(2, "EXCLUSIVE", "PENDING")];
            rows.push(listed(2, "SHARED_UPGRADABLE", "GRANTED"));
            rows.extend((3..500).map(|session| listed(session, "SHARED_READ", "PENDING")));
            let (pairs, unclear) = table_waits(&rows, version);
            let (alter, crowd): (Vec<_>, Vec<_>) = pairs.into_iter().partition(|(session, _)| *session == 2);
            assert_eq!((alter, unclear), (vec![(2, 1)], false), "{version}");
            let behind: BTreeSet<_> = crowd.into_iter().collect();
            assert_eq!(behind, (3..500).map(|session| (session, 2)).collect(), "{version}");
        }
        let new = [
            listed(1, "SHARED_NEW", "GRANTED"),
            listed(2, "SHARED_WRITE", "GRANTED"),
            listed(3, "EXCLUSIVE", "PENDING"),
        ];
        assert_eq!(table_waits(&new, "8.4.6"), (vec![(3, 2)], true), "nobody knows this kind of lock");
    }

    #[test]
    fn only_a_release_that_lists_old_locks_is_asked_who_locked_a_table_for_reading() {
        for (version, asked) in [("8.0.46", false), ("8.4.6", false), ("5.7.44-log", true), ("10.6.24-MariaDB", true)] {
            let flavor = Flavor::of_version(version);
            let selected =
                selected_lock_query(flavor, version, SelectedLockFamily::Metadata { waiters: 2 }, 3).unwrap();
            assert!(selected.contains("OWNER_THREAD_ID IN (?,?)") && selected.ends_with(" LIMIT 3"), "{selected}");
            assert_eq!(selected.contains("IF(LOCK_TYPE='','SHARED_READ_ONLY',LOCK_TYPE) AS mode"), asked, "{version}");
            for sql in [selected, contested_tables_sql(flavor, version)] {
                assert_eq!(sql.contains("performance_schema.table_handles"), asked, "{version}");
            }
        }
    }

    #[test]
    fn deadlock_notes_and_lock_modes_say_what_they_are_in_english() {
        assert_eq!(
            only_the_latest(LatestDeadlock::InTheWindow).render(),
            "InnoDB keeps only its most recent deadlock. Turn on innodb_print_all_deadlocks to write every one to the \
             error log."
        );
        assert_eq!(
            only_the_latest(LatestDeadlock::MaybeTooOld).render(),
            "InnoDB keeps only its most recent deadlock. Culprit couldn't read the server's clock, so this one may be \
             older than the period you asked for. Turn on innodb_print_all_deadlocks to write every one to the error \
             log."
        );
        assert_eq!(
            only_the_latest(LatestDeadlock::Undated).render(),
            "InnoDB keeps only its most recent deadlock, and Culprit couldn't convert its time from the server's time \
             zone, so when it happened is unknown (it may be from long ago). Turn on innodb_print_all_deadlocks to \
             write every one to the error log."
        );
        assert_eq!(
            needs_process_privilege().render(),
            "Reading InnoDB's deadlock report needs the PROCESS privilege. Paste the LATEST DETECTED DEADLOCK section of \
             SHOW ENGINE INNODB STATUS to have it explained."
        );
        assert_eq!(
            unclear_lock(),
            "Another session has a lock on one of these tables, and the server's list doesn't show whether it is in the \
             way too. performance_schema.metadata_locks lists every lock on them."
        );
        assert_eq!(
            metadata_instrument_off(),
            "Metadata-lock instrumentation is disabled; absence of a chain does not establish absence of metadata \
             blocking."
        );
    }

    #[test]
    fn queued_waiters_point_at_the_session_ahead_of_them() {
        let pairs: Vec<(String, String)> =
            [("79", "78"), ("79", "77"), ("78", "77")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        let direct = direct_blockers(&pairs);
        assert_eq!(direct.get("79").map(String::as_str), Some("78"), "79 waits behind 78, which waits behind 77");
        assert_eq!(direct.get("78").map(String::as_str), Some("77"));
    }

    #[test]
    fn cutoff_sql_binds_seconds() {
        assert!(CUTOFF_SQL.contains("INTERVAL ? SECOND"));
    }
}
