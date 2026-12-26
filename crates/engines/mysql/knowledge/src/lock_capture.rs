//! Describe the engine's lock recording settings and declared live/selected lock wait queries.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use culprit_check_kit::lock_advice::LockHolder;
use culprit_model::{
    NativeIdentity, Profile, Result, ServerInfo,
    catalog::Setting,
    catalog_key,
    error::{SourceRefusal, SwitchOn},
    format,
    i18n::{Message, MessageValue},
    message, t,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::MAX_BLOCKING_PARTICIPANTS;

use crate::{
    activity::{APPLICATION_LOCK_STATE, waiting_on_lock},
    invalid,
    metadata_locks::conflicts::{Effect, FLUSH, Listed, MAYBE_FLUSH, OPEN, OPENED, QUEUED, waits_for_flushed_tables},
    reads::{Flavor, NativeEvidenceRow, row_enabled, row_integer, row_text},
};

pub const LATEST_INNODB_STATUS_SQL: &str = "SHOW ENGINE INNODB STATUS";
pub use crate::reads::session::VERSION_SQL;

/// Why nobody can say who has a table: the server doesn't list these locks. MySQL 5.7 and MariaDB start like that. The
/// live view, a scan and an incident all say it in these words.
pub fn metadata_locks_not_listed() -> SourceRefusal {
    SourceRefusal::switched_off_until(
        "wait/lock/metadata/sql/mdl (performance_schema.setup_instruments)",
        SwitchOn::new(
            catalog_key!("provider.mysql.switched_off.table_locks"),
            Some(
                "UPDATE performance_schema.setup_instruments SET ENABLED='YES', TIMED='YES' WHERE \
                 NAME='wait/lock/metadata/sql/mdl';",
            ),
            "performance_schema_instrument='wait/lock/metadata/sql/mdl=ON'",
        ),
    )
}

/// The same on a server without the Performance Schema, as MariaDB starts. With only that one switched on, the list would
/// still be off after the restart.
pub fn metadata_locks_not_recorded() -> SourceRefusal {
    SourceRefusal::switched_off_until(
        "performance_schema",
        SwitchOn::new(
            catalog_key!("provider.mysql.switched_off.table_locks_until_start"),
            None,
            "performance_schema=ON, performance_schema_instrument='wait/lock/metadata/sql/mdl=ON'",
        ),
    )
}

/// Whether a server lists the locks on its tables. Without the Performance Schema the instrument has no row.
pub const TABLE_LOCK_LIST_SQL: &str = "SELECT @@GLOBAL.performance_schema AS performance_schema,
    (SELECT ENABLED FROM performance_schema.setup_instruments WHERE NAME='wait/lock/metadata/sql/mdl') AS enabled";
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

/// Every session with its number and with what the process list says that it does.
const SESSIONS: &str = "(SELECT THREAD_ID,PROCESSLIST_ID,PROCESSLIST_COMMAND,PROCESSLIST_STATE FROM performance_schema.threads WHERE PROCESSLIST_ID>0 LIMIT 100000)";

/// What the lock `b` is on. Nothing if it's the only one of its kind, like the one of `FLUSH TABLES WITH READ LOCK`.
const OBJECT: &str = "CONCAT_WS('.',NULLIF(b.db,''),NULLIF(b.name,''))";

/// Which tables each session has open, and since which of its events.
const OPEN_TABLES: &str = "(SELECT OWNER_THREAD_ID AS thread,OBJECT_SCHEMA AS db,OBJECT_NAME AS name,MIN(OWNER_EVENT_ID) AS opened FROM performance_schema.table_handles WHERE OWNER_THREAD_ID>0 GROUP BY OWNER_THREAD_ID,OBJECT_SCHEMA,OBJECT_NAME LIMIT 1000000)";

/// On which tables each session has a lock without having them open. With 400 sessions that wait for a flushed table, a join
/// of the two lists took MySQL 5.7 0.3 s, and this one 16 ms.
const LOCKED_AND_NOT_OPEN: &str = "(SELECT thread,db,name FROM (SELECT OWNER_THREAD_ID AS thread,OBJECT_SCHEMA AS db,OBJECT_NAME AS name,0 AS is_open FROM performance_schema.metadata_locks WHERE OBJECT_TYPE='TABLE' AND LOCK_STATUS='GRANTED'
 UNION ALL SELECT OWNER_THREAD_ID,OBJECT_SCHEMA,OBJECT_NAME,1 FROM performance_schema.table_handles WHERE OWNER_THREAD_ID>0) known GROUP BY thread,db,name HAVING MAX(is_open)=0 LIMIT 1000000)";

/// What Culprit calls the wait for a table that somebody flushed.
const TABLE_FLUSH: &str = "TABLE FLUSH";

/// Every metadata lock and every request for one. In the same columns also who waits for a table that somebody flushed, and
/// who has it open.
struct Locks {
    requests: String,
    all: String,
}

impl Locks {
    fn of(flavor: Flavor, listed: Listed) -> Self {
        let mut requests = metadata_locks(listed, " WHERE LOCK_STATUS='PENDING'");
        let mut all = metadata_locks(listed, "");
        if waits_for_flushed_tables(flavor) {
            let waiting = waiting_for_flushed_tables();
            requests += &waiting;
            all += &format!(
                "{waiting}
 UNION ALL SELECT '{TABLE_FLUSH}',db,name,thread,'{OPENED}','GRANTED' FROM {OPEN_TABLES} o"
            );
        }
        Self { requests: format!("({requests} LIMIT 1000000)"), all: format!("({all} LIMIT 1000000)") }
    }
}

/// After `FLUSH TABLES`, and on MySQL 5.7 after `ANALYZE TABLE`, nobody opens a table again before everybody has closed it
/// who had it open. The server has no list of that. A session that wants to open the table has its lock already, and hasn't
/// opened it. The `FLUSH` itself waits for whoever had a table open when it began, for all of them unless it names some.
fn waiting_for_flushed_tables() -> String {
    let every = ["", "LOCAL ", "NO_WRITE_TO_BINLOG "]
        .map(|log| ["", " WITH READ LOCK"].map(|lock| format!("'FLUSH {log}TABLES{lock}'")).join(","))
        .join(",");
    let statements = format!(
        "(SELECT THREAD_ID,EVENT_ID,TIMER_START,EVENT_NAME IN ('statement/sql/flush','statement/sql/set_option') AS flushes,COALESCE(DIGEST_TEXT IN ({every}),0) AS every_table FROM performance_schema.events_statements_current WHERE NESTING_EVENT_LEVEL=0 LIMIT 100000)"
    );
    let waiting = format!(
        "(SELECT s.THREAD_ID AS thread,s.TIMER_START AS began,s.flushes,s.every_table FROM {SESSIONS} t JOIN {statements} s ON s.THREAD_ID=t.THREAD_ID WHERE t.PROCESSLIST_STATE='Waiting for table flush' LIMIT 100000)"
    );
    format!(
        "
 UNION ALL SELECT '{TABLE_FLUSH}',l.db,l.name,l.thread,'{OPEN}','PENDING' FROM {waiting} w
 JOIN {LOCKED_AND_NOT_OPEN} l ON l.thread=w.thread WHERE NOT w.flushes
 UNION ALL SELECT DISTINCT '{TABLE_FLUSH}',o.db,o.name,w.thread,IF(w.every_table AND s.TIMER_START<w.began,'{FLUSH}','{MAYBE_FLUSH}'),'PENDING' FROM {waiting} w
 JOIN {OPEN_TABLES} o ON o.thread<>w.thread JOIN {statements} s ON s.THREAD_ID=o.thread WHERE w.flushes AND (s.TIMER_START<w.began OR o.opened<s.EVENT_ID)"
    )
}

/// Metadata locks and the requests for them.
fn metadata_locks(listed: Listed, selected: &str) -> String {
    let column = match listed {
        // The statistics of each column have a lock of their own.
        Listed::Now => ",COLUMN_NAME",
        Listed::AtFirst => "",
    };
    format!(
        "SELECT OBJECT_TYPE AS kind,COALESCE(OBJECT_SCHEMA,'') AS db,CONCAT_WS('.',OBJECT_NAME{column}) AS name,OWNER_THREAD_ID,LOCK_TYPE,LOCK_STATUS FROM performance_schema.metadata_locks{selected}"
    )
}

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
 LEFT JOIN (SELECT OWNER_THREAD_ID AS thread,OBJECT_SCHEMA AS db,OBJECT_NAME AS name,MIN(OWNER_EVENT_ID) AS opened FROM performance_schema.table_handles WHERE EXTERNAL_LOCK='READ EXTERNAL' GROUP BY OWNER_THREAD_ID,OBJECT_SCHEMA,OBJECT_NAME LIMIT 100000) r ON r.thread=b.OWNER_THREAD_ID AND r.db=b.db AND r.name=b.name
 LEFT JOIN (SELECT THREAD_ID,EVENT_ID,END_EVENT_ID FROM performance_schema.events_statements_current WHERE NESTING_EVENT_LEVEL=0 LIMIT 100000) s ON s.THREAD_ID=b.OWNER_THREAD_ID",
        ),
    }
}

/// Who is or may be in front of some threads that wait for a metadata lock: everybody with a lock that stops the request,
/// and everybody who waits as well and comes first. Bind the threads.
///
/// Every list is read as a whole, so don't join the tables themselves. MariaDB has no index on them, and reads each again
/// for every row of another one. With 800 sessions, half of them in the queue of one table, a plain join took 0.5 to 1 s
/// there, where a question has 1 s for each statement. This one took 6 ms.
fn in_front_of(flavor: Flavor, listed: Listed, waiters: usize) -> String {
    let request = match listed {
        Listed::Now => "p.LOCK_TYPE",
        Listed::AtFirst => "IF(p.LOCK_TYPE='','SHARED_READ_ONLY',p.LOCK_TYPE)",
    };
    let (lock, joins) = listed_type(listed);
    let waiters = vec!["?"; waiters].join(",");
    let Locks { requests, all } = Locks::of(flavor, listed);
    let held = listed.held().may_stop("blocker_mode", "mode");
    let queued = QUEUED.may_stop("blocker_mode", "mode");
    format!(
        "SELECT DISTINCT wt.PROCESSLIST_ID AS session,bt.PROCESSLIST_ID AS blocking,{request} AS mode,b.kind AS resource,IF(p.LOCK_TYPE IN ('{FLUSH}','{MAYBE_FLUSH}'),NULL,{OBJECT}) AS object,NULL AS index_name,NULL AS native_lock_id,NULL AS native_engine,p.OWNER_THREAD_ID AS requesting_native_thread,b.OWNER_THREAD_ID AS blocking_native_thread,{lock} AS blocker_mode,b.LOCK_STATUS AS blocker_status,bt.PROCESSLIST_STATE AS blocker_state
 FROM (SELECT * FROM {requests} r WHERE OWNER_THREAD_ID IN ({waiters}) LIMIT 100000) p
 JOIN {all} b ON b.kind=p.kind AND b.db=p.db AND b.name=p.name AND b.OWNER_THREAD_ID<>p.OWNER_THREAD_ID
 JOIN {SESSIONS} wt ON wt.THREAD_ID=p.OWNER_THREAD_ID JOIN {SESSIONS} bt ON bt.THREAD_ID=b.OWNER_THREAD_ID{joins}
 HAVING blocker_status='GRANTED' AND {held} OR blocker_status='PENDING' AND {queued}"
    )
}

/// Every metadata lock that somebody waits for, and every request for it. [`decode_metadata_waits`] says who is in front
/// of whom. As pairs, 400 sessions in one queue were minutes of work for the server. This took 5 ms.
pub fn contested_locks_sql(flavor: Flavor, version: &str) -> String {
    let listed = Listed::of(flavor, version);
    let (lock, joins) = listed_type(listed);
    let Locks { requests, all } = Locks::of(flavor, listed);
    format!(
        "SELECT bt.PROCESSLIST_ID AS session,b.kind AS resource,{OBJECT} AS object,{lock} AS mode,b.LOCK_STATUS AS status
 FROM (SELECT DISTINCT kind,db,name FROM {requests} r LIMIT 1000000) p
 JOIN {all} b ON b.kind=p.kind AND b.db=p.db AND b.name=p.name
 JOIN {SESSIONS} bt ON bt.THREAD_ID=b.OWNER_THREAD_ID{joins}"
    )
}

/// What a session waits for: the resource, the object and the lock that it wants, in the words of the server, except that a
/// lock on a table is called METADATA. The name of a user-level lock is left out: an application makes it up, and can put
/// the number of a customer into it.
fn awaited(kind: String, object: Option<String>, request: &str) -> [Option<String>; 3] {
    let object = object.filter(|object| !object.is_empty());
    let mode = Some(request.to_owned());
    match kind.as_str() {
        "TABLE" => [Some("METADATA".into()), object, mode],
        "USER LEVEL LOCK" => [Some(kind), None, mode],
        // A FLUSH waits for all of them at once.
        TABLE_FLUSH => [Some(kind), object.filter(|_| request == OPEN), None],
        _ => [Some(kind), object, mode],
    }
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
    fn between(session: u64, blocking: u64) -> Self {
        Self { session, blocking, mode: None, resource: None, object: None, index: None, identified_resource: None }
    }

    pub fn in_front(&self, listed: bool) -> Front<'_> {
        Front { waiting: self.session, front: self.blocking, object: self.object.as_deref(), listed }
    }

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
                "b.PROCESSLIST_STATE AS blocker_state,w.REQUESTING_THREAD_ID AS requesting_native_thread,w.BLOCKING_THREAD_ID AS blocking_native_thread,w.REQUESTING_ENGINE_TRANSACTION_ID AS requesting_transaction_id,w.BLOCKING_ENGINE_TRANSACTION_ID AS blocking_transaction_id,",
                "",
                "w.REQUESTING_THREAD_ID",
            ),
            Self::InnoDb => (
                "bt.PROCESSLIST_STATE AS blocker_state,wt.THREAD_ID AS requesting_native_thread,bt.THREAD_ID AS blocking_native_thread,r.trx_id AS requesting_transaction_id,b.trx_id AS blocking_transaction_id,",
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
    /// Who is in front of so many sessions that wait for a metadata lock.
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
    /// somebody took since the instrument of [`metadata_locks_not_listed`] was turned on, and nothing says when that was. MariaDB and MySQL 5.7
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
    /// Whether it waits for such a lock itself, so that somebody else is in front of both.
    pub owner_waits: bool,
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
            Ok(format!("{} LIMIT {lookahead}", in_front_of(flavor, Listed::of(flavor, version), waiters)))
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
    let mut pair = decode_lock_row(row)?;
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
    if matches!(family, SelectedLockFamily::Metadata { .. }) {
        let (kind, request) = (pair.resource.take().ok_or_else(invalid)?, pair.mode.take().ok_or_else(invalid)?);
        [pair.resource, pair.object, pair.mode] = awaited(kind, pair.object.take(), &request);
    }
    let state = row.native_text("blocker_state")?;
    let owner_waits = in_front == InFront::ComesFirst
        || state.is_some_and(|state| state == APPLICATION_LOCK_STATE || waiting_on_lock(Some(&state), false).is_some());
    let proof = if listed { Proof::Listed } else { Proof::Unclear };
    Ok(SelectedLockEdge {
        pair,
        in_front,
        proof,
        owner_waits,
        waiter_thread,
        owner_thread,
        waiter_transaction,
        owner_transaction,
    })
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

/// Somebody who is or may be in front of a session, and on what.
pub struct Front<'a> {
    pub waiting: u64,
    pub front: u64,
    pub object: Option<&'a str>,
    /// Whether the two locks say so.
    pub listed: bool,
}

/// How it is known of each of them. Somebody has to be in the way of a request that waits, so the only one that can be is
/// likely to be the one. A request waits for one object. If others are in the way on several, nobody knows on which.
pub fn proofs(fronts: &[Front<'_>]) -> Vec<Proof> {
    let mut alone = HashMap::<u64, (Option<u64>, Option<Option<&str>>)>::new();
    for Front { waiting, front, object, .. } in fronts {
        let (only, on) = alone.entry(*waiting).or_insert((Some(*front), Some(*object)));
        *only = only.filter(|other| other == front);
        *on = on.filter(|other| other == object);
    }
    let proof = |front: &Front<'_>| match (front.listed, alone[&front.waiting]) {
        (true, (Some(_), _) | (_, Some(_))) => Proof::Listed,
        (false, (Some(_), _)) => Proof::OnlyCandidate,
        (true, (None, None)) | (false, (None, _)) => Proof::Unclear,
    };
    fronts.iter().map(proof).collect()
}

/// Who waits for whom on everything that somebody waits for.
#[derive(Default)]
pub struct MetadataWaits {
    pub pairs: Vec<LockPair>,
    /// The sessions among them that wait for the [only candidate](Proof::OnlyCandidate).
    pub likely: BTreeSet<u64>,
    /// Whether somebody else may be in the way whom these pairs don't name.
    pub unclear: bool,
}

/// The answer of [`contested_locks_sql`].
pub fn decode_metadata_waits(rows: &[impl NativeEvidenceRow], flavor: Flavor, version: &str) -> Result<MetadataWaits> {
    let listed = Listed::of(flavor, version);
    // Everybody with the same lock, or the same request, on the same object.
    let mut objects = BTreeMap::<(String, Option<String>), BTreeMap<(String, String), Vec<u64>>>::new();
    for row in rows {
        let text = |name| row.native_text(name)?.ok_or_else(invalid);
        let locks = objects.entry((text("resource")?, row.native_text("object")?)).or_default();
        locks.entry((text("status")?, text("mode")?)).or_default().push(row_integer(row, "session")?);
    }
    let mut waits = Vec::new();
    for ((kind, object), locks) in &objects {
        for ((_, request), waiting) in locks.iter().filter(|((status, _), _)| status == "PENDING") {
            let mut fronts = BTreeMap::<u64, bool>::new();
            for ((status, lock), others) in locks {
                if let Some((_, certain)) = in_front(listed, status, lock, request)? {
                    others.iter().for_each(|other| *fronts.entry(*other).or_default() |= certain);
                }
            }
            for &session in waiting {
                let others = fronts.iter().filter(|(front, _)| **front != session);
                waits.extend(others.map(|(&blocking, &certain)| {
                    let [resource, object, mode] = awaited(kind.clone(), object.clone(), request);
                    let on = LockPair { resource, object, mode, ..LockPair::between(session, blocking) };
                    (on, certain)
                }));
            }
        }
    }
    let proofs = proofs(&Vec::from_iter(waits.iter().map(|(pair, listed)| pair.in_front(*listed))));
    let (mut named, mut likely, mut unclear) = (Vec::new(), BTreeSet::new(), HashSet::new());
    for ((pair, _), proof) in waits.into_iter().zip(proofs) {
        match proof {
            Proof::Listed => named.push(pair),
            Proof::OnlyCandidate => {
                likely.insert(pair.session);
                named.push(pair);
            }
            Proof::Unclear => {
                unclear.insert(pair.blocking);
            }
        }
    }
    for pair in &named {
        unclear.remove(&pair.blocking);
    }
    Ok(MetadataWaits { pairs: named, likely, unclear: !unclear.is_empty() })
}

/// Somebody else has a lock on the same object, and the server's list doesn't say whether it's in the way.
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
            ("resource", "TABLE".into()),
            ("object", "shop.items".into()),
            ("mode", mode.into()),
            ("status", status.into()),
        ])
    }

    fn table_waits(rows: &[Rec], version: &str) -> (Vec<(u64, u64)>, bool) {
        let MetadataWaits { pairs, unclear, .. } =
            decode_metadata_waits(rows, Flavor::of_version(version), version).unwrap();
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
            let MetadataWaits { pairs, likely: found, .. } =
                decode_metadata_waits(&rows, Flavor::of_version(version), version).unwrap();
            assert_eq!(pairs.iter().map(|pair| pair.blocking).collect::<Vec<_>>(), [6], "{version} {holder}");
            assert_eq!(found, BTreeSet::from_iter(likely.then_some(5)), "{version} {holder}");
        }
        let nobody = decode_metadata_waits(&[update], Flavor::Mariadb, "11.8.9-MariaDB").unwrap();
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

    /// A backup stops every write on the server. An application can wait for a name that it made up.
    #[test]
    fn a_lock_that_is_on_no_table_is_named_by_what_it_is_on() {
        let on = |kind: &str, object: &str, session, mode, status| {
            listed(session, mode, status).with_fields(&[("resource", kind.into()), ("object", object.into())])
        };
        let rows = [
            on("GLOBAL", "", 1, "SHARED", "GRANTED"),
            on("COMMIT", "", 1, "SHARED", "GRANTED"),
            on("GLOBAL", "", 2, "INTENTION_EXCLUSIVE", "PENDING"),
            on("COMMIT", "", 3, "INTENTION_EXCLUSIVE", "PENDING"),
            on("SCHEMA", "shop", 4, "INTENTION_EXCLUSIVE", "GRANTED"),
            on("SCHEMA", "shop", 5, "EXCLUSIVE", "PENDING"),
            on("USER LEVEL LOCK", "order 4711", 6, "EXCLUSIVE", "GRANTED"),
            on("USER LEVEL LOCK", "order 4712", 7, "EXCLUSIVE", "GRANTED"),
            on("USER LEVEL LOCK", "order 4711", 8, "EXCLUSIVE", "PENDING"),
        ];
        for version in ["8.4.6", "5.7.44"] {
            let MetadataWaits { pairs, unclear, .. } =
                decode_metadata_waits(&rows, Flavor::of_version(version), version).unwrap();
            let named = pairs
                .iter()
                .map(|pair| (pair.session, pair.blocking, pair.resource.as_deref().unwrap(), pair.object.as_deref()));
            assert_eq!(
                BTreeSet::from_iter(named),
                BTreeSet::from([
                    (2, 1, "GLOBAL", None),
                    (3, 1, "COMMIT", None),
                    (5, 4, "SCHEMA", Some("shop")),
                    (8, 6, "USER LEVEL LOCK", None),
                ]),
                "{version}"
            );
            assert!(!unclear, "{version}");
        }
    }

    /// The `FLUSH` waits for a long `SELECT`, and so does everybody who comes later. Ending the `FLUSH` helps nobody.
    #[test]
    fn whoever_waits_for_a_flushed_table_is_told_who_has_it_open_and_not_who_flushed_it() {
        let on = |object: &str, session, mode, status| {
            listed(session, mode, status).with_fields(&[("resource", TABLE_FLUSH.into()), ("object", object.into())])
        };
        let waits = |rows: &[Rec]| {
            let MetadataWaits { pairs, unclear, .. } = decode_metadata_waits(rows, Flavor::Mysql, "8.4.6").unwrap();
            assert!(pairs.iter().all(|pair| pair.mode.is_none() && pair.resource.as_deref() == Some(TABLE_FLUSH)));
            let named = pairs.into_iter().map(|pair| (pair.session, pair.blocking, pair.object));
            (BTreeSet::from_iter(named), unclear)
        };
        let items = Some("shop.items".to_owned());
        let mut rows = vec![
            on("shop.items", 1, OPENED, "GRANTED"),
            on("shop.orders", 1, OPENED, "GRANTED"),
            on("shop.items", 2, FLUSH, "PENDING"),
            on("shop.orders", 2, FLUSH, "PENDING"),
            on("shop.items", 3, OPEN, "PENDING"),
        ];
        assert_eq!(waits(&rows), (BTreeSet::from([(2, 1, None), (3, 1, items)]), false));

        // Another long SELECT: the FLUSH waits for both. This session has locks on both tables, and only one can be next.
        rows.push(on("shop.orders", 4, OPENED, "GRANTED"));
        rows.push(on("shop.orders", 3, OPEN, "PENDING"));
        assert_eq!(waits(&rows), (BTreeSet::from([(2, 1, None), (2, 4, None)]), false));
        rows.retain(|row| row.unsigned("session").unwrap() != Some(2));
        assert_eq!(waits(&rows), (BTreeSet::new(), true));

        // A FLUSH of some tables doesn't say of which.
        let some = [on("shop.orders", 5, MAYBE_FLUSH, "PENDING"), on("shop.orders", 1, OPENED, "GRANTED")];
        assert_eq!(waits(&some), (BTreeSet::from([(5, 1, None)]), false));
        let [first, second] = some;
        assert_eq!(waits(&[first, second, on("shop.orders", 4, OPENED, "GRANTED")]), (BTreeSet::new(), true));
    }

    #[test]
    fn only_a_release_that_lists_old_locks_is_asked_who_locked_a_table_for_reading() {
        for (version, asked) in [("8.0.46", false), ("8.4.6", false), ("5.7.44-log", true), ("10.6.24-MariaDB", true)] {
            let flavor = Flavor::of_version(version);
            let selected =
                selected_lock_query(flavor, version, SelectedLockFamily::Metadata { waiters: 2 }, 3).unwrap();
            assert!(selected.contains("OWNER_THREAD_ID IN (?,?)") && selected.ends_with(" LIMIT 3"), "{selected}");
            assert_eq!(
                selected.contains("IF(p.LOCK_TYPE='','SHARED_READ_ONLY',p.LOCK_TYPE) AS mode"),
                asked,
                "{version}"
            );
            for sql in [selected, contested_locks_sql(flavor, version)] {
                assert_eq!(sql.contains("EXTERNAL_LOCK='READ EXTERNAL'"), asked, "{version}");
                assert_eq!(sql.contains(TABLE_FLUSH), !version.contains("MariaDB"), "{version}");
                assert_eq!(sql.contains("OBJECT_NAME,COLUMN_NAME"), !asked, "{version}");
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
            "Another session has a lock on the same object, and the server's list doesn't show whether it is in the way \
             too. performance_schema.metadata_locks lists every lock."
        );
    }

    #[test]
    fn a_server_that_does_not_record_something_is_told_what_is_missing_and_how_to_switch_it_on() {
        let refusals = [
            (
                metadata_locks_not_listed(),
                "Culprit can't see here who has a lock on a whole table, or how long others wait for it. The server \
                 records that only while wait/lock/metadata/sql/mdl (performance_schema.setup_instruments) is on, and \
                 it's off. An administrator can switch it on now: UPDATE performance_schema.setup_instruments SET \
                 ENABLED='YES', TIMED='YES' WHERE NAME='wait/lock/metadata/sql/mdl'; A lock that somebody took before \
                 that stays invisible until it's released. To keep it on after a restart, put \
                 performance_schema_instrument='wait/lock/metadata/sql/mdl=ON' into the server's configuration. \
                 Culprit never switches it on by itself.",
            ),
            (
                metadata_locks_not_recorded(),
                "Culprit can't see here who has a lock on a whole table, or how long others wait for it. The server \
                 records that only if it started with performance_schema on, and it's off. Put these into the server's \
                 configuration, each on a line of its own: performance_schema=ON, \
                 performance_schema_instrument='wait/lock/metadata/sql/mdl=ON'. They take effect at the next start. \
                 Culprit never changes the configuration by itself.",
            ),
            (
                crate::activity::statements_not_recorded(),
                "Culprit can't see here which statement a session runs, so it doesn't say who blocks whom. The server \
                 records that only while global_instrumentation, thread_instrumentation, events_statements_current \
                 (performance_schema.setup_consumers) are all on, and one of them is off. An administrator can switch \
                 them on now: UPDATE performance_schema.setup_consumers SET ENABLED='YES' WHERE NAME IN \
                 ('global_instrumentation', 'thread_instrumentation', 'events_statements_current'); A statement that \
                 started before that stays invisible until it ends. To keep them on after a restart, put \
                 performance_schema_consumer_events_statements_current=ON into the server's configuration. Culprit \
                 never switches them on by itself.",
            ),
            (
                crate::workload::statements_not_counted(),
                "Culprit can't see here which statements ran, how often and for how long. The server counts them only \
                 while global_instrumentation, thread_instrumentation, statements_digest \
                 (performance_schema.setup_consumers) are all on, and one of them is off. An administrator can switch \
                 them on now: UPDATE performance_schema.setup_consumers SET ENABLED='YES' WHERE NAME IN \
                 ('global_instrumentation', 'thread_instrumentation', 'statements_digest'); The server counts only what \
                 runs after that. To keep them on after a restart, put performance_schema_consumer_statements_digest=ON \
                 into the server's configuration. Culprit never switches them on by itself.",
            ),
            (
                crate::reads::native::metadata::no_performance_schema(),
                "Culprit can't follow here what the sessions run, what they wait for and who blocks them. The server \
                 records what that takes only if it started with performance_schema on, and it's off. Put these into \
                 the server's configuration, each on a line of its own: performance_schema=ON, \
                 performance_schema_consumer_events_statements_current=ON, \
                 performance_schema_instrument='wait/lock/metadata/sql/mdl=ON'. They take effect at the next start. \
                 Culprit never changes the configuration by itself.",
            ),
        ];
        for (refusal, words) in refusals {
            assert!(refusal.is_worded());
            assert_eq!(refusal.message().render(), words);
            let shared = refusal.message().shared(culprit_mysql_portable::PROFILE.grammar()).unwrap();
            assert_eq!(shared.render(), words, "a shared copy says it too");
        }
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
