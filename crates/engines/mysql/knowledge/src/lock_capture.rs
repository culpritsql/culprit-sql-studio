//! Describe the engine's lock recording settings and declared live/selected lock wait queries.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use culprit_check_kit::lock_advice::LockHolder;
use culprit_model::{
    Counter, NativeIdentity, Profile, Result, ServerInfo,
    catalog::Setting,
    catalog_key,
    error::{SourceRefusal, SwitchOn},
    format,
    i18n::{Message, MessageValue},
    message, t,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{ActivityWaitOwner, MAX_BLOCKING_PARTICIPANTS, TransactionWaitOwner};

use crate::{
    activity::{waiting_on_lock, waits_for_the_application},
    innodb_transactions::lists::{self, InnodbLists},
    invalid,
    metadata_locks::conflicts::{Effect, FLUSH, Listed, MAYBE_FLUSH, OPEN, OPENED, QUEUED, waits_for_flushed_tables},
    prepared_runs::PREPARED_RUN,
    reads::{Flavor, NativeEvidenceRow, row_enabled, row_integer, row_text},
};

pub(crate) mod queues;
mod row_holder;
pub(crate) mod status_holder;
pub(crate) mod table_queues;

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

/// InnoDB's open transactions and their sessions, which needs PROCESS. The `LIMIT` makes the server read the list once and
/// keep it: 5 to 7 ms with 3,000 of them on MariaDB, instead of 50.
fn transactions(lists: InnodbLists) -> String {
    let columns = "trx_id, trx_mysql_thread_id, trx_state, trx_requested_lock_id";
    format!("({} LIMIT 100000)", lists.select(columns, lists::TRANSACTIONS, None))
}

/// Whether the transaction `b`, in front of the wait `w` in InnoDB's own lists, is in front with the request that it waits for
/// itself. Whoever has the row can be waiting too, but for another one. So its state alone doesn't say it.
///
/// A transaction that shares the row and waits to change it has one name for both. It counts as one that waits: whoever
/// keeps it from its change has the row as well.
pub(super) const ONLY_REQUESTS_IT: &str = "COALESCE(b.trx_requested_lock_id=w.blocking_lock_id,0)";

/// Every session with its number and with what the process list says that it does.
pub(crate) const SESSIONS: &str = "(SELECT THREAD_ID,PROCESSLIST_ID,PROCESSLIST_COMMAND,PROCESSLIST_STATE FROM performance_schema.threads WHERE PROCESSLIST_ID>0 LIMIT 100000)";

/// What the lock `b` is on. Nothing if it's the only one of its kind, like the one of `FLUSH TABLES WITH READ LOCK`.
///
/// These lists have the names as [`BINARY`](crate::names). Else whoever has `Stock` or the same table of `Shop` open is in the way of
/// everybody who waits for `shop.stock`.
const OBJECT: &str = "CONVERT(CONCAT_WS('.',NULLIF(b.exact_db,''),NULLIF(b.exact_name,'')) USING utf8mb4)";

/// Which tables each session has open, and since which of its events.
const OPEN_TABLES: &str = "(SELECT OWNER_THREAD_ID AS thread,CAST(OBJECT_SCHEMA AS BINARY) AS exact_db,CAST(OBJECT_NAME AS BINARY) AS exact_name,MIN(OWNER_EVENT_ID) AS opened FROM performance_schema.table_handles WHERE OWNER_THREAD_ID>0 GROUP BY thread,exact_db,exact_name LIMIT 1000000)";

/// On which tables each session has a lock without having them open. With 400 sessions that wait for a flushed table, a join
/// of the two lists took MySQL 5.7 0.3 s, and this one 16 ms.
const LOCKED_AND_NOT_OPEN: &str = "(SELECT thread,exact_db,exact_name FROM (SELECT OWNER_THREAD_ID AS thread,CAST(OBJECT_SCHEMA AS BINARY) AS exact_db,CAST(OBJECT_NAME AS BINARY) AS exact_name,0 AS is_open FROM performance_schema.metadata_locks WHERE OBJECT_TYPE='TABLE' AND LOCK_STATUS='GRANTED'
 UNION ALL SELECT OWNER_THREAD_ID,CAST(OBJECT_SCHEMA AS BINARY),CAST(OBJECT_NAME AS BINARY),1 FROM performance_schema.table_handles WHERE OWNER_THREAD_ID>0) known GROUP BY thread,exact_db,exact_name HAVING MAX(is_open)=0 LIMIT 1000000)";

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
 UNION ALL SELECT '{TABLE_FLUSH}',exact_db,exact_name,thread,'{OPENED}','GRANTED' FROM {OPEN_TABLES} o"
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
 UNION ALL SELECT '{TABLE_FLUSH}',l.exact_db,l.exact_name,l.thread,'{OPEN}','PENDING' FROM {waiting} w
 JOIN {LOCKED_AND_NOT_OPEN} l ON l.thread=w.thread WHERE NOT w.flushes
 UNION ALL SELECT DISTINCT '{TABLE_FLUSH}',o.exact_db,o.exact_name,w.thread,IF(w.every_table AND s.TIMER_START<w.began,'{FLUSH}','{MAYBE_FLUSH}'),'PENDING' FROM {waiting} w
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
        "SELECT OBJECT_TYPE AS kind,CAST(COALESCE(OBJECT_SCHEMA,'') AS BINARY) AS exact_db,CAST(CONCAT_WS('.',OBJECT_NAME{column}) AS BINARY) AS exact_name,OWNER_THREAD_ID,LOCK_TYPE,LOCK_STATUS FROM performance_schema.metadata_locks{selected}"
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
 LEFT JOIN (SELECT OWNER_THREAD_ID AS thread,CAST(OBJECT_SCHEMA AS BINARY) AS exact_db,CAST(OBJECT_NAME AS BINARY) AS exact_name,MIN(OWNER_EVENT_ID) AS opened FROM performance_schema.table_handles WHERE EXTERNAL_LOCK='READ EXTERNAL' GROUP BY thread,exact_db,exact_name LIMIT 100000) r ON r.thread=b.OWNER_THREAD_ID AND r.exact_db=b.exact_db AND r.exact_name=b.exact_name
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
 JOIN {all} b ON b.kind=p.kind AND b.exact_db=p.exact_db AND b.exact_name=p.exact_name AND b.OWNER_THREAD_ID<>p.OWNER_THREAD_ID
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
        "SELECT bt.PROCESSLIST_ID AS session,b.OWNER_THREAD_ID AS thread,b.kind AS resource,{OBJECT} AS object,{lock} AS mode,b.LOCK_STATUS AS status
 FROM (SELECT DISTINCT kind,exact_db,exact_name FROM {requests} r LIMIT 1000000) p
 JOIN {all} b ON b.kind=p.kind AND b.exact_db=p.exact_db AND b.exact_name=p.exact_name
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

/// The newest first. What a client prepared has no text before MySQL 9.7 and on MariaDB, and it's the last one all the same.
///
/// Without `USE INDEX ()`, MySQL 8 finds the last statement of an ended session for a new one that got its memory and has sent
/// nothing yet. It compares the threads only if it reads the whole list.
pub fn last_statements_sqls() -> [String; 2] {
    [("current s USE INDEX ()", ""), ("history s", " ORDER BY s.THREAD_ID, s.EVENT_ID DESC")].map(|(list, order)| {
        format!(
            "SELECT t.PROCESSLIST_ID AS id, s.MYSQL_ERRNO AS error, s.LOCK_TIME AS lock_time, s.SQL_TEXT AS sql_text
               FROM performance_schema.events_statements_{list}
               JOIN performance_schema.threads t ON t.THREAD_ID = s.THREAD_ID
              WHERE t.PROCESSLIST_COMMAND = 'Sleep'
                AND (s.SQL_TEXT IS NOT NULL OR s.EVENT_NAME = '{PREPARED_RUN}'){order}"
        )
    })
}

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

/// Who is in front of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Blocker {
    Session(u64),
    /// A transaction in which no session works, by the number that InnoDB gave it.
    Transaction {
        id: u64,
        owner: TransactionWaitOwner,
    },
}

impl Blocker {
    /// A number alone would look like one of a session.
    pub fn name(self) -> String {
        match self {
            Self::Session(id) => id.to_string(),
            Self::Transaction { id, .. } => format!("trx {id}"),
        }
    }

    /// `thread` tells two sessions apart that had the same number.
    pub fn owner(self, thread: Option<u64>) -> ActivityWaitOwner {
        match self {
            Self::Session(id) => {
                ActivityWaitOwner::Session { id: id.to_string(), generation: thread.map(|thread| thread.to_string()) }
            }
            Self::Transaction { owner, .. } => ActivityWaitOwner::Transaction { native_id: self.name(), owner },
        }
    }

    /// `None` if the server's list has nobody for the lock, or names the session that waits for it. The transaction can
    /// have ended while the server put its lists together.
    fn decode(row: &impl NativeEvidenceRow, waiter: u64) -> Result<Option<Self>> {
        Ok(Self::named_by(row)?.filter(|blocker| *blocker != Self::Session(waiter)))
    }

    /// Whoever the answer names, also if that is the session that waits.
    fn named_by(row: &impl NativeEvidenceRow) -> Result<Option<Self>> {
        match row.unsigned("blocking")? {
            None => return Ok(None),
            Some(0) => {}
            Some(session) => return Ok(Some(Self::Session(session))),
        }
        let Some(id) = row.unsigned("blocking_transaction_id")?.filter(|id| *id > 0) else { return Ok(None) };
        // After a crash, the server ends what was open then. Whatever else has no session was prepared.
        let state = row.native_text("blocking_transaction_state")?;
        let rolls_back = state.is_some_and(|state| state.eq_ignore_ascii_case("ROLLING BACK"));
        let owner = if rolls_back { TransactionWaitOwner::Recovery } else { TransactionWaitOwner::Prepared };
        Ok(Some(Self::Transaction { id, owner }))
    }
}

#[derive(Clone)]
pub struct LockPair {
    pub session: u64,
    /// `None` if the server doesn't say.
    pub blocking: Option<Blocker>,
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
        let blocking = Some(Blocker::Session(blocking));
        Self { session, blocking, mode: None, resource: None, object: None, index: None, identified_resource: None }
    }

    /// What one line of a long queue says. `None` if the server has nobody for this session.
    pub(crate) fn behind(session: u64, ahead: Option<&queues::AheadOf>) -> Self {
        let blocking = ahead.and_then(|ahead| ahead.blocker).filter(|blocker| *blocker != Blocker::Session(session));
        Self {
            session,
            blocking,
            mode: None,
            resource: ahead.and_then(|ahead| ahead.kind.clone()),
            object: ahead.and_then(|ahead| ahead.object.clone()),
            index: ahead.and_then(|ahead| ahead.index.clone()),
            identified_resource: ahead.and_then(queues::AheadOf::resource).filter(ObservedWaitResource::is_valid),
        }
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

/// The numbers of both sessions, as their transactions have them.
const NUMBERS: [&str; 2] = ["r.trx_mysql_thread_id", "b.trx_mysql_thread_id"];

/// Where a server lists who waits for a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowLockList {
    /// `performance_schema.data_lock_waits` of MySQL from 8.0 on.
    PerformanceSchema,
    /// `information_schema.INNODB_LOCK_WAITS` of MariaDB and MySQL 5.7.
    InnoDb,
}

impl RowLockList {
    pub fn of(flavor: Flavor, version: &str) -> Self {
        let has_data_locks = flavor == Flavor::Mysql && flavor.version_at_least(version, [8, 0, 0]);
        if has_data_locks { Self::PerformanceSchema } else { Self::InnoDb }
    }

    /// Whether these waits, and whose the locks are, come from InnoDB's copy. Then a look right after another one sees
    /// nothing new. MySQL 8 lists both as they are at that moment. Beside them, its copy only says that a transaction has no
    /// session, or confirms the session that the locks name.
    pub(crate) fn is_a_copy(self) -> bool {
        self == Self::InnoDb
    }

    /// Only the servers that have no other list of the locks make everybody wait while they make InnoDB's.
    pub(crate) fn lists(self, flavor: Flavor) -> InnodbLists {
        match self {
            Self::PerformanceSchema => InnodbLists::Cheap,
            Self::InnoDb => InnodbLists::Dear(flavor),
        }
    }

    /// Every session that waits for a row, and who is in front of it.
    pub fn sql(self, flavor: Flavor) -> String {
        match self {
            // InnoDB copies its transactions for `INNODB_TRX`, and keeps that copy for as long as somebody reads it more
            // often than every 100 ms. The list of the waits is always new. So a session can wait whose transaction isn't in
            // the copy yet. Then the thread that asked for the lock says whose it is. The copy can also have a session that
            // left. If its transaction only read, InnoDB may have given the number to somebody else's since.
            Self::PerformanceSchema => {
                let threads = "
  LEFT JOIN performance_schema.threads wt ON wt.THREAD_ID = w.REQUESTING_THREAD_ID
  LEFT JOIN performance_schema.threads bt ON bt.PROCESSLIST_ID = b.trx_mysql_thread_id
 WHERE COALESCE(r.trx_mysql_thread_id, wt.PROCESSLIST_ID) IS NOT NULL";
                let sessions = [
                    "COALESCE(r.trx_mysql_thread_id, wt.PROCESSLIST_ID)",
                    "IF(b.trx_mysql_thread_id = 0, 0, bt.PROCESSLIST_ID)",
                ];
                self.select(flavor, sessions, "", threads)
            }
            Self::InnoDb => {
                let lists = self.lists(flavor);
                let pairs = format!("({}) f", self.select(flavor, NUMBERS, "", ""));
                let (from, only) = lists.told(&pairs, "f.session", "TRUE");
                format!("SELECT f.*{waiting} FROM {from} WHERE {only}", waiting = lists.waiting_column())
            }
        }
    }

    /// A transaction says whose it is. The thread beside a lock on MySQL 8 is only the one that made the entry: a row that
    /// somebody inserts has none until the first other session waits for it, and that session's thread then makes the
    /// entry of the lock that it waits for.
    ///
    /// Lock IDs are opaque. Never read their parts, and never ask for `LOCK_DATA`, which has the values of a key.
    fn select(self, flavor: Flavor, [session, blocking]: [&str; 2], columns: &str, joins: &str) -> String {
        let lists = self.lists(flavor);
        let transactions = transactions(lists);
        let (lock, waits) = match self {
            Self::PerformanceSchema => (
                "l.LOCK_MODE AS mode, l.LOCK_TYPE AS resource, CONCAT(l.OBJECT_SCHEMA, '.', l.OBJECT_NAME) AS object,
       l.INDEX_NAME AS index_name, l.ENGINE_LOCK_ID AS native_lock_id, l.ENGINE AS native_engine",
                format!(
                    "performance_schema.data_lock_waits w
  JOIN performance_schema.data_locks l ON l.ENGINE_LOCK_ID = w.REQUESTING_ENGINE_LOCK_ID AND l.ENGINE = w.ENGINE
  LEFT JOIN {transactions} r ON r.trx_id = w.REQUESTING_ENGINE_TRANSACTION_ID
  LEFT JOIN {transactions} b ON b.trx_id = w.BLOCKING_ENGINE_TRANSACTION_ID"
                ),
            ),
            Self::InnoDb => (
                "l.lock_mode AS mode, l.lock_type AS resource, REPLACE(l.lock_table, '`', '') AS object,
       l.lock_index AS index_name, w.requested_lock_id AS native_lock_id, 'INNODB' AS native_engine",
                format!(
                    "({waits} LIMIT 100000) w
  JOIN {transactions} r ON r.trx_requested_lock_id = w.requested_lock_id
  LEFT JOIN {transactions} b ON b.trx_id = w.blocking_trx_id AND w.blocking_trx_id <> 0
  LEFT JOIN ({locks} LIMIT 100000) l ON l.lock_id = w.requested_lock_id",
                    waits =
                        lists.select("requested_lock_id, blocking_trx_id, blocking_lock_id", lists::LOCK_WAITS, None),
                    locks = lists.select("lock_id, lock_mode, lock_type, lock_table, lock_index", lists::LOCKS, None),
                ),
            ),
        };
        format!(
            "SELECT {session} AS session, {blocking} AS blocking,
       b.trx_id AS blocking_transaction_id, b.trx_state AS blocking_transaction_state, {lock}{columns}
  FROM {waits}{joins}"
        )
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
    let session = row_integer(row, "session")?;
    Ok(LockPair {
        session,
        blocking: Blocker::decode(row, session)?,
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
    /// Whether it does so in `GET_LOCK()`. A server says who has the lock with a certain name.
    pub owner_in_get_lock: bool,
    /// Whether it's only in front with its own request for the row, so that somebody else has it.
    pub owner_waits_for_a_row: bool,
    pub blocker: Blocker,
    pub waiter_thread: u64,
    /// `None` for a transaction in which no session works.
    pub owner_thread: Option<u64>,
    pub waiter_transaction: Option<String>,
    pub owner_transaction: Option<String>,
    /// For how long the transaction in front has been open, where the server says so beside the lock.
    pub owner_transaction_ms: Option<Counter>,
}

impl SelectedLockEdge {
    /// The number and the thread of the session that waits.
    pub fn waiter(&self) -> (u64, u64) {
        (self.pair.session, self.waiter_thread)
    }
    /// The same of the session in front of it. `None` for a transaction in which no session works.
    pub fn session_in_front(&self) -> Option<(u64, u64)> {
        match self.blocker {
            Blocker::Session(id) => self.owner_thread.map(|thread| (id, thread)),
            Blocker::Transaction { .. } => None,
        }
    }
    pub fn owner(&self) -> ActivityWaitOwner {
        self.blocker.owner(self.owner_thread)
    }
    pub fn front(&self) -> Front<'_> {
        let object = self.pair.object.as_deref();
        Front { waiting: self.pair.session, front: self.blocker, object, listed: self.proof == Proof::Listed }
    }
    pub fn same_point(&self, other: &Self) -> bool {
        self.in_front == other.in_front
            && self.pair.session == other.pair.session
            && self.blocker == other.blocker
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
        SelectedLockFamily::Data => Ok(RowLockList::of(flavor, version).selected_sql(flavor, lookahead)),
    }
}

/// Whether a row says that somebody is in front of the session. If nobody is, there can be a row with only the numbers of the
/// list.
pub fn has_edge(row: &impl NativeEvidenceRow) -> Result<bool> {
    Ok(row.unsigned("session")?.is_some())
}

/// `None` if the server doesn't say who has the lock.
pub fn decode_selected_edge(
    row: &impl NativeEvidenceRow,
    flavor: Flavor,
    version: &str,
    family: SelectedLockFamily,
) -> Result<Option<SelectedLockEdge>> {
    let mut pair = decode_lock_row(row)?;
    let waiter_thread = row_integer(row, "requesting_native_thread")?;
    if !is_session(pair.session) || waiter_thread == 0 {
        return Err(invalid());
    }
    let Some(blocker) = pair.blocking else { return Ok(None) };
    let owner_thread = match blocker {
        Blocker::Transaction { .. } => None,
        Blocker::Session(id) if !is_session(id) => return Err(invalid()),
        Blocker::Session(_) => match row.unsigned("blocking_native_thread")? {
            Some(0) => return Err(invalid()),
            Some(thread) => Some(thread),
            // It ended while the server put its lists together.
            None => return Ok(None),
        },
    };
    let transaction = |name| row.unsigned(name).map(|value| value.map(|value| value.to_string()));
    let (waiter_transaction, owner_transaction, (in_front, listed)) = match family {
        SelectedLockFamily::Metadata { .. } => (None, None, decode_in_front(row, Listed::of(flavor, version))?),
        SelectedLockFamily::Data => (
            transaction("requesting_transaction_id")?,
            transaction("blocking_transaction_id")?,
            (InFront::HasTheLock, true),
        ),
    };
    if matches!(family, SelectedLockFamily::Metadata { .. }) {
        let (kind, request) = (pair.resource.take().ok_or_else(invalid)?, pair.mode.take().ok_or_else(invalid)?);
        [pair.resource, pair.object, pair.mode] = awaited(kind, pair.object.take(), &request);
    }
    let (owner_transaction_ms, owner_waits_for_a_row) = match family {
        SelectedLockFamily::Metadata { .. } => (None, false),
        SelectedLockFamily::Data => {
            let age = row.unsigned("blocking_transaction_ms")?;
            (age.map(Counter::new), row.unsigned("waits_too")? == Some(1))
        }
    };
    let state = row.native_text("blocker_state")?;
    let owner_in_get_lock = state.as_deref().is_some_and(waits_for_the_application);
    let owner_waits =
        in_front == InFront::ComesFirst || owner_in_get_lock || waiting_on_lock(state.as_deref(), false).is_some();
    let proof = if listed { Proof::Listed } else { Proof::Unclear };
    Ok(Some(SelectedLockEdge {
        pair,
        in_front,
        proof,
        owner_waits,
        owner_in_get_lock,
        owner_waits_for_a_row,
        blocker,
        waiter_thread,
        owner_thread,
        waiter_transaction,
        owner_transaction,
        owner_transaction_ms,
    }))
}

fn is_session(id: u64) -> bool {
    (1..=u64::from(u32::MAX)).contains(&id)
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
    pub front: Blocker,
    pub object: Option<&'a str>,
    /// Whether the two locks say so.
    pub listed: bool,
}

/// How it is known of each of them. Somebody has to be in the way of a request that waits, so the only one that can be is
/// likely to be the one. A request waits for one object. If others are in the way on several, nobody knows on which.
pub fn proofs(fronts: &[Front<'_>]) -> Vec<Proof> {
    let mut alone = HashMap::<u64, (Option<Blocker>, Option<Option<&str>>)>::new();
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

/// A session, and the thread that tells it from an earlier one with the same number.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Party {
    session: u64,
    thread: Option<u64>,
}

/// Everybody with the same lock, or with the same request, on the same object. A lock has its status and its type.
type Contested = BTreeMap<(String, Option<String>), BTreeMap<(String, String), Vec<Party>>>;

/// The answer of [`contested_locks_sql`], by what the locks are on.
fn by_object<'r, R: NativeEvidenceRow + 'r>(rows: impl IntoIterator<Item = &'r R>) -> Result<Contested> {
    let mut objects = Contested::new();
    for row in rows {
        let text = |name| row.native_text(name)?.ok_or_else(invalid);
        let locks = objects.entry((text("resource")?, row.native_text("object")?)).or_default();
        let party = Party { session: row_integer(row, "session")?, thread: row.unsigned("thread")? };
        locks.entry((text("status")?, text("mode")?)).or_default().push(party);
    }
    Ok(objects)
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
    let objects = by_object(rows)?;
    let mut waits = Vec::<(LockPair, u64, bool)>::new();
    for ((kind, object), locks) in &objects {
        for ((_, request), waiting) in locks.iter().filter(|((status, _), _)| status == "PENDING") {
            let mut fronts = BTreeMap::<u64, bool>::new();
            for ((status, lock), others) in locks {
                if let Some((_, certain)) = in_front(listed, status, lock, request)? {
                    others.iter().for_each(|other| *fronts.entry(other.session).or_default() |= certain);
                }
            }
            for &Party { session, .. } in waiting {
                let others = fronts.iter().filter(|(front, _)| **front != session);
                waits.extend(others.map(|(&blocking, &certain)| {
                    let [resource, object, mode] = awaited(kind.clone(), object.clone(), request);
                    let on = LockPair { resource, object, mode, ..LockPair::between(session, blocking) };
                    (on, blocking, certain)
                }));
            }
        }
    }
    let fronts = waits.iter().map(|(pair, blocking, listed)| Front {
        waiting: pair.session,
        front: Blocker::Session(*blocking),
        object: pair.object.as_deref(),
        listed: *listed,
    });
    let proofs = proofs(&fronts.collect::<Vec<_>>());
    let (mut named, mut likely) = (Vec::new(), BTreeSet::new());
    let (mut in_the_way, mut unclear) = (HashSet::new(), HashSet::new());
    for ((pair, blocking, _), proof) in waits.into_iter().zip(proofs) {
        match proof {
            Proof::Unclear => {
                unclear.insert(blocking);
                continue;
            }
            Proof::OnlyCandidate => {
                likely.insert(pair.session);
            }
            Proof::Listed => {}
        }
        in_the_way.insert(blocking);
        named.push(pair);
    }
    Ok(MetadataWaits { pairs: named, likely, unclear: !unclear.is_subset(&in_the_way) })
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
    use crate::reads::session::{Rec, Value};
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
            let has_locks = list == RowLockList::PerformanceSchema;
            assert_eq!(sql.contains("performance_schema.data_lock_waits w"), has_locks, "{version}: {sql}");
            assert_eq!(sql.contains("w.BLOCKING_ENGINE_TRANSACTION_ID"), has_locks, "{version}: {sql}");
            assert_eq!(sql.matches('?').count(), 1, "{version}: {sql}");
            assert!(
                sql.contains("ORDER BY waits_too LIMIT 3") && sql.ends_with("ORDER BY f.waits_too"),
                "{version}: {sql}"
            );
            for sql in [sql, list.sql(flavor)] {
                assert!(!sql.contains("BLOCKING_THREAD_ID"), "{version}: {sql}");
                assert!(!sql.contains("LOCK_DATA"), "{version}: a key's values stay on the server");
            }
        }
    }

    /// Tried on MySQL 8.0 and 8.4 while another tool read `INNODB_TRX` every 10 ms. Its rows were older than the waits then.
    #[test]
    fn an_old_copy_of_the_transactions_hides_nobody_who_waits_and_names_nobody_who_left() {
        let list = RowLockList::PerformanceSchema.sql(Flavor::Mysql);
        assert!(list.contains("LEFT JOIN (SELECT trx_id, trx_mysql_thread_id, trx_state, trx_requested_lock_id FROM information_schema.INNODB_TRX LIMIT 100000) r ON r.trx_id = w.REQUESTING_ENGINE_TRANSACTION_ID"));
        assert!(list.contains("COALESCE(r.trx_mysql_thread_id, wt.PROCESSLIST_ID) AS session"));
        assert!(list.contains("LEFT JOIN performance_schema.threads wt ON wt.THREAD_ID = w.REQUESTING_THREAD_ID"));
        // A session that began another transaction isn't the owner because of its old one: only the number of the
        // transaction finds it. And only a session that is still there is named.
        assert!(list.contains(" b ON b.trx_id = w.BLOCKING_ENGINE_TRANSACTION_ID"));
        assert!(list.contains("IF(b.trx_mysql_thread_id = 0, 0, bt.PROCESSLIST_ID) AS blocking"));
        assert!(list.contains("LEFT JOIN performance_schema.threads bt ON bt.PROCESSLIST_ID = b.trx_mysql_thread_id"));
        let owner_is_missing = decode_lock_row(&row_wait(Value::Null, Value::Null, "")).unwrap();
        assert_eq!((owner_is_missing.session, owner_is_missing.blocking), (7, None));
        let owner_left = decode_lock_row(&row_wait(Value::Null, 562_948_594_417_664u64, "RUNNING")).unwrap();
        assert_eq!((owner_left.session, owner_left.blocking), (7, None));
    }

    /// Session 7 waits for a row, and the server says this about the transaction that has it.
    fn row_wait(blocking: impl Into<Value>, id: impl Into<Value>, state: &str) -> Rec {
        Rec::from_values(vec![
            ("session", 7u64.into()),
            ("blocking", blocking.into()),
            ("blocking_transaction_id", id.into()),
            ("blocking_transaction_state", state.into()),
            ("requesting_transaction_id", 1944u64.into()),
            ("requesting_native_thread", 70u64.into()),
            ("blocking_native_thread", 60u64.into()),
            ("mode", "X,REC_NOT_GAP".into()),
            ("resource", "RECORD".into()),
            ("object", "shop.items".into()),
            ("index_name", "PRIMARY".into()),
            ("native_lock_id", Value::Null),
            ("native_engine", Value::Null),
            ("blocker_state", Value::Null),
            ("blocking_transaction_ms", Value::Null),
            ("waits_too", 0u64.into()),
        ])
    }

    /// The names are the server's, and 1943 is also a number that a session can have.
    #[test]
    fn a_row_is_held_by_a_session_or_by_a_transaction_without_one_and_never_by_the_one_that_waits() {
        let blocker = |row: Rec| decode_lock_row(&row).unwrap().blocking;
        let without = |owner| Some(Blocker::Transaction { id: 1943, owner });
        for (row, expected, name) in [
            (row_wait(6u64, 1943u64, "RUNNING"), Some(Blocker::Session(6)), "6"),
            (row_wait(0u64, 1943u64, "RUNNING"), without(TransactionWaitOwner::Prepared), "trx 1943"),
            (row_wait(0u64, 1943u64, "ROLLING BACK"), without(TransactionWaitOwner::Recovery), "trx 1943"),
            (row_wait(7u64, 1944u64, "LOCK WAIT"), None, ""),
            (row_wait(Value::Null, Value::Null, ""), None, ""),
            (row_wait(0u64, 0u64, "RUNNING"), None, ""),
        ] {
            let found = blocker(row);
            assert_eq!(found, expected);
            assert_eq!(found.map(Blocker::name).unwrap_or_default(), name);
        }
        let edge = |row: Rec| decode_selected_edge(&row, Flavor::Mysql, "8.4.6", SelectedLockFamily::Data).unwrap();
        assert_eq!(edge(row_wait(6u64, 1943u64, "RUNNING")).unwrap().session_in_front(), Some((6, 60)));
        let prepared = edge(row_wait(0u64, 1943u64, "RUNNING")).unwrap();
        assert_eq!((prepared.session_in_front(), prepared.owner_thread), (None, None));
        let expected =
            ActivityWaitOwner::Transaction { native_id: "trx 1943".into(), owner: TransactionWaitOwner::Prepared };
        assert_eq!(prepared.owner(), expected);
        assert!(edge(row_wait(7u64, 1944u64, "LOCK WAIT")).is_none(), "nobody waits for itself");
        let ended = row_wait(6u64, 1943u64, "RUNNING").with_fields(&[("blocking_native_thread", Value::Null)]);
        assert!(edge(ended).is_none(), "it ended while the server put its lists together");
    }

    /// A lock on a table, or a request for one.
    pub(super) fn listed(session: u64, mode: &str, status: &str) -> Rec {
        Rec::from_values(vec![
            ("session", session.into()),
            ("thread", (100 + session).into()),
            ("resource", "TABLE".into()),
            ("object", "shop.items".into()),
            ("mode", mode.into()),
            ("status", status.into()),
        ])
    }

    fn in_front_of_it(pair: &LockPair) -> u64 {
        match pair.blocking {
            Some(Blocker::Session(id)) => id,
            _ => panic!("every metadata lock has a session"),
        }
    }

    fn table_waits(rows: &[Rec], version: &str) -> (Vec<(u64, u64)>, bool) {
        let MetadataWaits { pairs, unclear, .. } =
            decode_metadata_waits(rows, Flavor::of_version(version), version).unwrap();
        (pairs.iter().map(|pair| (pair.session, in_front_of_it(pair))).collect(), unclear)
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
            assert_eq!(pairs.iter().map(in_front_of_it).collect::<Vec<_>>(), [6], "{version} {holder}");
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
            let named = pairs.iter().map(|pair| {
                (pair.session, in_front_of_it(pair), pair.resource.as_deref().unwrap(), pair.object.as_deref())
            });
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
            let named = pairs.into_iter().map(|pair| (pair.session, in_front_of_it(&pair), pair.object));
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
