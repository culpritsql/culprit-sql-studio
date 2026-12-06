//! Foreground requests, process list and InnoDB lock observations. A native wait is not a query attribution.

use culprit_model::{Counter, EngineOwners, UtcInstant};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::label;

pub type MysqlActivityPoint = culprit_protocol::activity::ActivityPoint<
    crate::session_context::MysqlSessionContext,
    crate::metadata_locks::MysqlMetadataLockPoint,
>;

pub const SOURCE: &str = "mysql-current-activity";

const LOCK_WAIT_STATES: &[&str] = &[
    "Waiting for commit lock",
    "Waiting for table level lock",
    "Waiting for event metadata lock",
    "Waiting for global read lock",
    "Waiting for schema metadata lock",
    "Waiting for stored function metadata lock",
    "Waiting for stored procedure metadata lock",
    "Waiting for table metadata lock",
    "Waiting for trigger metadata lock",
];
pub fn waiting_on_lock(state: Option<&str>, native_owner: bool) -> Option<bool> {
    (native_owner || state.is_some_and(|state| LOCK_WAIT_STATES.iter().any(|known| state.eq_ignore_ascii_case(known))))
        .then_some(true)
}
pub const GENERATION_COLUMNS: &str = "t.THREAD_ID AS thread_id, t.TYPE AS thread_type,t.NAME AS thread_name,t.INSTRUMENTED AS instrumented,
        e.EVENT_ID AS event_id, e.TIMER_START AS timer_start, e.TIMER_WAIT AS elapsed_ps, e.END_EVENT_ID AS end_event_id,
        e.CURRENT_SCHEMA AS request_db, e.DIGEST AS query_hash,
        DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at";

/// Bind the database after establishing instrumentation on this session. The inclusion of a row
/// does not make the census complete unless the host also proves process-wide visibility.
pub fn instrumented_query(limit: u32) -> String {
    format!("/* culprit */ SELECT t.PROCESSLIST_ID AS id, t.PROCESSLIST_DB AS db,
        t.PROCESSLIST_USER AS user_name, t.PROCESSLIST_HOST AS host, t.PROCESSLIST_COMMAND AS command,
        t.PROCESSLIST_STATE AS state, t.PROCESSLIST_TIME AS seconds, {GENERATION_COLUMNS}
        FROM performance_schema.threads t LEFT JOIN performance_schema.events_statements_current e ON e.THREAD_ID=t.THREAD_ID
        WHERE t.TYPE='FOREGROUND' AND t.PROCESSLIST_ID<>CONNECTION_ID() AND t.PROCESSLIST_DB=?
          AND t.PROCESSLIST_COMMAND NOT IN ('Daemon','Binlog Dump','Binlog Dump GTID') LIMIT {limit}")
}

pub const PROCESSLIST: &str = "/* culprit */ SELECT p.ID AS id, p.USER AS user_name, p.HOST AS host, p.DB AS db,
    p.COMMAND AS command, p.TIME AS seconds, p.STATE AS state, p.INFO AS info,
    TIMESTAMPDIFF(MICROSECOND,tx.trx_started,NOW(6))/1000 AS trx_ms
    FROM information_schema.PROCESSLIST p
    LEFT JOIN information_schema.INNODB_TRX tx ON tx.trx_mysql_thread_id=p.ID
    WHERE p.ID<>CONNECTION_ID() AND p.COMMAND NOT IN ('Daemon','Binlog Dump','Binlog Dump GTID')
      AND p.USER<>'system user' AND p.DB=? LIMIT ?";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ActivityRow {
    pub database: String,
    pub session_id: Counter,
    pub native_thread_id: Option<Counter>,
    pub event_id: Option<Counter>,
    pub timer_start: Option<Counter>,
    pub observed_at: UtcInstant,
    pub actor: Option<String>,
    pub client: Option<String>,
    pub command: String,
    pub state: Option<String>,
    pub elapsed_seconds: Option<Counter>,
    pub transaction_ms: Option<f64>,
    pub statement: Option<String>,
}
impl ActivityRow {
    pub fn valid_for(&self, database: &str, instrumented: bool) -> bool {
        self.database == database
            && label(&self.database)
            && self.session_id.get() != 0
            && label(&self.command)
            && !matches!(self.command.as_str(), "Daemon" | "Binlog Dump" | "Binlog Dump GTID")
            && self.native_thread_id.is_none_or(|id| id.get() != 0)
            && (!instrumented || self.native_thread_id.is_some())
            && (self.event_id.is_none() || self.native_thread_id.is_some())
            && (self.timer_start.is_none() || self.event_id.is_some())
            && self.transaction_ms.is_none_or(|value| value.is_finite() && value >= 0.0)
    }
    pub fn lock_wait(&self, admitted_native_owner: bool) -> Option<bool> {
        waiting_on_lock(self.state.as_deref(), admitted_native_owner)
    }
    /// Share a separate projection so an opaque handle cannot become a native activity target.
    pub fn share(&self, mask_name: impl Fn(&str) -> String, opaque_handle: String) -> ActivitySummary {
        ActivitySummary {
            database: mask_name(&self.database),
            opaque_handle,
            observed_at: self.observed_at.clone(),
            idle: self.command == "Sleep",
            wait_on_lock: self.lock_wait(false),
            elapsed_seconds: self.elapsed_seconds,
            transaction_ms: self.transaction_ms,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ActivitySummary {
    pub database: String,
    pub opaque_handle: String,
    pub observed_at: UtcInstant,
    pub idle: bool,
    pub wait_on_lock: Option<bool>,
    pub elapsed_seconds: Option<Counter>,
    pub transaction_ms: Option<f64>,
}

pub const MYSQL_DATA_LOCKS: &str = "/* culprit */ SELECT REQUESTING_THREAD_ID, REQUESTING_EVENT_ID,
    BLOCKING_THREAD_ID, BLOCKING_EVENT_ID FROM performance_schema.data_lock_waits LIMIT ?";
pub const MARIADB_INNODB_LOCKS: &str = "/* culprit */ SELECT requesting_trx_id, blocking_trx_id
    FROM information_schema.INNODB_LOCK_WAITS LIMIT ?";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(tag = "format", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum LockWaitRow {
    Threads { waiter: Counter, waiter_event: Option<Counter>, blocker: Counter, blocker_event: Option<Counter> },
    Transactions { waiter: String, blocker: String },
}
impl LockWaitRow {
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Threads { waiter, blocker, .. } => waiter.get() != 0 && blocker.get() != 0 && waiter != blocker,
            Self::Transactions { waiter, blocker } => label(waiter) && label(blocker) && waiter != blocker,
        }
    }
}

#[cfg(test)]
#[test]
fn only_declared_native_lock_states_receive_a_positive() {
    for state in LOCK_WAIT_STATES {
        assert_eq!(waiting_on_lock(Some(state), false), Some(true), "{state}");
    }
}

/// One Performance Schema event belongs to a physical thread and its native timer generation.
pub fn activity_statement_identity(
    session: &culprit_model::NativeActivityIdentity,
    request: &culprit_model::NativeActivityIdentity,
) -> Option<culprit_model::NativeIdentity> {
    fn canonical(value: &str, nonzero: bool) -> bool {
        value.parse::<u64>().is_ok_and(|number| (!nonzero || number > 0) && number.to_string() == value)
    }
    if !canonical(&session.id, true)
        || !canonical(&session.generation, true)
        || !canonical(&request.id, true)
        || !canonical(&request.generation, false)
    {
        return None;
    }
    Some(
        culprit_model::NativeIdentity::new(culprit_model::plan::digest(
            format!("{}|{}|{}|{}", session.id, session.generation, request.id, request.generation).as_bytes(),
        ))
        .qualified("source", "performance_schema.events_statements_current")
        .qualified("basis", "thread-event-start"),
    )
}

/// Both exact live controls and explicit current-work reads retain the same native actor/statement projection.
pub fn selected_request_query(projection: &str, limit: usize) -> String {
    selected_query(projection, SelectedRows::Request, limit)
}
pub fn selected_participants_query(
    projection: &str,
    participants: usize,
    limit: usize,
) -> culprit_model::Result<String> {
    if participants == 0 || participants > culprit_protocol::MAX_BLOCKING_PARTICIPANTS as usize {
        return Err(crate::invalid());
    }
    Ok(selected_query(projection, SelectedRows::Participants(participants), limit))
}
enum SelectedRows {
    Request,
    Participants(usize),
}
fn selected_query(projection: &str, rows: SelectedRows, limit: usize) -> String {
    let (selection, database, include_idle_holders) = match rows {
        SelectedRows::Request => ("t.PROCESSLIST_ID=?".to_owned(), "t.PROCESSLIST_DB=? AND ", false),
        SelectedRows::Participants(count) => {
            (format!("t.PROCESSLIST_ID IN ({})", vec!["?"; count].join(",")), "", true)
        }
    };
    let live_statement =
        "(e.SQL_TEXT IS NULL OR (e.SQL_TEXT NOT LIKE '%/* culprit */%' AND e.SQL_TEXT NOT LIKE '%/* culprit:%'))";
    // A completed/idle statement is never acquiring SQL. Its session may nevertheless hold the exact native
    // grant sampled by the lock owner, including after a tagged fixture/control statement.
    let statement = if include_idle_holders {
        format!("(t.PROCESSLIST_COMMAND='Sleep' OR e.END_EVENT_ID IS NOT NULL OR {live_statement})")
    } else {
        live_statement.into()
    };
    format!("SELECT t.PROCESSLIST_ID AS id, t.PROCESSLIST_DB AS db,
        t.PROCESSLIST_USER AS user_name, t.PROCESSLIST_HOST AS host, t.PROCESSLIST_COMMAND AS command,
        t.PROCESSLIST_STATE AS state, t.PROCESSLIST_TIME AS seconds, {GENERATION_COLUMNS}, {projection}
        FROM performance_schema.threads t LEFT JOIN performance_schema.events_statements_current e ON e.THREAD_ID=t.THREAD_ID
        WHERE t.TYPE='FOREGROUND' AND {selection} AND t.PROCESSLIST_ID<>CONNECTION_ID()
          AND {database}t.PROCESSLIST_COMMAND NOT IN ('Daemon','Binlog Dump','Binlog Dump GTID')
          AND t.PROCESSLIST_USER<>'system user'
          AND {statement} LIMIT {limit}")
}

/// Performance Schema names encode their instrument class in the path. A lock protecting a redo
/// structure measures synchronization, even when its object name contains "redo".
pub fn wait_instrument(event: &str) -> Option<(culprit_model::waits::WaitClass, &'static str)> {
    use culprit_model::waits::WaitClass;
    let path = event.to_ascii_lowercase();
    let (class, category) = if path.starts_with("wait/synch/") {
        (WaitClass::Latch, "Latch")
    } else if path.starts_with("wait/lock/") {
        (WaitClass::Lock, "Lock")
    } else if path.starts_with("wait/io/file/innodb/innodb_log_file")
        || path.starts_with("wait/io/file/innodb/innodb_redo")
    {
        (WaitClass::Log, "Log")
    } else if path.starts_with("wait/io/file/") {
        (WaitClass::Io, "IO")
    } else if path.starts_with("wait/io/table/") {
        (WaitClass::Io, "Table IO")
    } else if path.starts_with("wait/io/socket/") {
        (WaitClass::Network, "Network")
    } else {
        return None;
    };
    Some((class, category))
}
pub fn wait_category(event: &str) -> &'static str {
    wait_instrument(event).map_or("Other", |(_, category)| category)
}
