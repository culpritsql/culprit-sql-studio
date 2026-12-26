//! Describe the engine's lock recording settings and declared live/selected lock wait queries.

use std::collections::{HashMap, HashSet};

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

/// sys reports candidate metadata-lock pairs. Keep only exclusive conflicts.
pub const METADATA_LOCK_WAITS_SQL: &str = "SELECT CAST(waiting_pid AS CHAR) AS session,
       CAST(blocking_pid AS CHAR) AS blocking, waiting_lock_type AS mode, 'METADATA' AS resource,
       CONCAT(object_schema, '.', object_name) AS object, NULL AS index_name,
       NULL AS native_lock_id, NULL AS native_engine
  FROM sys.schema_table_lock_waits WHERE waiting_pid <> blocking_pid
   AND (waiting_lock_type = 'EXCLUSIVE' OR blocking_lock_type = 'EXCLUSIVE')";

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

#[derive(Debug, PartialEq, Eq)]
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
    Data,
    Metadata,
}

#[derive(Clone)]
pub struct SelectedLockEdge {
    pub pair: LockPair,
    pub waiter_thread: u64,
    pub owner_thread: u64,
    pub waiter_transaction: Option<String>,
    pub owner_transaction: Option<String>,
}

impl SelectedLockEdge {
    pub fn same_point(&self, other: &Self) -> bool {
        self.pair.session == other.pair.session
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
        SelectedLockFamily::Metadata => Ok(format!(
            "SELECT wt.PROCESSLIST_ID AS session,bt.PROCESSLIST_ID AS blocking,p.LOCK_TYPE AS mode,'METADATA' AS resource,CONCAT(p.OBJECT_SCHEMA,'.',p.OBJECT_NAME) AS object,NULL AS index_name,NULL AS native_lock_id,NULL AS native_engine,p.OWNER_THREAD_ID AS requesting_native_thread,g.OWNER_THREAD_ID AS blocking_native_thread
 FROM performance_schema.metadata_locks p JOIN performance_schema.metadata_locks g ON g.OBJECT_TYPE=p.OBJECT_TYPE AND g.OBJECT_SCHEMA=p.OBJECT_SCHEMA AND g.OBJECT_NAME=p.OBJECT_NAME AND g.LOCK_STATUS='GRANTED'
 JOIN performance_schema.threads wt ON wt.THREAD_ID=p.OWNER_THREAD_ID JOIN performance_schema.threads bt ON bt.THREAD_ID=g.OWNER_THREAD_ID
 WHERE p.OWNER_THREAD_ID=? AND p.OBJECT_TYPE='TABLE' AND p.LOCK_STATUS='PENDING' AND p.OWNER_THREAD_ID<>g.OWNER_THREAD_ID
 AND (p.LOCK_TYPE='EXCLUSIVE' OR g.LOCK_TYPE='EXCLUSIVE') AND wt.PROCESSLIST_ID>0 AND bt.PROCESSLIST_ID>0 LIMIT {lookahead}"
        )),
        SelectedLockFamily::Data => RowLockList::of(flavor, version).selected_sql(lookahead),
    }
}

pub fn decode_selected_edge(
    row: &impl NativeEvidenceRow,
    list: RowLockList,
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
    let (waiter_transaction, owner_transaction) = match family {
        SelectedLockFamily::Metadata => (None, None),
        SelectedLockFamily::Data => {
            (transaction("requesting_transaction_id")?, transaction("blocking_transaction_id")?)
        }
    };
    if matches!(family, SelectedLockFamily::Data)
        && list == RowLockList::InnoDb
        && owner_transaction.as_deref().is_none_or(|id| id == "0")
    {
        return Err(invalid());
    }
    Ok(SelectedLockEdge { pair, waiter_thread, owner_thread, waiter_transaction, owner_transaction })
}

pub fn metadata_instrument_off() -> String {
    t!("provider.mysql.locks.metadata_instrument_off")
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
