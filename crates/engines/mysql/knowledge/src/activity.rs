//! Foreground requests, process list, open transactions and InnoDB lock observations. A native wait is not a query attribution.

use culprit_model::{
    ClientName, Counter, EngineOwners, MaintenanceKind, UtcInstant, catalog_key,
    error::{SourceRefusal, SwitchOn},
};
use culprit_mysql_portable::LOCK_WAIT_STATES;
use culprit_protocol::activity::FIRST_OF_EACH_KIND;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    innodb_transactions::{self, lists::InnodbLists},
    label,
};

pub type MysqlActivityPoint = culprit_protocol::activity::ActivityPoint<
    crate::session_context::MysqlSessionContext,
    crate::metadata_locks::MysqlMetadataLockPoint,
>;

pub const SOURCE: &str = "mysql-current-activity";

/// "The thread is going to request or is waiting for an advisory lock requested with a `GET_LOCK()` call." An application
/// can queue with it on purpose, so a poll doesn't call it blocked.
/// <https://dev.mysql.com/doc/refman/8.4/en/general-thread-states.html>
const APPLICATION_LOCK_STATE: &str = "User lock";

pub(crate) fn waits_for_the_application(state: &str) -> bool {
    state.eq_ignore_ascii_case(APPLICATION_LOCK_STATE)
}

/// "The thread has invoked a `SLEEP()` call." MariaDB has the same state.
/// <https://dev.mysql.com/doc/refman/8.4/en/general-thread-states.html>
pub const OWN_PAUSE_STATE: &str = "User sleep";

/// "The server is writing a packet to the client." It stays there while the client doesn't take what was sent before. MariaDB
/// has the second name, and MySQL had it before 5.7.8. Only `information_schema.PROCESSLIST` says it.
/// <https://dev.mysql.com/doc/refman/8.4/en/general-thread-states.html>
pub(crate) const CLIENT_WAIT_STATES: &[&str] = &["Sending to client", "Writing to net"];

/// The name of this wait, if a request in this state sends something to its client.
pub(crate) fn wait_for_the_client(state: &str) -> Option<&'static str> {
    CLIENT_WAIT_STATES.iter().copied().find(|known| state.eq_ignore_ascii_case(known))
}

/// `known_wait` if another source than the process list says so: InnoDB, or an owner that was read already.
pub fn waiting_on_lock(state: Option<&str>, known_wait: bool) -> Option<bool> {
    (known_wait || state.is_some_and(|state| LOCK_WAIT_STATES.iter().any(|known| state.eq_ignore_ascii_case(known))))
        .then_some(true)
}

/// A wait for a lock that no list of the server has, whatever is turned on.
const TABLE_LEVEL_LOCK: &str = "Waiting for table level lock";

/// Whether a session waits for one of the locks that `performance_schema.metadata_locks` can have, or for a flushed table.
pub(crate) fn waits_for_metadata(state: &str) -> bool {
    waiting_on_lock(Some(state), false).is_some() && !state.eq_ignore_ascii_case(TABLE_LEVEL_LOCK)
}

/// The names of these waits, as values of a query.
pub(crate) fn metadata_wait_states() -> String {
    let states = LOCK_WAIT_STATES.iter().filter(|state| waits_for_metadata(state));
    states.map(|state| format!("'{state}'")).collect::<Vec<_>>().join(",")
}

/// Whether a statement can have worked for long before it waits like this. A change of a table copies the rows and waits at
/// the end for whoever still uses the old ones, a procedure can wait in any of its statements, and a commit is the end of
/// one. The process list only counts from the start of the statement, so nobody knows since when these wait. All others
/// take their locks first.
pub(crate) fn can_have_worked_before(state: &str, event: Option<&str>) -> bool {
    const AT_THE_END: [&str; 2] = ["Waiting for backup lock", "Waiting for commit lock"];
    const STATEMENTS: [&str; 8] = [
        "alter_table",
        "call_procedure",
        "compound_sql",
        "create_index",
        "drop_index",
        "execute_sql",
        "optimize",
        "repair",
    ];
    let statement = event.and_then(|event| event.strip_prefix("statement/sql/"));
    AT_THE_END.iter().any(|end| state.eq_ignore_ascii_case(end))
        || statement.is_some_and(|one| STATEMENTS.contains(&one))
}

pub const GENERATION_COLUMNS: &str = "t.THREAD_ID AS thread_id, t.TYPE AS thread_type,t.NAME AS thread_name,t.INSTRUMENTED AS instrumented,
        e.THREAD_ID AS statement_thread_id, e.EVENT_ID AS event_id, e.TIMER_START AS timer_start, e.TIMER_WAIT AS elapsed_ps, e.END_EVENT_ID AS end_event_id,
        e.CURRENT_SCHEMA AS request_db, e.DIGEST AS query_hash, e.EVENT_NAME AS statement_event,
        DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at";

/// Joins what each thread runs, or ran last. The list is read once, like InnoDB's open transactions.
///
/// While a session is inside a procedure, a function or a trigger, the server lists the statement that called it and every
/// statement inside that still runs. The first one is the request of the client, and the others belong to it.
const CURRENT_STATEMENT: &str =
    "LEFT JOIN (SELECT THREAD_ID,EVENT_ID,TIMER_START,TIMER_WAIT,END_EVENT_ID,CURRENT_SCHEMA,DIGEST,EVENT_NAME
          FROM performance_schema.events_statements_current WHERE NESTING_EVENT_LEVEL=0 LIMIT 100000) e
          ON e.THREAD_ID=t.THREAD_ID";

/// The columns with the number of sessions in the list, of all and of each kind.
pub(crate) const SESSIONS: &str = "sessions";
pub(crate) const LOCK_WAITING_SESSIONS: &str = "lock_waiting_sessions";
pub(crate) const WAITING_SESSIONS: &str = "waiting_sessions";
pub(crate) const RUNNING_SESSIONS: &str = "running_sessions";
pub(crate) const LEFT_OPEN_SESSIONS: &str = "left_open_sessions";
/// The sessions of one kind, in the order in which the list keeps them.
const EACH_KIND: &str = "each_kind";
/// The kind of a session that runs nothing and has nothing open.
const IDLE: u32 = 4;
/// Every count has to use this one window by its name. MySQL copies the whole list into a temporary table for each
/// `OVER()`, although they're all the same. With 2,000 sessions, a poll with five of them took 95 ms CPU instead of 50
/// on 8.0.
const EVERY_SESSION: &str = "every_session";

/// Has a place for the database, see [`of_database`]. The inclusion of a row does not make the census complete unless the host
/// also proves process-wide visibility.
///
/// With `transactions` the answer also says who waits for a row and who has a transaction open. That needs PROCESS. The
/// sessions that explain a block come first, then those that have a transaction open and run something, those that only
/// have one open, those that only run something and the rest. In each kind it's the oldest transaction or the longest
/// statement. A thousand forgotten transactions don't hide a long statement, because that is a kind of its own. The first
/// of each kind that does something come before everybody else, so a crowd that waits for a lock doesn't hide who has it.
/// While MariaDB and MySQL 5.7 do without their lists of transactions, nobody knows which idle session has it.
/// The numbers stand in an inner list, because MariaDB doesn't sort by a window function that only the order has. MySQL 5.7
/// can't number the sessions of a kind, so there the kinds only follow each other. The server counts each kind before the
/// limit, so an incident can also end if the poll had to leave sessions out.
///
/// Both joined lists are read once, so don't join the tables themselves. MariaDB has no index on them, and reads each
/// again for every session. With 3,000 open transactions a plain join took 1.4 to 2.7 s on average there and up to 3.9 s,
/// where a poll has 1 s. This one took 22 to 24 ms. On MySQL 8.4 it's 41 ms instead of 164 to 288 ms.
pub fn instrumented_query(flavor: crate::reads::Flavor, version: &str, limit: u32, transactions: bool) -> String {
    let states = LOCK_WAIT_STATES.iter().map(|state| format!("'{state}'")).collect::<Vec<_>>().join(",");
    let mut waits = format!("t.PROCESSLIST_STATE IN ({states})");
    let columns;
    let (mut join, mut holds) = (String::new(), String::new());
    if transactions {
        let lists = InnodbLists::of(flavor, version);
        let gaps = innodb_transactions::gaps::waits_now_and_listed(lists);
        columns = format!(", {}, {gaps}", innodb_transactions::columns());
        join = innodb_transactions::join("t.PROCESSLIST_ID", lists);
        waits = format!("trx.trx_state='{}' OR {waits}", innodb_transactions::LOCK_WAIT);
        holds = "WHEN trx.trx_id IS NOT NULL THEN IF(t.PROCESSLIST_COMMAND<>'Sleep',1,2) ".into();
    } else {
        columns = format!(", {}", innodb_transactions::gaps::only_waits_now(flavor));
    }
    let kind = format!("CASE WHEN {waits} THEN 0 {holds}WHEN t.PROCESSLIST_COMMAND<>'Sleep' THEN 3 ELSE {IDLE} END");
    let oldest = if transactions { "trx.trx_started," } else { "" };
    let oldest = format!("{oldest}t.PROCESSLIST_TIME DESC,t.PROCESSLIST_ID");
    let numbers = flavor.has_window_functions(version);
    let (mut count, mut window) = (String::new(), String::new());
    if numbers {
        window = format!("WINDOW {EVERY_SESSION} AS (), {EACH_KIND} AS (PARTITION BY {kind} ORDER BY {oldest})");
        count = format!(
            ", {kind} AS kind, ROW_NUMBER() OVER {EACH_KIND} AS place, COUNT(*) OVER {EVERY_SESSION} AS {SESSIONS}"
        );
        if transactions {
            let kinds = [
                (LOCK_WAITING_SESSIONS, waits.clone()),
                (WAITING_SESSIONS, format!("{waits} OR t.PROCESSLIST_STATE='{OWN_PAUSE_STATE}'")),
                (RUNNING_SESSIONS, "t.PROCESSLIST_COMMAND<>'Sleep'".into()),
                (LEFT_OPEN_SESSIONS, "t.PROCESSLIST_COMMAND='Sleep' AND trx.trx_id IS NOT NULL".into()),
            ];
            let counts =
                |(name, is_one)| format!(", COUNT(CASE WHEN {is_one} THEN 1 END) OVER {EVERY_SESSION} AS {name}");
            count.extend(kinds.map(counts));
        }
    }
    let list = format!(
        "SELECT t.PROCESSLIST_ID AS id, t.PROCESSLIST_DB AS db,
        t.PROCESSLIST_USER AS user_name, t.PROCESSLIST_HOST AS host, t.PROCESSLIST_COMMAND AS command,
        t.PROCESSLIST_STATE AS state, t.PROCESSLIST_TIME AS seconds, {GENERATION_COLUMNS}{columns}{count}
        FROM performance_schema.threads t
        {CURRENT_STATEMENT}
        {join}
        WHERE t.TYPE='FOREGROUND' AND t.PROCESSLIST_ID<>CONNECTION_ID() AND t.PROCESSLIST_DB=CAST(? AS BINARY)
          AND t.PROCESSLIST_COMMAND NOT IN ('Daemon','Binlog Dump','Binlog Dump GTID')
        {window}"
    );
    if numbers {
        let first = format!("kind={IDLE} OR place>{FIRST_OF_EACH_KIND},kind,place");
        format!("/* culprit */ SELECT * FROM ({list}) listed ORDER BY {first} LIMIT {limit}")
    } else {
        format!("/* culprit */ {list} ORDER BY {kind},{oldest} LIMIT {limit}")
    }
}

/// A statement of the poll with the name of its database in the one place that it has for it.
///
/// As a bound value the name would cost the server a second query, and a schedule lets the poll send only so many each minute.
/// `DATABASE()` is NULL, because the session of a read hasn't chosen a database. `USE` would be one more query, and it can wait
/// for a lock.
///
/// The statement has to compare the name as `BINARY`, or it's refused. The server's own comparison takes `shop`, `Shop` and
/// `shóp` for the same name, and they can be three databases. If the server folds the case of names, it lists them folded.
pub fn of_database(statement: &str, database: &str) -> culprit_model::Result<String> {
    let name = culprit_mysql_portable::quote_string_literal(database)?;
    match statement.split('?').collect::<Vec<_>>()[..] {
        [before, after] if before.ends_with("=CAST(") && after.starts_with(" AS BINARY)") => {
            Ok(format!("{before}{name}{after}"))
        }
        _ => Err(crate::invalid()),
    }
}

#[cfg(test)]
#[test]
fn the_name_of_a_database_is_written_as_one_text_into_its_only_place() {
    let sql = "SELECT 1 FROM t WHERE db=CAST(? AS BINARY) AND id=1";
    for (name, written) in [("shop", "'shop'"), (r"o'brien\", r"'o''brien\\'"), ("why?", "'why?'")] {
        let expected = format!("SELECT 1 FROM t WHERE db=CAST({written} AS BINARY) AND id=1");
        assert_eq!(of_database(sql, name).unwrap(), expected);
    }
    let twice = format!("{sql} AND db=?");
    let as_the_server_compares = "SELECT 1 FROM t WHERE db=? AND id=1";
    for (sql, name) in [("SELECT 1", "shop"), (&twice, "shop"), (as_the_server_compares, "shop"), (sql, "sh\0p")] {
        assert!(of_database(sql, name).is_err(), "{sql} {name:?}");
    }
}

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
    pub actor: Option<ClientName>,
    pub client: Option<ClientName>,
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

#[cfg(test)]
#[test]
fn only_declared_native_lock_states_receive_a_positive() {
    for state in LOCK_WAIT_STATES {
        assert_eq!(waiting_on_lock(Some(state), false), Some(true), "{state}");
    }
    for state in ["Waiting for backup lock", "waiting for foreign key metadata lock"] {
        assert_eq!(waiting_on_lock(Some(state), false), Some(true), "{state}");
    }
    for state in ["updating", "User lock", "System lock", ""] {
        assert!(waiting_on_lock(Some(state), false).is_none(), "{state}");
    }
}

pub(crate) fn positive_id(value: &str) -> Option<u64> {
    Counter::parse(value).ok().map(Counter::get).filter(|id| *id != 0)
}

pub(crate) fn matches_statement(actor: &culprit_model::ActivityKey, statement: &culprit_model::NativeIdentity) -> bool {
    actor.request.as_ref().and_then(|request| activity_statement_identity(&actor.session, request)).as_ref()
        == Some(statement)
}

/// One Performance Schema event belongs to a physical thread and its native timer generation.
pub fn activity_statement_identity(
    session: &culprit_model::NativeActivityIdentity,
    request: &culprit_model::NativeActivityIdentity,
) -> Option<culprit_model::NativeIdentity> {
    positive_id(&session.id)?;
    positive_id(&session.generation)?;
    positive_id(&request.id)?;
    Counter::parse(&request.generation).ok()?;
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
/// The sessions of a chain without their texts. `payload::texts_query` asks for those.
pub fn selected_participants_query(
    participants: usize,
    limit: usize,
    lists: InnodbLists,
) -> culprit_model::Result<String> {
    Ok(selected_query("NULL AS info", SelectedRows::Participants(chain_size(participants)?, lists), limit))
}
/// A chain has at least one session, and never more than an answer has room for.
pub fn chain_size(participants: usize) -> culprit_model::Result<usize> {
    let has_room = (1..=culprit_protocol::MAX_BLOCKING_PARTICIPANTS as usize).contains(&participants);
    has_room.then_some(participants).ok_or_else(crate::invalid)
}
enum SelectedRows {
    Request,
    Participants(usize, InnodbLists),
}
fn selected_query(projection: &str, rows: SelectedRows, limit: usize) -> String {
    let (selection, database, lists) = match rows {
        SelectedRows::Request => ("t.PROCESSLIST_ID=?".to_owned(), "t.PROCESSLIST_DB=? AND ", None),
        SelectedRows::Participants(count, lists) => {
            (format!("t.PROCESSLIST_ID IN ({})", vec!["?"; count].join(",")), "", Some(lists))
        }
    };
    // Who holds a lock has a transaction open. An idle owner is recognized by it.
    let (transaction, join) = if let Some(lists) = lists {
        let gaps = innodb_transactions::gaps::waits_now_and_listed(lists);
        (format!(", {}, {gaps}", innodb_transactions::columns()), innodb_transactions::join("t.PROCESSLIST_ID", lists))
    } else {
        (String::new(), String::new())
    };
    let live_statement =
        "(e.SQL_TEXT IS NULL OR (e.SQL_TEXT NOT LIKE '%/* culprit */%' AND e.SQL_TEXT NOT LIKE '%/* culprit:%'))";
    // A completed/idle statement is never acquiring SQL. Its session may nevertheless hold the exact native
    // grant sampled by the lock owner, including after a tagged fixture/control statement.
    let statement = if lists.is_some() {
        format!("(t.PROCESSLIST_COMMAND='Sleep' OR e.END_EVENT_ID IS NOT NULL OR {live_statement})")
    } else {
        live_statement.into()
    };
    format!(
        "SELECT t.PROCESSLIST_ID AS id, t.PROCESSLIST_DB AS db,
        t.PROCESSLIST_USER AS user_name, t.PROCESSLIST_HOST AS host, t.PROCESSLIST_COMMAND AS command,
        t.PROCESSLIST_STATE AS state, t.PROCESSLIST_TIME AS seconds, {GENERATION_COLUMNS}, {projection}{transaction}
        FROM performance_schema.threads t
        LEFT JOIN performance_schema.events_statements_current e ON e.THREAD_ID=t.THREAD_ID AND e.NESTING_EVENT_LEVEL=0
        {join}
        WHERE t.TYPE='FOREGROUND' AND {selection} AND t.PROCESSLIST_ID<>CONNECTION_ID()
          AND {database}t.PROCESSLIST_COMMAND NOT IN ('Daemon','Binlog Dump','Binlog Dump GTID')
          AND t.PROCESSLIST_USER<>'system user'
          AND {statement} LIMIT {limit}"
    )
}

/// The Performance Schema names each statement by its kind, also when its text isn't read.
pub fn maintenance_event(event: &str) -> Option<MaintenanceKind> {
    match event {
        "statement/sql/create_index" => Some(MaintenanceKind::IndexCreate),
        "statement/sql/optimize" => Some(MaintenanceKind::TableOptimize),
        "statement/sql/analyze" => Some(MaintenanceKind::Statistics),
        "statement/sql/repair" => Some(MaintenanceKind::TableRepair),
        "statement/sql/check" => Some(MaintenanceKind::IntegrityCheck),
        _ => None,
    }
}

/// Performance Schema names encode their instrument class in the path. A lock protecting a redo
/// structure measures synchronization, even when its object name contains "redo".
fn wait_instrument(event: &str) -> Option<&'static str> {
    let path = event.to_ascii_lowercase();
    let category = if path.starts_with("wait/synch/") {
        "Latch"
    } else if path.starts_with("wait/lock/") {
        "Lock"
    } else if path.starts_with("wait/io/file/innodb/innodb_log_file")
        || path.starts_with("wait/io/file/innodb/innodb_redo")
    {
        "Log"
    } else if path.starts_with("wait/io/file/") {
        "IO"
    } else if path.starts_with("wait/io/table/") {
        "Table IO"
    } else if path.starts_with("wait/io/socket/") {
        "Network"
    } else {
        return None;
    };
    Some(category)
}

/// The scan retains native category names. Attribute live samples using the same classification.
pub fn native_wait_class(event: &str) -> Option<culprit_model::WaitClass> {
    wait_instrument(event).and_then(culprit_model::WaitClass::from_label)
}

pub fn wait_category(event: &str) -> &'static str {
    wait_instrument(event).unwrap_or("Other")
}

pub fn consumers_query(stages: bool) -> &'static str {
    if stages {
        "SELECT NAME AS name, ENABLED AS enabled FROM performance_schema.setup_consumers WHERE NAME IN ('global_instrumentation','thread_instrumentation','events_statements_current','events_stages_current')"
    } else {
        "SELECT NAME AS name, ENABLED AS enabled FROM performance_schema.setup_consumers WHERE NAME IN ('global_instrumentation','thread_instrumentation','events_statements_current')"
    }
}

/// Without [`ActivityConsumers::statements`] nobody knows which statement a session runs. MariaDB starts without the last
/// of the three.
pub fn statements_not_recorded() -> SourceRefusal {
    SourceRefusal::switched_off_until(
        "global_instrumentation, thread_instrumentation, events_statements_current (performance_schema.setup_consumers)",
        SwitchOn::new(
            catalog_key!("provider.mysql.switched_off.statements"),
            Some(
                "UPDATE performance_schema.setup_consumers SET ENABLED='YES' WHERE NAME IN ('global_instrumentation', \
                 'thread_instrumentation', 'events_statements_current');",
            ),
            "performance_schema_consumer_events_statements_current=ON",
        ),
    )
}

pub struct ActivityConsumers {
    pub statements: bool,
    pub stages: Option<bool>,
}

pub fn decode_consumers(
    rows: &[impl crate::reads::NativeEvidenceRow],
    stages: bool,
) -> culprit_model::Result<ActivityConsumers> {
    let mut values = std::collections::BTreeMap::new();
    for row in rows {
        let name = crate::reads::row_text(row, "name")?;
        let value = crate::reads::row_enabled(row, "enabled")?;
        if !matches!(name.as_str(), "global_instrumentation" | "thread_instrumentation" | "events_statements_current")
            && !(stages && name == "events_stages_current")
            || values.insert(name, value).is_some()
        {
            return Err(crate::invalid());
        }
    }
    let statements = ["global_instrumentation", "thread_instrumentation", "events_statements_current"]
        .iter()
        .all(|name| values.get(*name) == Some(&true));
    Ok(ActivityConsumers { statements, stages: stages.then(|| values.get("events_stages_current").copied()).flatten() })
}

/// Interactive process-list query with optional Performance Schema thread/statement generation joins.
///
/// Every joined list is read once, as in the poll. With 3,000 open transactions it took 3.3 to 3.5 s on MariaDB and
/// 0.2 s on MySQL 8.4 while it joined the tables themselves, and takes 25 to 33 ms this way.
pub fn live_query(flavor: crate::reads::Flavor, version: &str, actions: bool) -> String {
    let extra = match flavor {
        crate::reads::Flavor::Mariadb => {
            "p.TIME_MS AS ms, p.PROGRESS AS progress, p.STAGE AS stage, p.MAX_STAGE AS max_stage"
        }
        crate::reads::Flavor::Mysql => "NULL AS ms, NULL AS progress, NULL AS stage, NULL AS max_stage",
    };
    let generations = if actions { format!(", {GENERATION_COLUMNS}") } else { String::new() };
    let joins = if actions {
        format!(
            "LEFT JOIN (SELECT THREAD_ID,TYPE,NAME,INSTRUMENTED,PROCESSLIST_ID FROM performance_schema.threads
             LIMIT 100000) t ON t.PROCESSLIST_ID=p.ID
             {CURRENT_STATEMENT}"
        )
    } else {
        String::new()
    };
    format!(
        "SELECT p.ID AS id, p.USER AS user_name, p.HOST AS host, p.DB AS db, p.COMMAND AS command, p.TIME AS seconds,
             p.STATE AS state, p.INFO AS info, {extra},
             trx.trx_state AS trx_state, {age}/1000 AS trx_ms, {row_wait}/1000 AS row_wait_ms{generations}
             FROM information_schema.PROCESSLIST p
             {transaction}
             {joins}
             WHERE p.ID<>CONNECTION_ID() AND p.COMMAND NOT IN ('Daemon','Binlog Dump','Binlog Dump GTID')
               AND p.USER<>'system user'",
        age = crate::server_clock::age("MICROSECOND", "trx.trx_started"),
        row_wait = crate::server_clock::age("MICROSECOND", "trx.trx_wait_started"),
        transaction = innodb_transactions::join("p.ID", InnodbLists::of(flavor, version))
    )
}

/// MySQL KILL does not accept prepared-statement parameters; `id` is a validated nonzero session number.
pub fn kill_statement(action: culprit_model::SessionAction, id: u64) -> String {
    match action {
        culprit_model::SessionAction::Cancel => format!("KILL QUERY {id}"),
        culprit_model::SessionAction::Terminate => format!("KILL CONNECTION {id}"),
    }
}

/// Bind `(sql_bytes_u64, session_id_u64, database_name)`.
pub fn progress_session_query(flavor: crate::reads::Flavor) -> String {
    let stage = match flavor {
        crate::reads::Flavor::Mysql => "NULL AS stage,NULL AS max_stage,NULL AS progress",
        crate::reads::Flavor::Mariadb => "STAGE AS stage,MAX_STAGE AS max_stage,PROGRESS AS progress",
    };
    format!(
        "SELECT ID AS id,DB AS db,COMMAND AS command,STATE AS state,
        CASE WHEN OCTET_LENGTH(INFO)<=? THEN INFO ELSE NULL END AS sql_text,
        OCTET_LENGTH(INFO) AS sql_text_bytes,{stage},
        DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at
        FROM information_schema.PROCESSLIST WHERE ID=? AND DB=? AND ID<>CONNECTION_ID()
        AND COMMAND NOT IN ('Daemon','Binlog Dump','Binlog Dump GTID') AND USER<>'system user'
        AND (INFO IS NULL OR (INFO NOT LIKE '%/* culprit */%' AND INFO NOT LIKE '%/* culprit:%')) LIMIT 2"
    )
}

pub struct ProgressSessionPoint {
    pub session: String,
    pub at: String,
    pub database: String,
    pub command: String,
    pub state: Option<String>,
    pub sql: Option<String>,
    pub stage: Option<(u64, u64, Option<f64>)>,
}

impl ProgressSessionPoint {
    pub fn context(
        &self,
        context: culprit_protocol::NativeReadContext,
    ) -> culprit_protocol::activity::SessionProgressContext {
        culprit_protocol::activity::SessionProgressContext {
            source: "information_schema.PROCESSLIST".into(),
            context,
            observed_at: self.at.clone(),
            session: self.session.clone(),
            database: self.database.clone(),
        }
    }
}

pub fn decode_progress_session(
    row: &impl crate::reads::ScanRow,
    session: u64,
    own_connection_id: u64,
    database_name: &str,
    sql_bytes: usize,
    tag: &str,
) -> culprit_model::Result<Option<ProgressSessionPoint>> {
    if row.unsigned("id")? != Some(session) || session == own_connection_id {
        return Err(crate::invalid());
    }
    let Some(database) = row.native_text("db")?.filter(|database| database == database_name) else {
        return Ok(None);
    };
    let command = crate::reads::row_text(row, "command")?;
    if matches!(command.as_str(), "Daemon" | "Binlog Dump" | "Binlog Dump GTID") {
        return Ok(None);
    }
    let sql = row.native_text("sql_text")?;
    let source_bytes = row.unsigned("sql_text_bytes")?;
    if sql.as_ref().is_some_and(|sql| sql.len() > sql_bytes || sql.contains(tag) || sql.contains("/* culprit:"))
        || sql.as_ref().zip(source_bytes).is_some_and(|(sql, bytes)| sql.len() as u64 != bytes)
    {
        return Err(crate::invalid());
    }
    let index = row.unsigned("stage")?;
    let total = row.unsigned("max_stage")?;
    if !row.has_column("progress") {
        return Err(crate::invalid());
    }
    let percent = row
        .text("progress")
        .map(|value| {
            value
                .parse::<f64>()
                .ok()
                .filter(|value| value.is_finite() && (0.0..=100.0).contains(value))
                .ok_or_else(crate::invalid)
        })
        .transpose()?;
    let stage = index
        .zip(total)
        .filter(|(index, total)| *index > 0 && index <= total)
        .map(|(index, total)| (index, total, percent.map(|percent| percent / 100.0)));
    Ok(Some(ProgressSessionPoint {
        session: session.to_string(),
        at: culprit_model::time::canonical_time(&crate::reads::row_text(row, "observed_at")?)?,
        database,
        command,
        state: row.native_text("state")?.filter(|state| !state.is_empty()),
        sql,
        stage,
    }))
}

pub fn live_plan_supported(flavor: crate::reads::Flavor, version: &str) -> bool {
    flavor != crate::reads::Flavor::Mariadb || flavor.version_at_least(version, [10, 9, 0])
}

/// The server's "access denied". On a session that it has let in, it's about the plan of another login's statement.
pub const ACCESS_DENIED: u32 = 1045;
/// The statement has no plan: 3012 on MySQL, 1933 on MariaDB. A statement that waits for a table has none yet, and an
/// `ALTER TABLE` never has one.
pub const WITHOUT_A_PLAN: [u32; 2] = [3012, 1933];
/// MySQL 5.7 has no error for a statement that still waits for its table. It answers with a plan, and this is all that it
/// says: <https://github.com/mysql/mysql-server/blob/5.7/sql/opt_explain.cc>
const NOT_READY: &str = "Plan isn't ready yet";

/// Whether this answer to [`live_plan_sql`] only says that there's no plan yet.
pub fn says_that_no_plan_is_ready(json: &str) -> bool {
    let answer = serde_json::from_str::<serde_json::Value>(json);
    let said = answer.as_ref().ok().and_then(|answer| answer.pointer("/query_block/message"));
    said.and_then(serde_json::Value::as_str) == Some(NOT_READY)
}

pub fn live_plan_sql(flavor: crate::reads::Flavor, session: u64) -> String {
    match flavor {
        crate::reads::Flavor::Mysql => format!("EXPLAIN FORMAT=JSON FOR CONNECTION {session}"),
        crate::reads::Flavor::Mariadb => format!("SHOW ANALYZE FORMAT=JSON FOR {session}"),
    }
}
