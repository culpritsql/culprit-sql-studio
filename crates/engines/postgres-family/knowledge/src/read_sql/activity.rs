//! Current request clocks and waits from the same activity row.

use super::{iso_micros, session_text::TextColumns, statements::NativeStatementText};
use culprit_model::{
    ClientName, Counter, GrammarProfile, Result,
    coverage::{UnfitRow, UnfitRows, UnreadLockWaits},
    derived_diagnosis::DerivedUnseen,
    i18n::{MessageValue, ReportText},
    identity::{ActivityKey, NativeActivityIdentity, NativeIdentity},
    message, parse_utc_instant,
    plan::{PayloadUnavailable, digest},
    time::canonical_time,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, NativeRow,
    activity::{CountedSessions, FIRST_OF_EACH_KIND, MAX_ACTIVITY_NATIVE_ROWS, PreviousRequest},
};

/// The view with the sessions.
pub const VIEW: &str = "pg_stat_activity";

/// Whose session a row is about, if the server tells this login nothing else of it. `None` if the login may see what the
/// session does. PostgreSQL 14 and 18 give everybody the number, the user, the application and the database of a session.
/// https://www.postgresql.org/docs/current/monitoring-stats.html#MONITORING-STATS-VIEWS
pub fn withheld(row: &impl NativeRow) -> Option<DerivedUnseen> {
    row.value("pid").flatten()?;
    let name = |field| row.value(field).flatten().filter(|name| !name.is_empty()).map(ClientName::from);
    let is_withheld = row.value("state") == Some(None);
    is_withheld.then(|| DerivedUnseen::Withheld { user: name("username"), application: name("application_name") })
}

/// Source-owned token bytes shared by PostgreSQL Activity and selected current-request readers.
/// The caller validates native PID and generation facts; no SQL text or query hash establishes this token.
pub fn statement_identity(pid: &str, backend_start: &str, query_start: &str) -> NativeIdentity {
    NativeIdentity::new(digest(format!("{pid}|{backend_start}|{query_start}").as_bytes()))
        .qualified("source", VIEW)
        .qualified("basis", "backend-query-start")
}

/// The native session and request identity observed by either family member.
/// Keep native generation spelling intact: it participates in statement identity.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ActivityRow {
    pub key: ActivityKey,
    pub session_database: bool,
    pub database_oid: Option<String>,
    pub database: Option<String>,
    pub backend_type: Option<String>,
    pub username: Option<ClientName>,
    pub application_name: Option<ClientName>,
    pub host: Option<ClientName>,
    pub state: String,
    pub wait: Option<String>,
    pub waiting_on_lock: Option<bool>,
    /// How long it waited for the lock. None for a wait that just began, and when the server doesn't say.
    pub lock_wait_ms: Option<Counter>,
    pub query_id: Option<String>,
    pub elapsed_ms: Option<Counter>,
    pub transaction_ms: Option<Counter>,
    /// For how long the session has run nothing. None while it runs something.
    pub idle_ms: Option<Counter>,
    pub open_transaction: bool,
    /// The transaction began with the query that the session runs or ran last, or during it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub began_with_query: bool,
    /// Which lock the session waits for. Two that wait for the same one have the same text here.
    pub waited_lock: Option<String>,
    /// What an idle session ran last. None when the query didn't ask for it.
    pub previous: Option<PreviousRequest>,
}

/// PostgreSQL takes both times from one clock reading for a query that a client sends as one text. `BEGIN` alone, and
/// every part of a query that a driver sends in several messages, has a reading of its own, so the transaction is older
/// then. A procedure that commits starts the next transaction after its own beginning.
///
/// A call of a function without a query has the text of the query before it, so nothing is said about one.
fn began_with_query(row: &impl NativeRow) -> bool {
    let time = |field| row.value(field).flatten();
    time("transaction_start")
        .zip(time("query_start"))
        .is_some_and(|(transaction, query)| began_with(transaction, query))
}

/// Whether a transaction began with the query, by their times. See `began_with_query`.
pub fn began_with(transaction_start: &str, query_start: &str) -> bool {
    let time = |at| parse_utc_instant(at).ok();
    time(transaction_start).zip(time(query_start)).is_some_and(|(transaction, query)| transaction >= query)
}

impl ActivityRow {
    /// Known hidden or unsupported backends count towards the native population without supplying an actor.
    pub fn decode(row: &impl NativeRow, database_oid: &str, grammar: &GrammarProfile) -> Result<Option<Self>> {
        let pid = required(row, "pid")?;
        pid.parse::<u32>().map_err(|_| invalid())?;
        // A server tells a login without the right to see a session its number, and NULL for what it does.
        let Some(state) = row.value("state").ok_or_else(invalid)? else { return Ok(None) };
        let active = matches!(state, "active" | "fastpath function call");
        if !active && !matches!(state, "idle" | "idle in transaction" | "idle in transaction (aborted)") {
            return Ok(None);
        }
        let raw = |field| row.value(field).flatten();
        let Some(backend_start) = raw("backend_start") else { return Ok(None) };
        let request = if active {
            let Some(query_start) = raw("query_start") else { return Ok(None) };
            Some(NativeActivityIdentity { id: "statement".into(), generation: query_start.into() })
        } else {
            None
        };
        let transaction = raw("transaction_start");
        let oid = row.value("database_oid").ok_or_else(invalid)?;
        if oid.is_some_and(|id| !id.parse::<u32>().is_ok_and(|value| value.to_string() == id)) {
            return Err(invalid());
        }
        Ok(Some(Self {
            key: ActivityKey {
                session: NativeActivityIdentity { id: pid.into(), generation: backend_start.into() },
                request,
                transaction: if active { None } else { transaction.map(str::to_owned) },
            },
            session_database: oid == Some(database_oid),
            database_oid: oid.map(str::to_owned),
            database: row.value("database").ok_or_else(invalid)?.map(str::to_owned),
            backend_type: row.value("backend_type").ok_or_else(invalid)?.map(str::to_owned),
            username: raw("username").map(ClientName::from),
            application_name: raw("application_name").map(ClientName::from),
            host: raw("host").map(ClientName::from),
            state: state.into(),
            wait: native_wait(row),
            waiting_on_lock: waiting_on_lock(row),
            lock_wait_ms: optional_counter(row, LOCK_WAIT_MS)?,
            query_id: raw("query_id").map(str::to_owned),
            elapsed_ms: optional_counter(row, "elapsed_ms")?,
            transaction_ms: optional_counter(row, "transaction_ms")?,
            idle_ms: if active { None } else { optional_counter(row, "idle_ms")? },
            open_transaction: transaction.is_some(),
            began_with_query: matches!(state, "active" | "idle in transaction") && began_with_query(row),
            waited_lock: row.value(WAITED_LOCK).flatten().map(str::to_owned),
            previous: if active {
                None
            } else {
                LAST_STATEMENT.read(row, MAX_LAST_STATEMENT_BYTES)?.map(|text| text.previous(state, grammar))
            },
        }))
    }

    pub fn statement_identity(&self) -> Option<NativeIdentity> {
        let request = self.key.request.as_ref()?;
        Some(statement_identity(&self.key.session.id, &self.key.session.generation, &request.generation))
    }
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

fn required<'a>(row: &'a impl NativeRow, field: &str) -> Result<&'a str> {
    row.value(field).flatten().filter(|value| !value.is_empty()).ok_or_else(invalid)
}

pub fn optional_counter(row: &impl NativeRow, name: &str) -> Result<Option<Counter>> {
    row.value(name).flatten().map(|raw| raw.parse().map(Counter::new).map_err(|_| invalid())).transpose()
}

pub fn waiting_on_lock(row: &impl NativeRow) -> Option<bool> {
    (row.value("wait_event_type").flatten() == Some("Lock")).then_some(true)
}

pub fn native_wait(row: &impl NativeRow) -> Option<String> {
    let kind = row.value("wait_event_type").flatten()?;
    Some(match row.value("wait_event").flatten() {
        Some(event) => format!("{kind}: {event}"),
        None => kind.to_owned(),
    })
}

pub fn generation_timestamp(value: &str) -> Result<String> {
    let canonical = canonical_time(value)?;
    let microseconds = canonical.strip_suffix("000Z").ok_or_else(invalid)?;
    let formatted = format!("{microseconds}Z");
    culprit_model::time::is_canonical_utc_instant(&formatted).then_some(formatted).ok_or_else(invalid)
}

pub struct ActivityBatch<R> {
    pub observed_at: String,
    pub rows: Vec<(R, Option<ActivityRow>)>,
    /// How many rows the server had, if the query counted them. Otherwise how many came.
    pub native_rows: u32,
    /// How many of the server's rows were of each kind. Unknown when the query or the server doesn't say.
    pub counted: CountedSessions,
    /// Set when sessions wait for a lock, but the server can hold too many locks to look up since when.
    pub unread_lock_waits: Option<UnreadLockWaits>,
    pub limited: bool,
    /// The rows that can't be read or can't be true. `rows` lacks them.
    pub unfit: Vec<UnfitRows>,
}

/// The native clock is present even for a legitimately empty activity population.
/// The extra row is a completeness witness and its actor is never decoded.
pub async fn acquire<R, F>(
    database_oid: &str,
    grammar: &GrammarProfile,
    limit: usize,
    query: impl FnOnce(usize) -> F,
) -> Result<ActivityBatch<R>>
where
    R: NativeRow,
    F: std::future::Future<Output = Result<Vec<R>>>,
{
    let lookahead = limit.checked_add(1).ok_or_else(invalid)?;
    let rows = query(lookahead).await?;
    if rows.len() > lookahead {
        return Err(invalid());
    }
    let first = rows.first().ok_or_else(invalid)?;
    let observed_at = canonical_time(required(first, "observed_at")?)?;
    let all = counted(first, ROWS_IN_SCOPE)?;
    let counted = counted_sessions(first, all)?;
    let unread_lock_waits = optional_counter(first, POSSIBLE_LOCKS)?
        .map(|locks| UnreadLockWaits { possible_locks: locks.get(), limit: MAX_POSSIBLE_LOCKS });
    let (mut native_rows, mut taken) = (0, 0);
    let (mut decoded, mut unfit, mut wrong) = (Vec::new(), Vec::new(), None);
    for row in rows {
        if canonical_time(required(&row, "observed_at")?)? != observed_at {
            return Err(invalid());
        }
        if row.value("pid").flatten().is_some() {
            native_rows += 1;
            if taken < limit {
                taken += 1;
                match ActivityRow::decode(&row, database_oid, grammar) {
                    Ok(actor) => decoded.push((row, actor)),
                    Err(error) => {
                        UnfitRows::record(&mut unfit, UnfitRow::Impossible);
                        wrong.get_or_insert(error);
                    }
                }
            }
        }
    }
    if let Some(error) = wrong.filter(|_| decoded.is_empty()) {
        return Err(error);
    }
    let came = u32::try_from(native_rows).map_err(|_| invalid())?;
    if all.is_some_and(|all| all < came) {
        return Err(invalid());
    }
    let limited = match all {
        Some(all) => all as usize > taken,
        None => is_cut_off(limit, native_rows),
    };
    let native_rows = all.unwrap_or(came);
    Ok(ActivityBatch { observed_at, rows: decoded, native_rows, counted, unread_lock_waits, limited, unfit })
}

/// Whether an answer without a count can lack sessions. One more than the limit says so. No answer has more rows than the
/// highest limit, so at that limit a full answer counts as cut off too.
fn is_cut_off(limit: usize, came: usize) -> bool {
    let highest = CollectionBudget::upper_limits().max_snapshot_rows as usize;
    came > limit || (limit >= highest && came >= highest)
}

/// Says that a view of the live sessions shows `shown` of the `server_has`, if some are missing. `most_useful_first` has
/// put them in this order.
pub fn left_out(shown: usize, server_has: u32) -> Option<ReportText> {
    // A rounded count could say that all of them are here.
    let count = |sessions: usize| MessageValue::Digits(sessions.to_string());
    let all = server_has as usize;
    (all > shown)
        .then(|| message!("provider.postgres.sessions.left_out", shown = count(shown), all = count(all)).into())
}

/// A count that the query took before its limit. A query for selected sessions has none.
fn counted(row: &impl NativeRow, name: &str) -> Result<Option<u32>> {
    let count = row.value(name).flatten().map(|raw| raw.parse::<u32>().map_err(|_| invalid())).transpose()?;
    Ok(count.map(|rows| rows.min(MAX_ACTIVITY_NATIVE_ROWS)))
}

fn counted_sessions(row: &impl NativeRow, all: Option<u32>) -> Result<CountedSessions> {
    let of_a_kind = |name| {
        let rows = counted(row, name)?;
        if rows.is_some_and(|rows| all.is_none_or(|all| rows > all)) { Err(invalid()) } else { Ok(rows) }
    };
    Ok(CountedSessions {
        waiting_for_lock: of_a_kind(LOCK_WAITING_ROWS)?,
        waiting: of_a_kind(WAITING_ROWS)?,
        running: of_a_kind(RUNNING_ROWS)?,
        idle_in_transaction: of_a_kind(LEFT_OPEN_ROWS)?,
    })
}

pub const BOUND_TARGETS_CTE: &str = "targets(pid,backend_start,query_start) AS (SELECT (($1::text[])[i])::int4,(($1::text[])[i+1])::timestamptz,NULLIF(($1::text[])[i+2],'')::timestamptz FROM pg_catalog.generate_series(1,COALESCE(pg_catalog.array_length($1::text[],1),0),3) AS i)";

pub struct DetailTarget {
    pid: u32,
    started: String,
    query_start: Option<String>,
}

impl DetailTarget {
    pub fn push_params(&self, params: &mut Vec<String>) {
        params.push(self.pid.to_string());
        params.push(self.started.clone());
        params.push(self.query_start.clone().unwrap_or_default());
    }
}

pub fn target_params(targets: &[DetailTarget]) -> Vec<String> {
    let mut params = Vec::with_capacity(targets.len() * 3);
    for target in targets {
        target.push_params(&mut params);
    }
    params
}

pub fn detail_target(key: &ActivityKey, query_start: Option<&str>) -> Result<DetailTarget> {
    let pid = key.session.id.parse::<u32>().map_err(|_| invalid())?;
    let started = canonical_time(&key.session.generation)?;
    let query_start = query_start.map(canonical_time).transpose()?;
    Ok(DetailTarget { pid, started, query_start })
}

pub fn detail_query(max_sql_bytes: usize) -> String {
    format!(
        "WITH {BOUND_TARGETS_CTE} SELECT a.pid::text AS pid,{} FROM targets t JOIN pg_catalog.pg_stat_activity a ON a.pid=t.pid AND a.backend_start=t.backend_start AND a.query_start IS NOT DISTINCT FROM t.query_start",
        SELECTED_STATEMENT.select("true", max_sql_bytes),
    )
}

pub async fn acquire_details<R, F>(
    targets: &[DetailTarget],
    max_sql_bytes: usize,
    query: impl FnOnce(String, Vec<String>, usize) -> F,
) -> Result<std::collections::BTreeMap<u64, NativeStatementText>>
where
    R: NativeRow,
    F: std::future::Future<Output = Result<Vec<R>>>,
{
    let rows = query(detail_query(max_sql_bytes), target_params(targets), targets.len()).await?;
    rows.iter()
        .map(|row| {
            let pid = required(row, "pid")?.parse().map_err(|_| invalid())?;
            let missing = || NativeStatementText::Unavailable(PayloadUnavailable::Missing);
            Ok((pid, SELECTED_STATEMENT.read(row, max_sql_bytes)?.unwrap_or_else(missing)))
        })
        .collect()
}

/// The class of a wait written `type: event`. An event with no class of its own stays unclassified.
pub fn wait_class(native_type: &str) -> Option<culprit_model::waits::WaitClass> {
    use culprit_model::waits::WaitClass;
    let upper = native_type.to_ascii_uppercase();
    if upper.starts_with("LOCK:") {
        Some(WaitClass::Lock)
    } else if upper.starts_with("IO:") {
        if upper.contains("WAL") { Some(WaitClass::Log) } else { Some(WaitClass::Io) }
    } else if upper.starts_with("LWLOCK:") {
        if upper.contains("WAL") { Some(WaitClass::Log) } else { Some(WaitClass::Latch) }
    } else if upper.starts_with("BUFFERPIN:") || upper.starts_with("BUFFER:") {
        // PostgreSQL 19 has one type for all waits for a page in memory. Until 18 most of them were lightweight locks.
        Some(WaitClass::Latch)
    } else if upper.starts_with("CLIENT:") {
        Some(WaitClass::Network)
    } else if let Some(event) = upper.strip_prefix("IPC: ") {
        // Other processes a backend waits for, such as a synchronous standby, aren't its parallel workers.
        ["BGWORKER", "EXECUTEGATHER", "PARALLEL", "HASH", "MESSAGEQUEUE"]
            .iter()
            .any(|work| event.starts_with(work))
            .then_some(WaitClass::Parallelism)
    } else {
        None
    }
}

fn age(start: &str) -> String {
    format!(
        "CASE WHEN {start} IS NOT NULL AND stamp.at>={start} THEN floor(extract(epoch FROM stamp.at-{start})*1000)::text END"
    )
}

/// `pg_stat_activity.query` is the last statement of a session that runs nothing.
const LAST_STATEMENT: TextColumns =
    TextColumns { text: "last_statement", bytes: "last_statement_bytes", cut: "last_statement_cut" };
const SELECTED_STATEMENT: TextColumns = TextColumns { text: "query", bytes: "query_bytes", cut: "query_cut" };
/// Four times the default of `track_activity_query_size`. The blocking read has room for longer ones.
const MAX_LAST_STATEMENT_BYTES: usize = 4096;
const LEFT_OPEN: &str = "state IN ('idle in transaction','idle in transaction (aborted)')";
const RUNS: &str = "state IN ('active','fastpath function call')";
const ROWS_IN_SCOPE: &str = "rows_in_scope";
const LOCK_WAITING_ROWS: &str = "lock_waiting_rows";
const WAITING_ROWS: &str = "waiting_rows";
const RUNNING_ROWS: &str = "running_rows";
const LEFT_OPEN_ROWS: &str = "left_open_rows";
const LOCK_WAIT_MS: &str = "lock_wait_ms";
/// The columns that name a lock in `pg_locks`, without the empty ones. Its first word says which ones these are.
const WAITED_LOCK: &str = "waited_lock";
const POSSIBLE_LOCKS: &str = "possible_locks";

/// Whether an engine's activity view shows every session that waits for a lock. Each engine has to say it, because a
/// session that is blocked without showing it would otherwise count as one that isn't.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockWaits {
    /// Their wait has the type `Lock`, and `pg_locks` says when it began.
    Dated,
    /// Their wait has the type `Lock`.
    Shown,
    /// Most of them look like sessions that read or write, so nobody can count them here.
    Hidden,
}

/// The sessions of a poll in the order in which it keeps them: those that wait for a lock, those that left a
/// transaction open, those that run something, the rest. The oldest of each come first. The first of each kind that does
/// something come before everybody else, so a crowd that waits for a lock doesn't hide the oldest transaction or the
/// longest statement. The server counts all of them and each kind before the limit, so an incident can also end if the
/// poll had to leave sessions out.
pub fn most_useful_first(columns: ViewColumns, sessions: &str, lock_waits: LockWaits) -> String {
    const WAITS: &str = "wait_event_type='Lock'";
    // A row without a start is hidden from this login, and so is what it does.
    const SHOWN: &str = "backend_start IS NOT NULL";
    // The server doesn't say what a session does that has `track_activities` off.
    // https://www.postgresql.org/docs/current/monitoring-stats.html#MONITORING-PG-STAT-ACTIVITY-VIEW
    const TRACKED: &str = "backend_start IS NOT NULL AND state IS DISTINCT FROM 'disabled'";
    let count = |known: &str, kind: &str| {
        format!("CASE WHEN bool_and({known}) OVER () THEN count(*) FILTER (WHERE {kind}) OVER () END")
    };
    let lock_waiting = match lock_waits {
        LockWaits::Dated | LockWaits::Shown => count(SHOWN, WAITS),
        LockWaits::Hidden => "NULL::bigint".into(),
    };
    let waiting = count(TRACKED, &format!("{RUNS} AND {}", columns.waits()));
    let (running, left_open) = (count(TRACKED, RUNS), count(TRACKED, LEFT_OPEN));
    let kind = format!("CASE WHEN {WAITS} THEN 0 WHEN {LEFT_OPEN} THEN 1 WHEN {RUNS} THEN 2 ELSE 3 END");
    let oldest = format!("CASE WHEN {LEFT_OPEN} THEN xact_start ELSE query_start END NULLS LAST,pid");
    format!(
        "SELECT *,count(*) OVER () AS {ROWS_IN_SCOPE},{lock_waiting} AS {LOCK_WAITING_ROWS},
             {waiting} AS {WAITING_ROWS},{running} AS {RUNNING_ROWS},{left_open} AS {LEFT_OPEN_ROWS} FROM {sessions}
         ORDER BY {kind}=3 OR row_number() OVER (PARTITION BY {kind} ORDER BY {oldest})>{FIRST_OF_EACH_KIND},{kind},{oldest}"
    )
}

/// When each session's wait began, in seconds, and for which lock it is. Only a session that waits for a lock reads this
/// table, so the server doesn't look through its locks for a poll without one, and all sessions share one look. A wait
/// that began a moment ago has no start yet.
///
/// It's one value with the process ID as its key. Going through a list of the waits for each session took more time than
/// all the rest: with 500 and 2,000 waiting sessions a poll took 12 and 144 ms, and it takes 6 and 36 ms with this table
/// (medians on PostgreSQL 18).
/// https://www.postgresql.org/docs/current/view-pg-locks.html
const LOCK_WAIT_STARTS: &str = "lock_waits AS MATERIALIZED (SELECT pg_catalog.jsonb_object_agg(pid,pg_catalog.jsonb_build_array(extract(epoch FROM waitstart),pg_catalog.concat_ws(':',locktype,database,relation,page,tuple,virtualxid,transactionid,classid,objid,objsubid))) AS by_pid FROM pg_catalog.pg_locks WHERE NOT granted AND pid IS NOT NULL),";

/// The most locks that a server may be able to hold for this list to be read. The view goes through all of them, while
/// no session can take or release one. The server doesn't count them, but its settings say how many fit.
///
/// Median of 25 polls with five waiting sessions, PostgreSQL 15 and 18: 40,000 locks take 15 to 17 ms, 320,000 about
/// 100 ms, 500,000 about 200 ms and 1,000,000 360 to 420 ms. A server with 5,000 connections and the default of 64
/// locks for each can hold 320,000.
pub const MAX_POSSIBLE_LOCKS: u64 = 350_000;

/// https://www.postgresql.org/docs/current/runtime-config-locks.html
pub const LOCK_TABLE_SIZE: &str = "(pg_catalog.current_setting('max_locks_per_transaction')::bigint*(pg_catalog.current_setting('max_connections')::bigint+pg_catalog.current_setting('max_prepared_transactions')::bigint))";

fn lock_wait_columns() -> String {
    const WAITS: &str = "a.wait_event_type='Lock'";
    format!(
        ",CASE WHEN {WAITS} AND {LOCK_TABLE_SIZE}<={MAX_POSSIBLE_LOCKS} THEN (SELECT floor((w.now-w.began)*1000)::text FROM (SELECT extract(epoch FROM stamp.at) AS now,((SELECT by_pid FROM lock_waits)->a.pid::text->>0)::numeric AS began) w WHERE w.now>=w.began) END AS {LOCK_WAIT_MS},
        CASE WHEN {WAITS} AND {LOCK_TABLE_SIZE}<={MAX_POSSIBLE_LOCKS} THEN (SELECT by_pid FROM lock_waits)->a.pid::text->>1 END AS {WAITED_LOCK},
        CASE WHEN {WAITS} AND {LOCK_TABLE_SIZE}>{MAX_POSSIBLE_LOCKS} THEN {LOCK_TABLE_SIZE}::text END AS {POSSIBLE_LOCKS}"
    )
}

/// The columns that `most_useful_first` adds.
pub fn counted_columns() -> String {
    let names = [ROWS_IN_SCOPE, LOCK_WAITING_ROWS, WAITING_ROWS, RUNNING_ROWS, LEFT_OPEN_ROWS];
    names.map(|name| format!(",a.{name}::text AS {name}")).concat()
}

/// `query` is text that the server holds already. Only an open transaction that runs nothing sends it.
pub fn last_statement_columns() -> String {
    format!(",{}", LAST_STATEMENT.select(&format!("a.{LEFT_OPEN}"), MAX_LAST_STATEMENT_BYTES))
}

/// What the activity view of an engine's servers offers. Each engine says it.
#[derive(Clone, Copy, Debug)]
pub struct ViewColumns {
    pub query_id: bool,
    pub user_names: UserNames,
    /// What the view shows as the wait of a session that works. PostgreSQL shows no wait then.
    pub works: Option<&'static str>,
}

impl ViewColumns {
    /// Whether a session waits for anything.
    fn waits(self) -> String {
        let works = self.works.map(|event| format!(" AND wait_event IS DISTINCT FROM '{event}'"));
        format!("wait_event_type IS NOT NULL{}", works.unwrap_or_default())
    }

    /// The type of its wait and the wait, both without a value while it works.
    fn wait(self) -> String {
        match self.works {
            None => "a.wait_event_type,a.wait_event".into(),
            Some(event) => format!(
                "CASE WHEN a.wait_event IS DISTINCT FROM '{event}' THEN a.wait_event_type END AS wait_event_type,NULLIF(a.wait_event,'{event}') AS wait_event"
            ),
        }
    }
}

/// Where the name of a session's user comes from. Both ways give the same names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserNames {
    /// The view has it. For that it goes through the users.
    InView,
    /// The server looks it up by the user's number, and remembers it for the other sessions of the same user.
    /// https://www.postgresql.org/docs/current/functions-info.html#FUNCTIONS-INFO-CATALOG
    LookedUp,
}

impl UserNames {
    fn column(self) -> &'static str {
        match self {
            Self::InView => "a.usename",
            // For a user that is gone, the function gives this text instead of a name.
            Self::LookedUp => {
                "NULLIF(pg_catalog.pg_get_userbyid(a.usesysid)::text,'unknown (OID='||a.usesysid::text||')')"
            }
        }
    }
}

pub fn query_layout(
    columns: ViewColumns,
    backend_types: &str,
    extra_columns: &str,
    lock_waits: LockWaits,
    limit: usize,
) -> String {
    let sessions = format!(
        "pg_catalog.pg_stat_activity WHERE pid<>pg_catalog.pg_backend_pid()
             AND datid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())
             AND backend_type IN ({backend_types})"
    );
    let (starts, age) = match lock_waits {
        LockWaits::Dated => (LOCK_WAIT_STARTS, lock_wait_columns()),
        LockWaits::Shown | LockWaits::Hidden => ("", String::new()),
    };
    metadata_query(
        columns,
        &format!("{extra_columns}{}{}{age}", counted_columns(), last_statement_columns()),
        &most_useful_first(columns, &sessions, lock_waits),
        limit,
        starts,
    )
}

pub fn target_query(columns: ViewColumns, pid: u32, backend_types: &str, extra_columns: &str) -> String {
    metadata_query(
        columns,
        extra_columns,
        &format!(
            "SELECT * FROM pg_catalog.pg_stat_activity WHERE pid={pid} AND pid<>pg_catalog.pg_backend_pid()
             AND datid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())
             AND backend_type IN ({backend_types})"
        ),
        1,
        "",
    )
}

pub fn metadata_query(columns: ViewColumns, extra_columns: &str, selection: &str, limit: usize, ctes: &str) -> String {
    let limit = super::bounded_rows(u32::try_from(limit).unwrap_or(u32::MAX));
    let query_id = if columns.query_id { "a.query_id::text" } else { "NULL::text" };
    let (user, wait) = (columns.user_names.column(), columns.wait());
    format!(
        "WITH {ctes}stamp AS (SELECT pg_catalog.clock_timestamp() AS at)
        SELECT {} AS observed_at,a.pid::text AS pid,{} AS backend_start,{} AS query_start,{} AS transaction_start,
        a.datid::text AS database_oid,a.datname AS database,a.backend_type,{user} AS username,a.application_name,
        coalesce(a.client_hostname,pg_catalog.host(a.client_addr)) AS host,coalesce(a.state,a.backend_type) AS state,
        {wait},{} AS elapsed_ms,{} AS transaction_ms,{} AS idle_ms,
        {query_id} AS query_id{extra_columns}
        FROM stamp LEFT JOIN LATERAL ({selection} LIMIT {limit}) a ON true",
        iso_micros("stamp.at"),
        iso_micros("a.backend_start"),
        iso_micros("a.query_start"),
        iso_micros("a.xact_start"),
        age("a.query_start"),
        age("a.xact_start"),
        age("a.state_change")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    const NOW: &str = "2026-01-17T10:12:07.000003Z";
    const START: &str = "2026-01-17T10:00:00.000005Z";

    struct Row<const N: usize>([(&'static str, Option<&'static str>); N]);

    impl<const N: usize> NativeRow for Row<N> {
        fn value(&self, alias: &str) -> Option<Option<&str>> {
            self.0.iter().find(|(name, _)| *name == alias).map(|(_, value)| *value)
        }
    }

    fn ready<T>(result: impl Future<Output = T>) -> T {
        match pin!(result).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(result) => result,
            Poll::Pending => panic!("the scripted query completes immediately"),
        }
    }

    fn actor(at: &'static str, pid: Option<&'static str>, state: &'static str) -> Row<8> {
        Row([
            ("observed_at", Some(at)),
            ("pid", pid),
            ("state", Some(state)),
            ("backend_start", Some(START)),
            ("query_start", Some(NOW)),
            ("database_oid", Some("42")),
            ("database", Some("fixture")),
            ("backend_type", Some("client backend")),
        ])
    }

    #[test]
    fn a_wait_for_a_page_in_memory_has_the_same_class_before_and_since_19() {
        for native in ["BufferPin: BufferPin", "Buffer: BufferExclusive"] {
            assert_eq!(wait_class(native), Some(culprit_model::waits::WaitClass::Latch), "{native}");
        }
        assert_eq!(wait_class("Extension: Extension"), None);
    }

    #[test]
    fn activity_batch_preserves_native_time_coverage_and_actor_identity() {
        let visible = actor(NOW, Some("7"), "active");
        let first = acquire("42", culprit_yugabyte_portable::PROFILE.grammar(), 1, |limit| {
            assert_eq!(limit, 2);
            let lookahead = actor(NOW, Some("bad"), "active");
            std::future::ready(Ok(vec![visible, lookahead]))
        });
        let result = ready(first).unwrap();
        assert_eq!(result.observed_at, canonical_time(NOW).unwrap());
        assert_eq!(result.native_rows, 2);
        assert!(result.limited);
        let acquired = result.rows[0].1.as_ref().unwrap();
        assert!(acquired.session_database);
        assert_eq!(acquired.key.session.generation, START);
        assert_eq!(acquired.statement_identity(), Some(statement_identity("7", START, NOW)));

        let no_rows = ready(acquire("42", culprit_yugabyte_portable::PROFILE.grammar(), 1, |_| {
            std::future::ready(Ok(vec![actor(NOW, None, "disabled")]))
        }))
        .unwrap();
        assert_eq!(no_rows.native_rows, 0);
        assert!(no_rows.rows.is_empty());
        assert!(!no_rows.limited);

        let hidden = ready(acquire("42", culprit_yugabyte_portable::PROFILE.grammar(), 1, |_| {
            std::future::ready(Ok(vec![actor(NOW, Some("7"), "disabled")]))
        }))
        .unwrap();
        assert_eq!(hidden.native_rows, 1);
        assert!(hidden.rows[0].1.is_none());
        let unseen = [("observed_at", Some(NOW)), ("pid", Some("7")), ("state", None), ("backend_start", None)];
        let grammar = culprit_yugabyte_portable::PROFILE.grammar();
        assert!(ActivityRow::decode(&Row(unseen), "42", grammar).unwrap().is_none());
        let nobody = DerivedUnseen::Withheld { user: None, application: None };
        assert_eq!(withheld(&Row(unseen)), Some(nobody), "a process of the server itself has no user");
        let names = [("username", Some("payroll")), ("application_name", Some(""))];
        let named = Row([unseen[1], unseen[2], names[0], names[1]]);
        let user = Some("payroll".into());
        assert_eq!(withheld(&named), Some(DerivedUnseen::Withheld { user, application: None }));
        assert_eq!(withheld(&actor(NOW, Some("7"), "idle")), None, "the login may see it");
        assert_eq!(withheld(&Row([("pid", None), ("state", None)])), None, "nobody has this number");
        let nobody_asked = Row([unseen[0], unseen[1], unseen[3]]);
        let refused = ActivityRow::decode(&nobody_asked, "42", grammar).err().unwrap();
        assert_eq!(CollectionStop::from_error(&refused), CollectionStop::InvalidPage, "an answer without the column");

        let inconsistent = ready(acquire("42", culprit_yugabyte_portable::PROFILE.grammar(), 1, |_| {
            std::future::ready(Ok(vec![actor(NOW, None, "disabled"), actor(START, None, "disabled")]))
        }));
        assert_eq!(CollectionStop::from_error(&inconsistent.err().unwrap()), CollectionStop::InvalidPage);
        for reason in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed] {
            let grammar = culprit_yugabyte_portable::PROFILE.grammar();
            let failure = ready(acquire::<Row<0>, _>("42", grammar, 1, |_| std::future::ready(Err(reason.error()))));
            assert_eq!(CollectionStop::from_error(&failure.err().unwrap()), reason);
        }
    }

    /// Tried on PostgreSQL 14 and 18 and on YugabyteDB, with everything that a client can send before the statement that took
    /// a lock, and with a procedure that commits.
    #[test]
    fn only_a_transaction_that_is_no_older_than_its_query_began_with_it() {
        let began = |transaction: Option<&'static str>, query: Option<&'static str>, state: &'static str| {
            let [at, pid, _, backend, _, oid, database, kind] = actor(NOW, Some("7"), state).0;
            let of = [at, pid, ("state", Some(state)), backend, ("query_start", query), oid, database, kind];
            let [a, b, c, d, e, f, g, h] = of;
            let row = Row([a, b, c, d, e, f, g, h, ("transaction_start", transaction)]);
            let found = ActivityRow::decode(&row, "42", culprit_yugabyte_portable::PROFILE.grammar()).unwrap().unwrap();
            found.into_point().unwrap().session_context.began_with_query
        };
        let (earlier, later) = (Some("2026-01-17T10:12:06.999999Z"), Some("2026-01-17T10:12:07.000004Z"));
        for state in ["active", "idle in transaction"] {
            assert!(began(Some(NOW), Some(NOW), state), "{state}");
            assert!(began(later, Some(NOW), state), "a procedure had committed: {state}");
            assert!(!began(earlier, Some(NOW), state), "BEGIN came first: {state}");
            assert!(!began(None, Some(NOW), state), "{state}");
        }
        assert!(!began(Some(NOW), None, "idle in transaction"));
        assert!(!began(Some(NOW), Some(NOW), "fastpath function call"), "its text is that of the query before it");
        assert!(!began(Some(NOW), Some(NOW), "idle in transaction (aborted)"), "it has no lock any more");
    }

    /// What a server answers that has more sessions than the poll takes, or exactly as many.
    fn crowded(
        all: Option<&'static str>,
        waiting: Option<&'static str>,
        rows: usize,
    ) -> Result<ActivityBatch<Row<10>>> {
        const PIDS: [&str; 4] = ["7", "8", "9", "10"];
        let session = |pid| {
            let [at, id, state, backend, query, oid, database, kind] = actor(NOW, Some(pid), "active").0;
            let waiting = (LOCK_WAITING_ROWS, waiting);
            Row([at, id, state, backend, query, oid, database, kind, (ROWS_IN_SCOPE, all), waiting])
        };
        ready(acquire("42", culprit_yugabyte_portable::PROFILE.grammar(), 3, |_| {
            std::future::ready(Ok(PIDS[..rows].iter().copied().map(session).collect()))
        }))
    }

    #[test]
    fn a_poll_reports_how_many_sessions_the_server_had_and_not_how_many_it_took() {
        for (all, rows, native_rows, limited) in [
            (Some("3"), 3, 3, false),
            (Some("4"), 4, 4, true),
            (Some("681"), 4, 681, true),
            (Some("681"), 3, 681, true),
            (Some("100000"), 4, MAX_ACTIVITY_NATIVE_ROWS - 1, true),
            (Some("4000000"), 4, MAX_ACTIVITY_NATIVE_ROWS, true),
            (None, 3, 3, false),
            (None, 4, 4, true),
        ] {
            let poll = crowded(all, None, rows).unwrap();
            assert_eq!((poll.native_rows, poll.limited), (native_rows, limited), "{all:?} with {rows} rows");
            assert_eq!((poll.rows.len(), poll.counted), (rows.min(3), CountedSessions::default()));
        }
    }

    #[test]
    fn a_view_of_the_sessions_says_what_it_left_out_and_nothing_if_all_are_there() {
        assert!(left_out(3, 3).is_none() && left_out(0, 0).is_none());
        let note = left_out(500, 1_204).unwrap();
        assert!(note.as_str().starts_with("Shows 500 of this database's 1204 sessions."), "{note:?}");
        assert!(left_out(3, 4).is_some());
    }

    #[test]
    fn a_full_answer_at_the_highest_limit_counts_as_cut_off() {
        let highest = CollectionBudget::upper_limits().max_snapshot_rows as usize;
        assert!(is_cut_off(highest, highest));
        assert!(!is_cut_off(highest, highest - 1));
        assert!(!is_cut_off(highest - 1, highest - 1), "one row more would have told");
        assert!(is_cut_off(highest - 1, highest));
        assert!(is_cut_off(highest + 1, highest), "the query asks for no more than the highest limit");
    }

    #[test]
    fn a_lock_wait_says_how_long_it_lasts_and_one_that_just_began_stays_unknown() {
        for (started, expected) in [(Some("1400"), Some(1_400)), (Some("0"), Some(0)), (None, None)] {
            let [at, id, state, backend, query, oid, database, kind] = actor(NOW, Some("7"), "active").0;
            let wait = [("wait_event_type", Some("Lock")), ("wait_event", Some("transactionid"))];
            let [class, event] = wait;
            let row = Row([at, id, state, backend, query, oid, database, kind, class, event, (LOCK_WAIT_MS, started)]);
            let actor = ActivityRow::decode(&row, "42", culprit_yugabyte_portable::PROFILE.grammar()).unwrap().unwrap();
            assert_eq!(actor.waiting_on_lock, Some(true));
            assert_eq!(actor.lock_wait_ms, expected.map(Counter::new));
        }
        let later = Row([("lock_wait_ms", Some("-3"))]);
        assert!(optional_counter(&later, LOCK_WAIT_MS).is_err(), "a wait can't begin after its poll");
    }

    #[test]
    fn a_server_that_can_hold_too_many_locks_says_so_instead_of_when_the_waits_began() {
        let poll = |locks| {
            let [at, id, state, backend, query, oid, database, kind] = actor(NOW, Some("7"), "active").0;
            let row = Row([at, id, state, backend, query, oid, database, kind, (POSSIBLE_LOCKS, locks)]);
            ready(acquire("42", culprit_yugabyte_portable::PROFILE.grammar(), 1, |_| std::future::ready(Ok(vec![row]))))
                .map(|poll| poll.unread_lock_waits)
        };
        assert_eq!(poll(None).unwrap(), None);
        let unread = UnreadLockWaits { possible_locks: 640_000, limit: MAX_POSSIBLE_LOCKS };
        assert_eq!(poll(Some("640000")).unwrap(), Some(unread));
        assert!(poll(Some("many")).is_err());
    }

    /// Another connection can begin with the number of one that ended while the server makes its list.
    #[test]
    fn one_session_that_cannot_be_true_costs_only_itself() {
        const LATER: &str = "2026-01-17T10:12:06.000000Z";
        let session = |pid, started, elapsed| {
            let [at, id, state, _, query, oid, database, kind] = actor(NOW, Some(pid), "active").0;
            Row([at, id, state, ("backend_start", Some(started)), query, oid, database, kind, ("elapsed_ms", elapsed)])
        };
        let poll = |sessions: Vec<Row<9>>| {
            let all = sessions.len();
            let grammar = culprit_yugabyte_portable::PROFILE.grammar();
            let poll = ready(crate::activity_point::acquire("42", grammar, all, |_| std::future::ready(Ok(sessions))))?;
            assert_eq!((poll.native_rows as usize, poll.limited), (all, false), "the server has that many");
            let listed = poll.records.into_iter().filter_map(|(_, point)| point).map(|point| point.key.session);
            let listed = listed.map(|session| (session.id, session.generation)).collect::<Vec<_>>();
            Ok::<_, culprit_model::Error>((listed, poll.unfit))
        };
        let other = || session("8", START, None);
        let one = |why| vec![UnfitRows { why, rows: 1 }];
        let of = |pid: &str, started: &str| (pid.to_owned(), started.to_owned());
        for (first, why) in [
            (session("7", START, Some("-3")), UnfitRow::Impossible),
            (session("8", START, None), UnfitRow::ListedTwice),
        ] {
            assert_eq!(poll(vec![first, other()]).unwrap(), (vec![of("8", START)], one(why)));
        }
        for sessions in [[START, LATER], [LATER, START]].map(|began| began.map(|began| session("8", began, None))) {
            assert_eq!(poll(sessions.into()).unwrap(), (vec![of("8", LATER)], one(UnfitRow::EndedSession)));
        }
        let error = poll(vec![session("7", START, Some("-3"))]).err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage, "nothing is left to report");
    }

    #[test]
    fn a_count_that_contradicts_its_own_poll_is_refused_and_a_missing_one_stays_unknown() {
        for (waiting, expected) in [(Some("0"), Some(0)), (Some("5"), Some(5)), (Some("681"), Some(681)), (None, None)]
        {
            assert_eq!(crowded(Some("681"), waiting, 4).unwrap().counted.waiting_for_lock, expected);
        }
        for (all, waiting) in [(Some("681"), Some("682")), (Some("3"), None), (Some("many"), None), (None, Some("5"))] {
            let error = crowded(all, waiting, 4).err().unwrap();
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage, "{all:?} {waiting:?}");
        }
    }

    /// Two of 700 sessions came. The server says how many of each kind it has.
    #[test]
    fn a_poll_that_was_cut_off_hands_on_how_many_sessions_of_each_kind_the_server_has() {
        let poll = |kinds: [(&'static str, Option<&'static str>); 4]| {
            let sessions = ["7", "8"].map(|pid| {
                let [at, id, state, backend, query, oid, database, kind] = actor(NOW, Some(pid), "active").0;
                let [lock, wait, run, open] = kinds;
                let all = (ROWS_IN_SCOPE, Some("700"));
                Row([at, id, state, backend, query, oid, database, kind, all, lock, wait, run, open])
            });
            let grammar = culprit_yugabyte_portable::PROFILE.grammar();
            ready(acquire("42", grammar, 1, |_| std::future::ready(Ok(sessions.into()))))
        };
        let of = |lock, wait, run, open| {
            [(LOCK_WAITING_ROWS, lock), (WAITING_ROWS, wait), (RUNNING_ROWS, run), (LEFT_OPEN_ROWS, open)]
        };
        let counted = poll(of(Some("1"), Some("2"), Some("3"), Some("4"))).unwrap().counted;
        let expected = CountedSessions {
            waiting_for_lock: Some(1),
            waiting: Some(2),
            running: Some(3),
            idle_in_transaction: Some(4),
        };
        assert_eq!(counted, expected);
        let counted = poll(of(None, None, Some("3"), Some("0"))).unwrap().counted;
        assert_eq!(
            counted,
            CountedSessions { waiting_for_lock: None, waiting: None, idle_in_transaction: Some(0), ..expected }
        );
        for too_many in
            [of(None, Some("701"), None, None), of(None, None, Some("701"), None), of(None, None, None, Some("701"))]
        {
            let error = poll(too_many).err().unwrap();
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage, "{too_many:?}");
        }
    }

    const VIEW: ViewColumns = ViewColumns { query_id: false, user_names: UserNames::InView, works: None };

    #[test]
    fn a_users_name_comes_from_the_view_or_from_the_function_and_a_user_that_is_gone_has_none() {
        let (view, function) = ("a.usename AS username", "pg_get_userbyid(a.usesysid)");
        for (user_names, own, other) in [(UserNames::InView, view, function), (UserNames::LookedUp, function, view)] {
            let sql = query_layout(ViewColumns { user_names, ..VIEW }, "'client backend'", "", LockWaits::Hidden, 501);
            assert!(sql.contains(own) && !sql.contains(other), "{sql}");
        }
        assert!(UserNames::LookedUp.column().starts_with("NULLIF("), "a text about a missing user is no name");
        for (query_id, column) in [(true, "a.query_id::text AS query_id"), (false, "NULL::text AS query_id")] {
            assert!(target_query(ViewColumns { query_id, ..VIEW }, 7, "'client backend'", "").contains(column));
        }
    }

    #[test]
    fn a_poll_orders_and_counts_before_its_limit_and_reads_no_blocking_function() {
        for (lock_waits, counts_waiters, dates_them) in
            [(LockWaits::Dated, true, true), (LockWaits::Shown, true, false), (LockWaits::Hidden, false, false)]
        {
            let sql = query_layout(VIEW, "'client backend'", "", lock_waits, 501);
            let place = |part: &str| sql.find(part).unwrap_or_else(|| panic!("{part} is missing in {sql}"));
            let classes = ["wait_event_type='Lock' THEN 0", "THEN 1", "THEN 2", "ELSE 3 END", "LIMIT 501"].map(place);
            assert!(classes.is_sorted() && place("ORDER BY") < classes[0], "{sql}");
            assert!(place("count(*) OVER ()") < place("ORDER BY"));
            // The oldest 50 of each kind come before the crowd, except of those that only are connected.
            let first =
                ["ORDER BY CASE", "ELSE 3 END=3 OR row_number() OVER (PARTITION BY CASE", ")>50,CASE"].map(place);
            assert!(first.is_sorted(), "{sql}");
            // Every engine shows what a session does. A hidden one or one that isn't tracked makes the number unknown.
            for (kind, name) in [
                ("state IN ('active','fastpath function call') AND wait_event_type IS NOT NULL", "waiting_rows"),
                ("state IN ('active','fastpath function call')", "running_rows"),
                ("state IN ('idle in transaction','idle in transaction (aborted)')", "left_open_rows"),
            ] {
                let count = format!(
                    "CASE WHEN bool_and(backend_start IS NOT NULL AND state IS DISTINCT FROM 'disabled') OVER () \
                     THEN count(*) FILTER (WHERE {kind}) OVER () END AS {name}"
                );
                assert!(place(&count) < place("ORDER BY"), "{sql}");
                assert!(sql.contains(&format!(",a.{name}::text AS {name}")), "{sql}");
            }
            assert_eq!(sql.contains("FILTER (WHERE wait_event_type='Lock') OVER ()"), counts_waiters);
            assert!(!sql.contains("pg_blocking_pids"), "a healthy poll asks nobody for blockers");
            // The list of waits is read by the sessions that wait for a lock, and by nobody else.
            let columns = lock_wait_columns();
            assert_eq!(sql.contains(&columns), dates_them, "{sql}");
            assert!(columns.starts_with(",CASE WHEN a.wait_event_type='Lock' AND (pg_catalog.current_setting("));
            assert!(columns.contains("<=350000 THEN (SELECT") && columns.contains(">350000 THEN (pg_catalog."));
            assert_eq!(sql.matches("lock_waits").count(), if dates_them { 3 } else { 0 });
            assert_eq!(sql.matches("pg_locks").count(), usize::from(dates_them));
        }
        assert_eq!(LOCK_WAIT_STARTS.matches("AS MATERIALIZED").count(), 1, "one look at the locks for all of them");
        assert!(lock_wait_columns().contains("->a.pid::text->>0"), "each session finds its own wait by its key");
        assert!(!lock_wait_columns().contains(".pid=a.pid"), "nobody goes through the list of the waits");
        let one = target_query(VIEW, 7, "'client backend'", "");
        assert!(!one.contains(ROWS_IN_SCOPE) && !one.contains("ORDER BY"));
    }

    /// Counted and listed sessions have to agree on who waits.
    #[test]
    fn a_session_that_works_waits_for_nothing_also_where_the_view_calls_that_a_wait() {
        let sql = |works| query_layout(ViewColumns { works, ..VIEW }, "'client backend'", "", LockWaits::Hidden, 501);
        let (plain, named) = (sql(None), sql(Some("Busy")));
        assert!(plain.contains("wait_event_type IS NOT NULL) OVER () END AS waiting_rows"), "{plain}");
        assert!(plain.contains(" AS state,\n        a.wait_event_type,a.wait_event,"), "{plain}");
        let waits = "wait_event_type IS NOT NULL AND wait_event IS DISTINCT FROM 'Busy') OVER () END AS waiting_rows";
        assert!(named.contains(waits), "{named}");
        assert!(named.contains("CASE WHEN a.wait_event IS DISTINCT FROM 'Busy' THEN a.wait_event_type END"), "{named}");
        assert!(named.contains("NULLIF(a.wait_event,'Busy') AS wait_event"), "{named}");
        assert_eq!(named.matches("'Busy'").count(), 3, "it still counts as a session that runs something");
    }

    #[test]
    fn generation_timestamp_emits_fixed_six_digit_utc_and_refuses_leap_seconds() {
        assert_eq!(generation_timestamp("2020-01-01T11:50:00Z").unwrap(), "2020-01-01T11:50:00.000000Z");
        assert_eq!(generation_timestamp("2020-01-01T11:50:00.000001+00:00").unwrap(), "2020-01-01T11:50:00.000001Z");
        assert!(generation_timestamp("2020-01-01T11:50:60.000000Z").is_err());
        assert!(generation_timestamp("2020-01-01T11:50:60Z").is_err());
    }

    #[test]
    fn the_text_of_a_session_that_runs_nothing_is_its_last_statement_and_never_its_current_one() {
        use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
        let point = |state, text: Option<&'static str>, bytes| {
            let [at, id, state, backend, query, oid, database, kind] = actor(NOW, Some("7"), state).0;
            let row = Row([
                at,
                id,
                state,
                backend,
                query,
                oid,
                database,
                kind,
                (LAST_STATEMENT.text, text),
                (LAST_STATEMENT.bytes, bytes),
                (LAST_STATEMENT.cut, bytes.map(|bytes| if bytes == "1023" { "true" } else { "false" })),
            ]);
            ActivityRow::decode(&row, "42", culprit_yugabyte_portable::PROFILE.grammar())
                .unwrap()
                .unwrap()
                .into_point()
                .unwrap()
        };
        let unread = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
        let ended = |state, text, bytes| {
            let point = point(state, text, bytes);
            assert_eq!(point.statement, unread, "{state}: it runs nothing");
            match point.previous {
                Some(PreviousRequest::Statement { text: DefinitionPayload::Unavailable { reason } }) => Err(reason),
                Some(PreviousRequest::Statement { text }) if text.is_cut() => Ok("a beginning".into()),
                Some(PreviousRequest::Statement { text: DefinitionPayload::Available { text, .. } }) => Ok(text),
                other => panic!("{state}: the server was asked for a statement: {other:?}"),
            }
        };
        const UPDATE: &str = "UPDATE orders SET total = 0";
        let open = "idle in transaction";
        assert!(ended(open, Some(UPDATE), Some("27")).unwrap().starts_with("UPDATE orders SET total"));
        assert_eq!(ended(open, Some(UPDATE), Some("1023")).unwrap(), "a beginning");
        for (text, bytes, reason) in [
            (Some("SELECT 1 FROM people WHERE name = Canary"), "40", PayloadUnavailable::NotUnderstood),
            (Some("<insufficient privilege>"), "24", PayloadUnavailable::Restricted),
        ] {
            assert_eq!(ended("idle in transaction (aborted)", text, Some(bytes)), Err(reason), "{text:?}");
        }
        for (text, bytes, reason) in [
            (Some("<insufficient privilege>"), "24", PayloadUnavailable::Restricted),
            (None, "4097", PayloadUnavailable::Oversized),
            (None, "4096", PayloadUnavailable::Missing),
            (Some(""), "0", PayloadUnavailable::Missing),
        ] {
            assert_eq!(ended("idle in transaction", text, Some(bytes)), Err(reason), "{text:?} {bytes}");
        }
        assert_eq!(point("idle", None, None).previous, None, "nobody asked for it");
        let running = point("active", Some(UPDATE), Some("27"));
        assert_eq!((running.previous, running.statement), (None, unread));
    }

    #[test]
    fn a_statement_that_sleeps_pauses_and_every_other_wait_does_not() {
        for (kind, event, pauses) in [
            ("Timeout", "PgSleep", true),
            ("Timeout", "VacuumDelay", false),
            ("Lock", "transactionid", false),
            ("IO", "DataFileRead", false),
        ] {
            let [at, id, state, backend, query, oid, database, client] = actor(NOW, Some("7"), "active").0;
            let wait = [("wait_event_type", Some(kind)), ("wait_event", Some(event))];
            let row = Row([at, id, state, backend, query, oid, database, client, wait[0], wait[1]]);
            let grammar = culprit_yugabyte_portable::PROFILE.grammar();
            let point = ActivityRow::decode(&row, "42", grammar).unwrap().unwrap().into_point().unwrap();
            assert_eq!(point.is_pausing(), pauses, "{kind}: {event}");
        }
    }

    #[test]
    fn a_poll_asks_for_the_last_statement_of_open_transactions_only() {
        let sql = query_layout(VIEW, "'client backend'", "", LockWaits::Shown, 501);
        let open = "CASE WHEN a.state IN ('idle in transaction','idle in transaction (aborted)')";
        assert!(sql.contains(&format!(
            "{open} AND pg_catalog.octet_length(a.query)<=4096 THEN a.query END AS last_statement,"
        )));
        // The text, its length and whether it is cut.
        assert_eq!((sql.matches(open).count(), sql.matches("a.query END").count()), (3, 1), "{sql}");
    }
}
