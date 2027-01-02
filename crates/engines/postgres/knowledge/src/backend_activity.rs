//! Native activity and relation-lock participants from the same PostgreSQL read.
use crate::{
    relation_locks::PostgresLockPoint,
    transaction_metadata::{ActorWitness, TransactionActor},
};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, ClientName, GrammarProfile, Result, i18n::ReportText, plan::PayloadUnavailable,
    profile::UNKNOWN_SESSION_STATE,
};
use culprit_postgres_portable::PROFILE;
use culprit_protocol::{
    CollectionStop, NativeRow, Session, SessionStatementContext,
    activity::{
        ActivityDetailStatus, ActivityLock, ActivityPoint, ActivitySession, ActivityWaitOwner, CountedSessions,
        LockWait, MissingPart, NativeSessionDetails, RequestPoint, RequestSession, SessionKind,
    },
    own_rows::Lends,
};
use family_knowledge::{
    activity::{self, ActivityRow},
    activity_point::BackendSample,
};
use std::{cmp::Reverse, collections::BTreeSet, future::Future};

pub type BackendPoint = ActivityPoint<BackendSample, PostgresLockPoint>;

/// The session of a host's request, which has the facts of a backend if it is one of PostgreSQL.
pub trait HostSession: RequestSession + Lends<BackendSample> {}

impl<Session: RequestSession + Lends<BackendSample>> HostSession for Session {}

impl TransactionActor for BackendPoint {
    fn transaction_witness(&self) -> Option<ActorWitness<'_>> {
        transaction_witness(self, &self.session_context)
    }

    fn transaction_database_matches(&self, database: &str) -> bool {
        self.database_context_is_consistent(database)
    }
}

impl<N: NativeSessionDetails + Lends<BackendSample>, L: ActivityLock> TransactionActor for RequestPoint<N, L> {
    fn transaction_witness(&self) -> Option<ActorWitness<'_>> {
        transaction_witness(self, self.session_context.as_deref()?.native.as_deref()?.lend()?)
    }

    fn transaction_database_matches(&self, database: &str) -> bool {
        self.database_context_is_consistent(database)
    }
}

/// A valid row of a backend says when the backend started, so its session can't be another one with the same PID.
fn transaction_witness<'a, S: ActivitySession, L: ActivityLock>(
    point: &'a ActivityPoint<S, L>,
    backend: &'a BackendSample,
) -> Option<ActorWitness<'a>> {
    let in_a_database =
        matches!(point.scope, ActivityScopeBasis::SessionDatabase | ActivityScopeBasis::RequestDatabase);
    (point.is_valid() && in_a_database).then_some(ActorWitness {
        key: &point.key,
        database_oid: backend.database_oid.as_deref(),
        backend_type: backend.backend_type.as_deref(),
        idle: point.idle,
        statement_available: point.statement.is_available(),
    })
}
fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

/// A read of the sessions has no texts. Another one asks for those of the sessions that somebody looks at.
pub(crate) const NOT_ASKED: std::result::Result<String, PayloadUnavailable> = Err(PayloadUnavailable::NotCollected);

pub struct ActivityRecord<R> {
    pub facts: Option<BackendPoint>,
    pub row: R,
    pub sql: std::result::Result<String, PayloadUnavailable>,
}

impl<R: NativeRow> ActivityRecord<R> {
    pub fn native_text(&self, name: &str) -> Option<String> {
        self.row.value(name).flatten().map(str::to_owned)
    }
}

pub struct ActivityFrame<R> {
    pub at: String,
    /// How many sessions the server had, and what they did as far as it says so. `records` can have fewer.
    pub native_rows: u32,
    pub counted: CountedSessions,
    pub records: Vec<ActivityRecord<R>>,
    pub locks: Vec<LockWait<PostgresLockPoint>>,
}

impl<R: NativeRow> ActivityFrame<R> {
    /// A frame of all the sessions that a question was about.
    pub fn of(at: String, records: Vec<ActivityRecord<R>>) -> Self {
        Self { at, native_rows: records.len() as u32, counted: CountedSessions::default(), records, locks: vec![] }
    }

    /// None of the sessions that wait for a lock is missing. A server that hides sessions from this login doesn't say how
    /// many of them wait.
    pub fn has_every_wait(&self) -> bool {
        self.counted.are_all_in(SessionKind::WaitsForLock, self.records.iter().filter_map(|row| row.facts.as_ref()))
    }

    pub fn observations(&self) -> Vec<BackendPoint> {
        self.records.iter().filter_map(|row| row.facts.clone()).collect()
    }
}

pub fn decode_row<R: NativeRow>(row: R, database_oid: &str) -> Result<ActivityRecord<R>> {
    let facts = ActivityRow::decode(&row, database_oid, PROFILE.grammar())?
        .map(ActivityRow::into_point_with_locks)
        .transpose()?;
    Ok(ActivityRecord { facts, row, sql: NOT_ASKED })
}
/// The sessions that fit into `limit`, and how many the server had.
pub async fn observe<R, F>(database_oid: &str, limit: usize, query: impl FnOnce(usize) -> F) -> Result<ActivityFrame<R>>
where
    R: NativeRow,
    F: Future<Output = Result<Vec<R>>>,
{
    let read =
        family_knowledge::activity_point::acquire_with_locks(database_oid, PROFILE.grammar(), limit, query).await?;
    let records = read.records.into_iter().map(|(row, facts)| ActivityRecord { facts, row, sql: NOT_ASKED }).collect();
    Ok(ActivityFrame {
        native_rows: read.native_rows,
        counted: read.counted,
        ..ActivityFrame::of(read.observed_at, records)
    })
}
pub fn selector(record: &ActivityRecord<impl NativeRow>) -> Result<activity::DetailTarget> {
    let facts = record.facts.as_ref().ok_or_else(invalid)?;
    activity::detail_target(&facts.key, record.row.value("query_start").flatten())
}

pub async fn enrich_for<R, F>(
    frame: &mut ActivityFrame<R>,
    selected: &BTreeSet<ActivityKey>,
    max_sql_bytes: usize,
    grammar: &GrammarProfile,
    query: impl FnOnce(String, Vec<String>, usize) -> F,
) -> Result<ActivityDetailStatus>
where
    R: NativeRow,
    F: Future<Output = Result<Vec<R>>>,
{
    let targets = frame
        .records
        .iter()
        .filter(|row| row.facts.as_ref().is_some_and(|facts| selected.contains(&facts.key)))
        .map(selector)
        .collect::<Result<Vec<_>>>()?;
    if targets.is_empty() {
        return Ok(ActivityDetailStatus::NotNeeded);
    }
    let by_pid = activity::acquire_details(&targets, max_sql_bytes, query).await?;
    for record in &mut frame.records {
        let Some(facts) = record.facts.as_mut().filter(|facts| selected.contains(&facts.key)) else {
            continue;
        };
        let pid = facts.key.session.id.parse::<u64>().map_err(|_| invalid())?;
        if let Some(detail) = by_pid.get(&pid) {
            record.sql = detail.shown();
            if facts.key.request.is_some() {
                facts.statement = detail.payload(grammar);
                facts.statement_maintenance =
                    detail.text().map(|raw| culprit_model::StatementMaintenance::classify_for_grammar(raw, grammar));
            } else {
                facts.previous = Some(detail.previous(&facts.state, grammar));
            }
        }
    }
    Ok(ActivityDetailStatus::Collected)
}

/// `command` reads the statement's command, and nothing when its first word is none.
pub fn project(record: &ActivityRecord<impl NativeRow>, command: fn(&str) -> Option<String>) -> Session {
    let row = &record.row;
    let text = |alias| row.value(alias).flatten();
    let number = |alias| text(alias)?.trim().parse::<f64>().ok().filter(|value| value.is_finite());
    let active = text("state") == Some("active");
    let (sql, sql_unavailable) = Session::sql_or_reason(record.sql.clone(), None);
    Session {
        resource_usage: None,
        progress_eligible: None,
        blocking_status: None,
        sql_context: sql.as_ref().map(|_| SessionStatementContext::of_statement(active)),
        code: None,
        activity_key: None,
        action_target: None,
        id: text("pid").unwrap_or_default().into(),
        user: text("username").map(ClientName::from),
        application: text("application_name").filter(|value| !value.is_empty()).map(ClientName::from),
        host: text("host").map(ClientName::from),
        database: text("database").map(str::to_owned),
        command: if active { sql.as_deref().and_then(command) } else { None },
        wait: if active { activity::native_wait(row) } else { None },
        waiting_on_lock: activity::waiting_on_lock(row),
        wait_resources: None,
        wait_ms: record
            .facts
            .as_ref()
            .and_then(|facts| facts.wait.as_ref())
            .and_then(|wait| wait.elapsed_ms)
            .map(|value| value.get() as f64),
        blocked_by: record
            .facts
            .as_ref()
            .and_then(|facts| facts.wait.as_ref())
            .and_then(|wait| {
                let mut owners = wait.owners.iter();
                let session = owners.clone().find(|owner| matches!(owner, ActivityWaitOwner::Session { .. }));
                session.or_else(|| owners.find(|owner| owner.is_blocker()))
            })
            .map(|owner| match owner {
                ActivityWaitOwner::Session { id: native_id, .. }
                | ActivityWaitOwner::Transaction { native_id, .. }
                | ActivityWaitOwner::Unknown { native_id, .. } => native_id.clone(),
            }),
        elapsed_ms: number(if active { "elapsed_ms" } else { "idle_ms" }),
        transaction_ms: number("transaction_ms"),
        cpu_ms: None,
        reads: None,
        sql,
        sql_unavailable,
        maintenance: if active {
            record.facts.as_ref().and_then(|facts| {
                facts.statement_maintenance.and_then(culprit_model::StatementMaintenance::maintenance_kind)
            })
        } else {
            None
        },
        state: text("state").unwrap_or(UNKNOWN_SESSION_STATE).into(),
    }
}

pub struct LiveSessions {
    pub taken_at: String,
    /// What this view can't show, in the user's words.
    pub notes: Vec<ReportText>,
    pub missing: Vec<MissingPart>,
    /// Neither the notes nor a missing part concern who waits for whom.
    pub blocking_is_complete: bool,
    pub sessions: Vec<Session>,
    pub unresolved_owners: Vec<ActivityWaitOwner>,
    pub locks: Vec<LockWait<PostgresLockPoint>>,
    pub session_actions: Vec<culprit_model::SessionAction>,
    pub session_actions_note: Option<String>,
    /// Why the sessions of others are missing, if this login may not see what they do.
    pub unseen_sessions: Option<ReportText>,
}

/// Active PostgreSQL backend wait bucket parsed from `"wait_event_type: wait_event"` (or `"CPU"` when none).
#[derive(Clone, Debug, PartialEq)]
pub struct ActiveWait {
    pub category: String,
    pub wait_type: Option<String>,
    pub tasks: f64,
}

/// Aggregate active PostgreSQL backend waits and sort descending by task count.
fn active_waits(sessions: &[Session]) -> Vec<ActiveWait> {
    let mut waits: Vec<ActiveWait> = Vec::new();
    for session in sessions.iter().filter(|s| s.state == "active") {
        let category = session.wait.as_deref().and_then(|w| w.split(':').next()).unwrap_or("CPU").to_string();
        let wait_type = session.wait.as_deref().and_then(|w| w.split_once(": ")).map(|(_, e)| e.to_string());
        match waits.iter_mut().find(|w| w.category == category && w.wait_type == wait_type) {
            Some(existing) => existing.tasks += 1.0,
            None => waits.push(ActiveWait { category, wait_type, tasks: 1.0 }),
        }
    }
    waits.sort_by(|a, b| b.tasks.total_cmp(&a.tasks));
    waits
}

impl LiveSessions {
    pub fn active_waits(&self) -> Vec<ActiveWait> {
        active_waits(&self.sessions)
    }

    pub fn wait_stats(&self) -> Vec<culprit_model::waits::NamedWait> {
        self.active_waits()
            .into_iter()
            .map(|wait| culprit_model::waits::NamedWait {
                mechanism: None,
                category: wait.category,
                wait_type: wait.wait_type,
                wait_ms: None,
                tasks: Some(wait.tasks),
            })
            .collect()
    }
}

/// Those that wait, split by their place in line: the longest wait for each lock, and the others, which stand behind it.
/// Both begin with the longest wait. If the server doesn't say which lock it is, each session counts as the first.
pub fn by_place_in_line<'a, T, Lock: 'a>(
    waiting: impl IntoIterator<Item = (T, &'a ActivityPoint<BackendSample, Lock>)>,
) -> (Vec<T>, Vec<T>) {
    let mut waiting: Vec<_> = waiting.into_iter().collect();
    waiting.sort_by_key(|(_, row)| Reverse(row.wait.as_ref().and_then(|wait| wait.elapsed_ms)));
    let mut locks = BTreeSet::new();
    let (first, behind): (Vec<_>, Vec<_>) = waiting.into_iter().partition(|(_, row)| {
        let lock = row.wait.as_ref().and_then(|wait| wait.identified_resources.first());
        lock.is_none_or(|lock| locks.insert(&lock.native.id))
    });
    let entries = |rows: Vec<(T, _)>| rows.into_iter().map(|(entry, _)| entry).collect();
    (entries(first), entries(behind))
}

pub const BLOCKING_SOURCE: &str = "postgres-blocking";
pub type BlockingRead = culprit_protocol::activity::NativeBlockingRead<
    BackendPoint,
    Option<Box<crate::maintenance_progress::PostgresMaintenanceProgressObservation>>,
>;

/// The first release with `pg_locks.waitstart`.
pub const DATED_LOCK_WAITS: u32 = 140_000;

/// PostgreSQL joins all users once, so looking up each name would save nothing.
pub fn view_columns(version: u32) -> crate::family::activity::ViewColumns {
    crate::family::activity::ViewColumns {
        query_id: crate::family::statement_texts::sessions_name_statements(version),
        user_names: crate::family::activity::UserNames::InView,
        works: None,
    }
}

/// The sessions of the database, the most useful ones first.
pub fn poll_sql(version: u32, limit: usize) -> String {
    use crate::family::activity::{LockWaits, query_layout};
    query_layout(
        view_columns(version),
        "'client backend'",
        "",
        if version >= DATED_LOCK_WAITS { LockWaits::Dated } else { LockWaits::Shown },
        limit,
    )
}

pub fn blocking_edges_sql() -> String {
    format!(
        "WITH {} SELECT a.pid::text AS pid,pg_catalog.array_to_json(pg_catalog.pg_blocking_pids(a.pid))::text AS owners FROM targets t JOIN pg_catalog.pg_stat_activity a ON a.pid=t.pid AND a.backend_start=t.backend_start AND a.query_start IS NOT DISTINCT FROM t.query_start WHERE a.wait_event_type='Lock'",
        crate::family::activity::BOUND_TARGETS_CTE
    )
}

/// Whom the sessions in `targets` wait for: everybody who has a lock that is in their way, and everybody who stands
/// ahead of them for the same one. A prepared transaction is 0.
/// https://www.postgresql.org/docs/current/functions-info.html#FUNCTIONS-INFO-SESSION
const NATIVE_OWNERS_CTE: &str = "native_owners AS MATERIALIZED (
            SELECT a.pid AS waiter_pid,unnest(pg_catalog.pg_blocking_pids(a.pid)) AS owner_pid
            FROM targets t JOIN pg_catalog.pg_stat_activity a
            ON a.pid=t.pid AND a.backend_start=t.backend_start AND a.query_start IS NOT DISTINCT FROM t.query_start
            WHERE a.wait_event_type='Lock')";

/// The blockers of a poll's waiting sessions with their own rows, in one statement. `limit` is for all of them, so each
/// session gets its best one first: somebody who waits for nothing, with the oldest transaction.
pub fn poll_blockers_sql(version: u32, limit: usize) -> String {
    let ctes = format!(
        "{},
         {NATIVE_OWNERS_CTE},
         ranked AS (SELECT o.waiter_pid,o.owner_pid,row_number() OVER (PARTITION BY o.waiter_pid
            ORDER BY a.wait_event_type IS NOT DISTINCT FROM 'Lock',a.xact_start NULLS LAST,o.owner_pid) AS place
            FROM (SELECT DISTINCT waiter_pid,owner_pid FROM native_owners) o
            LEFT JOIN pg_catalog.pg_stat_activity a ON a.pid=o.owner_pid),
         owner_context AS (SELECT owner_pid,min(place) AS place,array_agg(waiter_pid) AS blocking_waiters,
            count(*) OVER () AS blockers FROM ranked GROUP BY owner_pid),",
        crate::family::activity::BOUND_TARGETS_CTE
    );
    crate::family::activity::metadata_query(
        view_columns(version),
        &format!(
            ",a.owner_pid::text AS owner_pid,a.blockers::text AS blockers,
            pg_catalog.array_to_json(a.blocking_waiters)::text AS blocking_waiters{}",
            crate::family::activity::last_statement_columns()
        ),
        "SELECT a.*,c.owner_pid,c.place,c.blocking_waiters,c.blockers FROM owner_context c LEFT JOIN pg_catalog.pg_stat_activity a ON a.pid=c.owner_pid ORDER BY c.place,c.owner_pid",
        limit,
        &ctes,
    )
}

pub fn blocking_owner_context_sql(version: u32, owners: &std::collections::BTreeSet<u32>) -> String {
    let ids = owners.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
    let ctes = format!(
        "{},
         {NATIVE_OWNERS_CTE},
         owner_context AS (SELECT owner_pid,array_agg(DISTINCT waiter_pid) AS blocking_waiters
            FROM native_owners WHERE owner_pid IN ({ids}) GROUP BY owner_pid),",
        crate::family::activity::BOUND_TARGETS_CTE
    );
    crate::family::activity::metadata_query(
        view_columns(version),
        ",pg_catalog.array_to_json(a.blocking_waiters)::text AS blocking_waiters",
        "SELECT a.*,c.blocking_waiters FROM pg_catalog.pg_stat_activity a JOIN owner_context c ON c.owner_pid=a.pid WHERE a.pid<>pg_catalog.pg_backend_pid()",
        owners.len() + 1,
        &ctes,
    )
}

/// How long somebody has waited for the lock `w`.
pub(crate) const LOCK_WAITED_MS: &str =
    "CASE WHEN stamp.at>=w.waitstart THEN floor(extract(epoch FROM stamp.at-w.waitstart)*1000)::text END";
/// The table that the lock `w` is on, if it's one of this database, and its index.
pub(crate) const LOCK_OBJECT: &str =
    "n.nspname||'.'||o.relname AS object,CASE WHEN c.relkind IN ('i','I') THEN c.relname END AS index_name";
pub(crate) const LOCK_OBJECT_JOINS: &str = "LEFT JOIN pg_catalog.pg_class c ON c.oid=w.relation AND (w.database=0 OR w.database=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()))
        LEFT JOIN pg_catalog.pg_index ix ON ix.indexrelid=c.oid LEFT JOIN pg_catalog.pg_class o ON o.oid=coalesce(ix.indrelid,c.oid)
        LEFT JOIN pg_catalog.pg_namespace n ON n.oid=o.relnamespace";

/// One global lock snapshot per troubled poll, never one scan per waiter. Healthy polls do not read pg_locks.
pub fn blocking_lock_resources_sql() -> String {
    format!(
        "WITH {},
        current_waiters AS MATERIALIZED (SELECT a.pid FROM targets t JOIN pg_catalog.pg_stat_activity a ON a.pid=t.pid AND a.backend_start=t.backend_start AND a.query_start IS NOT DISTINCT FROM t.query_start WHERE a.wait_event_type='Lock'),
        waits AS MATERIALIZED (SELECT w.pid,w.waitstart,w.mode,w.locktype,w.relation,w.database FROM pg_catalog.pg_locks w WHERE NOT w.granted AND w.pid IN (SELECT pid FROM current_waiters)),
        stamp AS (SELECT pg_catalog.clock_timestamp() AS at)
        SELECT w.pid::text AS pid,{LOCK_WAITED_MS} AS elapsed_ms,
        w.mode,w.locktype,{LOCK_OBJECT}
        FROM waits w CROSS JOIN stamp
        {LOCK_OBJECT_JOINS}",
        crate::family::activity::BOUND_TARGETS_CTE
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::blocking_rows::metadata;

    #[test]
    fn a_session_is_a_witness_only_if_its_row_holds_together_and_says_when_it_started() {
        let witness = |change: fn(&mut BackendPoint)| {
            let mut point = decode_row(metadata(7, "42", false), "42").unwrap().facts.unwrap();
            change(&mut point);
            point.transaction_witness().map(|witness| witness.key.session.id.clone())
        };
        assert_eq!(witness(|_| {}).as_deref(), Some("7"));
        assert_eq!(witness(|point| point.request_counters = None), None, "a request without counters");
        assert_eq!(witness(|point| point.key.session.generation = "unknown".into()), None);
        assert_eq!(witness(|point| point.scope = ActivityScopeBasis::OtherDatabase), None);
    }

    fn session(state: &str, wait: Option<&str>) -> Session {
        Session {
            id: "101".into(),
            user: None,
            application: None,
            host: None,
            database: Some("app".into()),
            state: state.into(),
            command: None,
            waiting_on_lock: None,
            wait: wait.map(str::to_owned),
            wait_ms: None,
            wait_resources: None,
            blocked_by: None,
            elapsed_ms: None,
            transaction_ms: None,
            cpu_ms: None,
            reads: None,
            sql: None,
            sql_unavailable: None,
            maintenance: None,
            sql_context: None,
            code: None,
            activity_key: None,
            action_target: None,
            resource_usage: None,
            progress_eligible: None,
            blocking_status: None,
        }
    }

    #[test]
    fn the_sql_of_a_session_that_runs_nothing_is_its_last_statement() {
        for (state, context) in [
            ("active", SessionStatementContext::CurrentRequest),
            ("idle in transaction", SessionStatementContext::PreviousStatement),
            ("idle in transaction (aborted)", SessionStatementContext::PreviousStatement),
        ] {
            let row = culprit_protocol::text_query::Row::from_fields([("state".into(), Some(state.into()))]);
            let mut record = ActivityRecord { facts: None, row, sql: NOT_ASKED };
            let shown = |record: &_| {
                let session = project(record, |_| None);
                (session.sql_context, session.sql_unavailable)
            };
            assert_eq!(shown(&record), (None, Some(PayloadUnavailable::NotCollected)));
            record.sql = Err(PayloadUnavailable::Restricted);
            assert_eq!(shown(&record), (None, Some(PayloadUnavailable::Restricted)));
            record.sql = Ok("UPDATE orders SET total = 0".into());
            assert_eq!(shown(&record), (Some(context), None), "{state}");
        }
    }

    /// A login without `pg_read_all_stats` sees whose session it is, and nothing in place of its state.
    #[test]
    fn a_session_whose_state_the_server_hides_has_an_unknown_one_and_keeps_its_name() {
        let fields = [("pid", Some("101")), ("username", Some("payroll")), ("state", None)];
        let row = culprit_protocol::text_query::Row::from_fields(
            fields.map(|(name, value)| (name.to_owned(), value.map(str::to_owned))),
        );
        let hidden = ActivityRecord { facts: None, row, sql: Err(PayloadUnavailable::Restricted) };
        let session = project(&hidden, |_| None);
        assert_eq!((session.state.as_str(), session.user), (UNKNOWN_SESSION_STATE, Some("payroll".into())));
    }

    /// Both came with PostgreSQL 14.
    #[test]
    fn a_poll_asks_for_statement_ids_and_for_the_start_of_lock_waits_from_version_14_on() {
        let asks = |version| {
            let sql = poll_sql(version, 501);
            (sql.contains("a.query_id::text AS query_id"), sql.contains("waitstart"))
        };
        assert_eq!(asks(139_999), (false, false));
        assert_eq!(asks(140_000), (true, true));
        let owners =
            |version| blocking_owner_context_sql(version, &[7].into()).contains("a.query_id::text AS query_id");
        assert!(!owners(139_999) && owners(140_000));
    }

    #[test]
    fn active_waits_filters_active_backends_splits_wait_events_defaults_cpu_and_sorts_by_tasks() {
        let sessions = vec![
            session("idle", Some("Client: ClientRead")),
            session("active", Some("Lock: relation")),
            session("active", None),
            session("active", Some("Lock: relation")),
            session("active", Some("IO: DataFileRead")),
        ];
        assert_eq!(
            active_waits(&sessions),
            vec![
                ActiveWait { category: "Lock".into(), wait_type: Some("relation".into()), tasks: 2.0 },
                ActiveWait { category: "CPU".into(), wait_type: None, tasks: 1.0 },
                ActiveWait { category: "IO".into(), wait_type: Some("DataFileRead".into()), tasks: 1.0 },
            ]
        );
    }
}
