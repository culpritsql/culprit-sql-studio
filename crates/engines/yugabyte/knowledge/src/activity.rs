//! Native YSQL activity layouts for held local reads and bounded live observations.

pub mod local;
use crate::family::{
    activity::{self, ActivityRow, LockWaits, UserNames, ViewColumns},
    session_text::TextColumns,
    statement_texts::sessions_name_statements,
};
use crate::own_node::{OwnNode, view};
use culprit_model::{
    ClientName, Counter, ErrorDetail, Result,
    coverage::UnfitRows,
    message,
    plan::{ActivityClient, PayloadUnavailable},
};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeRow};
use std::future::Future;

const LIVE_ROWS: usize = 1_000;
const BACKENDS: &str = "'client backend','yb-conn-mgr worker connection'";
/// A session that waits for the row of another transaction shows `RPCWait: TableWrite` here, like any other write.
/// Only `yb_lock_status` and the session history know better.
const LOCK_WAITS: LockWaits = LockWaits::Hidden;
/// The view looks for the user of each session in the catalog, which other servers can have. Medians of 15 polls on
/// YugabyteDB 2026.1.2 with one server, in milliseconds:
///
/// | sessions, users | name from the view | looked up by number |
/// |---|---|---|
/// | 143, 2 | 51 | 2.8 |
/// | 283, 22 | 127 to 233 | 7.7 |
///
/// Its history of samples gives a process that works a name of its own, and the view shows that name as a wait.
/// <https://docs.yugabyte.com/stable/launch-and-manage/monitor-and-alert/active-session-history-monitor/>
const COLUMNS: ViewColumns =
    ViewColumns { query_id: false, user_names: UserNames::LookedUp, works: Some("OnCpu_Active") };

/// `compatibility` is the release of PostgreSQL that the server is built on.
pub fn selected_query(compatibility: u32, limit: usize) -> String {
    let columns = ViewColumns { query_id: sessions_name_statements(compatibility), ..COLUMNS };
    activity::query_layout(columns, BACKENDS, ",a.yb_backend_xid::text AS transaction_id", LOCK_WAITS, limit)
}

pub fn target_query(pid: u32) -> String {
    activity::target_query(COLUMNS, pid, "'client backend'", "")
}

/// Guarded local backend signal. Bound `$1::text[]` carries `[backend_start, node]` for Terminate
/// and `[backend_start, node, query_start]` for Cancel.
pub fn signal_backend_sql(node: OwnNode, action: culprit_model::SessionAction, database_oid: u32, pid: u32) -> String {
    let function = match action {
        culprit_model::SessionAction::Cancel => "pg_cancel_backend",
        culprit_model::SessionAction::Terminate => "pg_terminate_backend",
    };
    let request = match action {
        culprit_model::SessionAction::Cancel => {
            " AND a.state IN ('active','fastpath function call') AND a.query_start=(($1::text[])[3])::timestamptz"
        }
        culprit_model::SessionAction::Terminate => "",
    };
    // The native function signals a PID, not a generation. These predicates narrow the race but are not atomic CAS.
    format!(
        "SELECT pg_catalog.{function}(a.pid) AS signalled FROM pg_catalog.pg_stat_activity a
        WHERE a.pid={pid} AND a.datid={database_oid} AND a.backend_start=(($1::text[])[1])::timestamptz
          AND a.backend_type='client backend' AND a.pid<>pg_catalog.pg_backend_pid()
          AND COALESCE(a.application_name,'')<>'culprit'
          AND {node}=($1::text[])[2]{request}",
        node = node.text(),
    )
}

/// The same native UUID can arrive with dashes in one view and without them in another.
pub fn node_id(value: &str) -> Option<String> {
    let value = value.replace('-', "").to_ascii_lowercase();
    (value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())).then_some(value)
}

/// A process is only known by its node, because every node counts its own.
pub(crate) fn session_id(node: &str, process: impl std::fmt::Display) -> String {
    format!("{node}/{process}")
}

/// Observe optional columns before issuing a typed projection. A native view that omits one
/// can still describe sessions, but cannot supply that node or transaction identity.
pub struct LiveLayout {
    cluster: bool,
    node: bool,
    transaction: bool,
}

pub async fn live_layout<R, F>(cluster: bool, query: impl FnOnce(String, usize) -> F) -> Result<LiveLayout>
where
    R: NativeRow,
    F: Future<Output = Result<Vec<R>>>,
{
    let relation = view("pg_stat_activity", cluster);
    let sql = format!(
        "SELECT count(*) FILTER (WHERE attname='server_uuid')=1 AS node,
                count(*) FILTER (WHERE attname='yb_backend_xid')=1 AS transaction_id
         FROM pg_catalog.pg_attribute WHERE attrelid='{relation}'::regclass AND attnum>0 AND NOT attisdropped"
    );
    let rows = query(sql, 2).await?;
    let invalid =
        || CollectionStop::InvalidPage.error().with_message(message!("provider.yugabyte.error.malformed_session"));
    let [row] = rows.as_slice() else { return Err(invalid()) };
    let flag = |alias| match row.value(alias).flatten() {
        Some("t" | "true") => Ok(true),
        Some("f" | "false") => Ok(false),
        _ => Err(invalid()),
    };
    Ok(LiveLayout { cluster, node: flag("node")?, transaction: flag("transaction_id")? })
}

const LIVE_STATEMENT: TextColumns =
    TextColumns { text: "live_query", bytes: "live_query_bytes", cut: "live_query_cut" };

fn max_statement_bytes() -> usize {
    CollectionBudget::default().max_sql_bytes as usize
}

fn live_query(database_oid: u32, layout: &LiveLayout) -> String {
    let relation = view("pg_stat_activity", layout.cluster);
    let node = if layout.cluster && layout.node { "a.server_uuid::text" } else { "NULL::text" };
    let transaction = if layout.transaction { "a.yb_backend_xid::text" } else { "NULL::text" };
    let extras = format!(
        ",{node} AS node,{transaction} AS transaction_id,a.state AS live_state,
        a.client_addr::text AS live_host,{}{}",
        LIVE_STATEMENT.select("true", max_statement_bytes()),
        activity::counted_columns()
    );
    let sessions = format!(
        "{relation} WHERE datid={database_oid} AND backend_type IN ({BACKENDS})
         AND COALESCE(application_name,'') <> 'culprit'"
    );
    activity::metadata_query(
        COLUMNS,
        &extras,
        &activity::most_useful_first(COLUMNS, &sessions, LOCK_WAITS),
        LIVE_ROWS + 1,
        "",
    )
}

/// Presentation fields remain available when a visible backend has no qualified request generation.
pub struct LiveRow {
    pub pid: String,
    pub node: Option<String>,
    pub started: Option<String>,
    pub transaction_id: Option<String>,
    pub database: Option<String>,
    pub client: ActivityClient,
    pub state: Option<String>,
    pub wait: Option<String>,
    pub waiting_on_lock: bool,
    pub elapsed_ms: Option<f64>,
    pub transaction_ms: Option<f64>,
    pub statement: std::result::Result<String, PayloadUnavailable>,
    pub actor: Option<ActivityRow>,
}

pub struct LiveActivity {
    pub at: String,
    pub rows: Vec<LiveRow>,
    /// How many sessions the server had. `rows` can have fewer.
    pub native_rows: u32,
    /// The rows that can't be true. `rows` lacks them.
    pub unfit: Vec<UnfitRows>,
}

pub async fn acquire_live<R, F>(
    database_oid: u32,
    layout: LiveLayout,
    node: Option<&str>,
    query: impl FnOnce(String, usize) -> F,
) -> Result<LiveActivity>
where
    R: NativeRow,
    F: Future<Output = Result<Vec<R>>>,
{
    let sql = live_query(database_oid, &layout);
    let read =
        activity::acquire(&database_oid.to_string(), culprit_yugabyte_portable::PROFILE.grammar(), LIVE_ROWS, |cap| {
            query(sql, cap)
        })
        .await
        .map_err(|error| {
            if error.detail == Some(ErrorDetail::CollectionStopped(CollectionStop::InvalidPage)) {
                error.with_message(message!("provider.yugabyte.error.malformed_session"))
            } else {
                error
            }
        })?;
    let rows = read
        .rows
        .into_iter()
        .map(|(row, actor)| {
            let field = |alias| row.value(alias).flatten();
            let state = field("live_state");
            let (kind, event) = (field("wait_event_type"), field("wait_event"));
            let wait = match (kind, event) {
                (Some(kind), Some(event)) => Some(format!("{kind}: {event}")),
                _ => event.or(kind).map(str::to_owned),
            };
            let milliseconds =
                |alias| field(alias).and_then(|value| Counter::parse(value).ok()).map(|value| value.get() as f64);
            let text = LIVE_STATEMENT.read(&row, max_statement_bytes())?;
            Ok(LiveRow {
                pid: field("pid").unwrap_or_default().into(),
                node: if layout.cluster {
                    layout.node.then(|| field("node").and_then(node_id)).flatten()
                } else {
                    node.map(str::to_owned)
                },
                started: field("backend_start").map(str::to_owned),
                transaction_id: layout
                    .transaction
                    .then(|| field("transaction_id").map(|id| id.replace('-', "")))
                    .flatten(),
                database: field("database").map(str::to_owned),
                client: ActivityClient {
                    application: field("application_name").map(ClientName::from),
                    user: field("username").map(ClientName::from),
                    host: field("live_host").map(ClientName::from),
                },
                state: state.map(str::to_owned),
                wait,
                waiting_on_lock: wait_class(kind.unwrap_or(""), event.unwrap_or(""))
                    == culprit_model::waits::WaitClass::Lock,
                elapsed_ms: (state == Some("active")).then(|| milliseconds("elapsed_ms")).flatten(),
                transaction_ms: milliseconds("transaction_ms"),
                statement: text.map_or(Err(PayloadUnavailable::Missing), |text| text.shown()),
                actor,
            })
        })
        .collect::<Result<_>>()?;
    Ok(LiveActivity { at: read.observed_at, rows, native_rows: read.native_rows, unfit: read.unfit })
}

/// Only the native type/event establishes a category. A missing event is unknown, not measured CPU time.
pub fn wait_class(kind: &str, event: &str) -> culprit_model::waits::WaitClass {
    use culprit_model::waits::WaitClass;
    if event == "WAL_Read" {
        return WaitClass::Storage;
    }
    if event.starts_with("WAL_") || event.starts_with("Raft_WaitingFor") {
        return WaitClass::Log;
    }
    if matches!(event, "LockedBatchEntry_Lock" | "ConflictResolution_WaitOnConflictingTxns") {
        return WaitClass::Lock;
    }
    match kind.to_ascii_lowercase().as_str() {
        "cpu" => WaitClass::Cpu,
        "lock" => WaitClass::Lock,
        "lwlock" | "bufferpin" => WaitClass::Latch,
        "rpcwait" => WaitClass::Rpc,
        "diskio" | "io" => WaitClass::Storage,
        "client" => WaitClass::Network,
        _ => WaitClass::Other,
    }
}

/// The class of a wait written `type: event`, as a session shows it. `Other` is no class: the event stays unknown.
pub fn native_wait_class(native: &str) -> Option<culprit_model::waits::WaitClass> {
    let (kind, event) = native.split_once(": ")?;
    Some(wait_class(kind, event)).filter(|class| *class != culprit_model::waits::WaitClass::Other)
}

/// Native DocDB lock projection. No key bytes or SQL bodies. Binds `[transaction_uuid_or_empty]` via `$1::text[]`. The waits
/// that began first come first, and each row says how many there are. Only the kept ones get a name from the catalog.
pub fn lock_query(database: u32, transaction: Option<&str>, limit: usize) -> Result<(String, Vec<String>)> {
    let transaction = match transaction {
        None => String::new(),
        Some(value) if value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit()) => value.to_owned(),
        _ => return Err(CollectionStop::InvalidPage.error()),
    };
    let sql = format!(
        "SELECT l.node,l.pid::text AS pid,l.transaction_id::text AS transaction,l.blocked_by::text,l.mode::text,l.granted,l.locktype,
            n.nspname||'.'||c.relname AS object,CASE WHEN l.waitstart IS NOT NULL AND clock_timestamp()>=l.waitstart
                THEN floor(extract(epoch FROM clock_timestamp()-l.waitstart)*1000)::text END AS wait_ms,
            l.all_rows::text AS all_rows
         FROM (SELECT w.*,count(*) OVER () AS all_rows FROM pg_catalog.yb_lock_status(NULL,NULLIF(($1::text[])[1],'')::uuid) w
            WHERE w.database={database} AND NOT w.granted ORDER BY w.waitstart NULLS LAST,w.transaction_id LIMIT {limit}) l
         LEFT JOIN pg_catalog.pg_class c ON c.oid=l.relation LEFT JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
         ORDER BY l.waitstart NULLS LAST,l.transaction_id"
    );
    Ok((sql, vec![transaction]))
}

pub fn wait_samples_sql(database_oid: u32, cluster: bool) -> String {
    let relation = view("pg_stat_activity", cluster);
    format!(
        "SELECT state,wait_event_type AS kind,wait_event AS event,count(*)::float8 AS n
            FROM {relation} WHERE datid={} AND (state='active' OR state IS NULL)
            AND backend_type IN ('client backend','yb-conn-mgr worker connection')
            AND COALESCE(application_name,'') <> 'culprit' GROUP BY state,wait_event_type,wait_event",
        database_oid
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::CollectionStop;
    use std::{
        pin::pin,
        task::{Context, Poll, Waker},
    };

    const NODE: &str = "3d2d9e10555b4ae2a683a8402505e416";
    const NATIVE_NODE: &str = "3d2d9e10-555b-4ae2-a683-a8402505e416";
    const AT: &str = "2026-02-01T10:00:00.000005Z";
    const START: &str = "2026-02-01T09:00:00.000001Z";

    struct Row(Option<&'static str>);

    impl NativeRow for Row {
        fn value(&self, alias: &str) -> Option<Option<&str>> {
            match alias {
                "observed_at" | "query_start" => Some(Some(AT)),
                "pid" => Some(Some("7")),
                "state" | "live_state" => Some(Some("active")),
                "backend_start" => Some(self.0),
                "backend_type" => Some(Some("client backend")),
                "database_oid" => Some(Some("42")),
                "database" => Some(Some("fixture")),
                "node" => Some(Some(NATIVE_NODE)),
                "wait_event_type" => Some(Some("Lock")),
                "wait_event" => Some(Some("tuple")),
                "elapsed_ms" => Some(Some("20")),
                _ => None,
            }
        }
    }

    struct LayoutRow;

    impl NativeRow for LayoutRow {
        fn value(&self, alias: &str) -> Option<Option<&str>> {
            match alias {
                "node" => Some(Some("t")),
                "transaction_id" => Some(Some("f")),
                _ => None,
            }
        }
    }

    fn ready<T>(result: impl Future<Output = T>) -> T {
        match pin!(result).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("the scripted activity result is already available"),
        }
    }

    #[test]
    fn live_projection_keeps_the_qualified_actor_clock_and_missing_text() {
        for cluster in [false, true] {
            let layout = ready(live_layout(cluster, |sql, limit| {
                assert!(sql.contains("FROM pg_catalog.pg_attribute"));
                assert_eq!(sql.contains("gv$"), cluster);
                assert_eq!(limit, 2);
                std::future::ready(Ok(vec![LayoutRow]))
            }))
            .unwrap();
            let live = ready(acquire_live(42, layout, Some(NODE), |sql, limit| {
                assert!(sql.contains("WHERE datid=42") && sql.contains("octet_length(a.query)"));
                assert_eq!(sql.contains("a.server_uuid::text"), cluster);
                assert!(sql.contains("NULL::text AS transaction_id"));
                assert!(!sql.contains("to_jsonb"));
                assert_eq!(limit, 1001);
                std::future::ready(Ok(vec![Row(Some(START)), Row(None)]))
            }))
            .unwrap();
            assert_eq!(live.at, culprit_model::time::canonical_time(AT).unwrap());
            assert_eq!(live.native_rows, 2);
            let [qualified, hidden] = live.rows.as_slice() else { panic!("both rows stay visible") };
            assert_eq!(qualified.node.as_deref(), Some(NODE));
            assert_eq!(qualified.elapsed_ms, Some(20.0));
            assert!(qualified.waiting_on_lock);
            let target = qualified.actor.as_ref().unwrap();
            assert_eq!(&target.key.session.generation, START);
            assert!(target.session_database);
            assert_eq!(target.key.request.as_ref().unwrap().generation, AT);
            assert_eq!(qualified.statement, Err(PayloadUnavailable::Missing));
            assert!(hidden.actor.is_none());
        }
        let layout = LiveLayout { cluster: false, node: false, transaction: false };
        let failed = ready(acquire_live::<Row, _>(42, layout, Some(NODE), |_, _| {
            std::future::ready(Err(CollectionStop::Cancelled.error()))
        }));
        assert_eq!(CollectionStop::from_error(&failed.err().unwrap()), CollectionStop::Cancelled);
    }

    #[test]
    fn both_polls_keep_the_most_useful_sessions_and_count_no_waiter_that_they_cannot_see() {
        let live = |cluster| live_query(42, &LiveLayout { cluster, node: cluster, transaction: true });
        for sql in [selected_query(150_012, 501), live(false), live(true)] {
            assert!(sql.contains("count(*) OVER () AS rows_in_scope,NULL::bigint AS lock_waiting_rows,"), "{sql}");
            assert!(sql.find("ORDER BY").unwrap() < sql.find(" LIMIT ").unwrap(), "{sql}");
            assert!(
                sql.contains(",a.rows_in_scope::text AS rows_in_scope,a.lock_waiting_rows::text AS lock_waiting_rows")
            );
            assert!(sql.contains("wait_event IS DISTINCT FROM 'OnCpu_Active') OVER () END AS waiting_rows"), "{sql}");
            assert!(sql.contains("NULLIF(a.wait_event,'OnCpu_Active') AS wait_event"), "{sql}");
            assert!(sql.contains(" AS running_rows") && sql.contains(",a.running_rows::text AS running_rows"), "{sql}");
            assert!(
                sql.contains("pg_get_userbyid") && !sql.contains("a.usename"),
                "nobody goes through the users: {sql}"
            );
        }
    }

    #[test]
    fn live_sessions_and_samples_of_waits_come_from_one_node_or_from_every_node() {
        let statements = |cluster| {
            [live_query(42, &LiveLayout { cluster, node: cluster, transaction: true }), wait_samples_sql(42, cluster)]
        };
        for sql in statements(false) {
            assert!(sql.contains(" pg_catalog.pg_stat_activity WHERE datid=42") && !sql.contains("gv$"), "{sql}");
        }
        for sql in statements(true) {
            assert!(sql.contains(r#" pg_catalog."gv$pg_stat_activity" WHERE datid=42"#), "{sql}");
            assert!(!sql.contains("pg_catalog.pg_stat_"), "the cluster asks only one node: {sql}");
        }
    }

    #[test]
    fn lock_query_binds_optional_transaction_uuid() {
        let (sql, none_params) = lock_query(42, None, 100).unwrap();
        assert!(sql.contains("yb_lock_status(NULL,NULLIF(($1::text[])[1],'')::uuid)"));
        assert_eq!(none_params, [""]);
        let (sql, some_params) = lock_query(42, Some(NODE), 100).unwrap();
        assert!(!sql.contains(NODE));
        assert_eq!(some_params, [NODE]);
        assert!(lock_query(42, Some("not-a-uuid"), 100).is_err());
        // The catalog names only what the list keeps.
        let place = |part: &str| sql.find(part).unwrap_or_else(|| panic!("no {part} in {sql}"));
        assert!(place("count(*) OVER ()") < place("LIMIT 100) l") && place("LIMIT 100) l") < place("LEFT JOIN"));
    }
}
