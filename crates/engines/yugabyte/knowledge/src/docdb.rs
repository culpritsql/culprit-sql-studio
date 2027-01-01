//! Bounded projections of typed YSQL rows. The caller retains the original role, clock and population proof.

use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{Counter, Error, ErrorCode, Result, SourceState, UtcInstant, format, parse_utc_instant, t};
use culprit_protocol::CollectionStop;
use culprit_yugabyte_portable::reports::TerminationReason;

mod decode;

use crate::{
    catalog_scan::ALL_ROWS,
    long_waits::{
        HELD_ROW, LONG_CALL_SECONDS, LONG_ROW_WAIT_SECONDS, SHOWS_ROW, SHOWS_STORAGE, SLOW_STORAGE,
        YsqlStorageOperation,
    },
    own_node::OwnNode,
    probe::{ALL_STATS, AshRequests, timestamp},
};
const MAX_NODES: u32 = 1_000;
const MAX_ACTIVITY: u32 = 10_000;
const MAX_HISTORY: u32 = 1_000;
const MAX_HISTORY_WINDOW_SECONDS: f64 = 90.0 * 86_400.0;

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
#[derive(Eq, PartialOrd, Ord)]
#[serde(try_from = "String", into = "String")]
#[ts(type = "string")]
pub struct NodeId(String);

impl NodeId {
    pub fn parse(raw: &str) -> Result<Self> {
        let value = match raw.len() {
            32 => raw.to_owned(),
            36 if [8, 13, 18, 23].into_iter().all(|i| raw.as_bytes()[i] == b'-') => raw.replace('-', ""),
            _ => return Err(invalid()),
        };
        if value.len() != 32 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        Ok(Self(value.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for NodeId {
    type Error = Error;
    fn try_from(value: String) -> Result<Self> {
        Self::parse(&value)
    }
}

impl From<NodeId> for String {
    fn from(value: NodeId) -> Self {
        value.0
    }
}

fn invalid() -> Error {
    culprit_model::locate_error!(CollectionStop::InvalidPage.error())
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
pub struct CounterEpoch {
    pub node: NodeId,
    pub reset: Option<UtcInstant>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
pub struct IndexUsage {
    pub schemaname: String,
    pub relname: String,
    pub indexrelname: String,
    pub reads: Option<Counter>,
    pub nodes: u32,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
pub struct PlanHistoryRow {
    pub query: i64,
    pub id: i64,
    pub calls: Counter,
    pub total_ms: Option<f64>,
    pub mean_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub first: Option<UtcInstant>,
    pub last: Option<UtcInstant>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
pub struct ActivityRow {
    pub at: UtcInstant,
    pub query: Option<i64>,
    pub node: NodeId,
    pub component: String,
    pub kind: Option<String>,
    pub event: String,
    pub weight: f64,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
pub struct TerminationRow {
    pub query: Option<i64>,
    pub node: NodeId,
    pub started: Option<UtcInstant>,
    pub ended: UtcInstant,
    pub reason: TerminationReason,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
pub struct NodeResourceRow {
    pub uuid: NodeId,
    pub status: String,
    pub cpu_user: Option<f64>,
    pub cpu_system: Option<f64>,
    pub total: Option<Counter>,
    pub available: Option<Counter>,
    pub free: Option<Counter>,
    pub tracked: Option<Counter>,
    pub hard_limit: Option<String>,
    pub soft_limit: Option<String>,
}

pub enum Population<'a> {
    Local(Option<&'a NodeId>),
    Cluster,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Visibility {
    OwnRole(u32),
    AllStatistics,
}

pub enum ReadOutcome<Row> {
    Unavailable,
    Denied,
    Partial(Vec<Row>),
    Complete(Vec<Row>),
}

impl<Row> ReadOutcome<Row> {
    pub fn state(&self) -> SourceState {
        match self {
            Self::Unavailable | Self::Denied => SourceState::Unavailable,
            Self::Partial(_) => SourceState::Partial,
            Self::Complete(rows) if rows.is_empty() => SourceState::Empty,
            Self::Complete(_) => SourceState::Collected,
        }
    }

    pub fn complete(&self) -> Option<&[Row]> {
        match self {
            Self::Complete(rows) => Some(rows),
            _ => None,
        }
    }
}

fn iso(expression: &str) -> String {
    format!("pg_catalog.to_char(({expression}) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")
}

/// A global relation must come from the provider's configured-view probe. Local reads return its process clock
/// even when no statement reset relation exists.
pub enum StatementEpochSource<'a> {
    Global { schema: &'a str, relation: &'a str },
    Local { node: OwnNode, info_schema: Option<&'a str> },
}

pub fn statement_epochs_sql(source: StatementEpochSource<'_>) -> Result<String> {
    let profile = &culprit_yugabyte_portable::PROFILE;
    match source {
        StatementEpochSource::Global { schema, relation } => Ok(format!(
            "SELECT {} AS reset,server_uuid::text AS node FROM {}",
            iso("stats_reset"),
            crate::family::QuotedRelation::qualified(profile, schema, relation)?
        )),
        StatementEpochSource::Local { node, info_schema } => {
            let (reset, relation) = match info_schema {
                None => ("NULL::text".into(), String::new()),
                Some(schema) => (
                    iso("stats_reset"),
                    format!(
                        " FROM {}",
                        crate::family::QuotedRelation::qualified(profile, schema, "pg_stat_statements_info")?
                    ),
                ),
            };
            Ok(format!(
                "SELECT {reset} AS reset,{} AS node,{} AS started{relation}",
                node.text(),
                iso("pg_catalog.pg_postmaster_start_time()")
            ))
        }
    }
}

/// Index-use epochs are database counters. A statement reset cannot qualify this measurement.
pub fn database_epochs_sql(database_oid: u32, limit: u32) -> String {
    let limit = limit.clamp(1, MAX_NODES) + 1;
    format!(
        "SELECT server_uuid::text AS node,{} AS reset
        FROM pg_catalog.\"gv$pg_stat_database\" WHERE datid={database_oid} ORDER BY node LIMIT {limit}",
        iso("stats_reset")
    )
}

/// Retain the identity of every contributor to each sum. The server bounds the identity list by the
/// same inventory ceiling used on both sides of this read. NULL counters invalidate the whole sum.
/// The indexes that are read least come first, because a report advises about those, and each row says how many there are.
pub fn index_usage_sql(global_index_view: bool, limit: u32) -> Option<String> {
    let max_nodes = crate::probe::MAX_FANOUT_NODES;
    global_index_view.then(|| {
        format!(
            r#"SELECT schemaname,relname,indexrelname,
        CASE WHEN count(idx_scan)=count(*) THEN sum(idx_scan)::text END AS reads,
        count(*)::text AS nodes,
        CASE WHEN count(*)<={max_nodes} THEN pg_catalog.string_agg(server_uuid::text, ',') END AS contributors,
        (count(*) OVER ())::text AS {ALL_ROWS}
        FROM pg_catalog."gv$pg_stat_user_indexes"
        GROUP BY schemaname,relname,indexrelname
        ORDER BY sum(idx_scan) NULLS LAST,schemaname,relname,indexrelname LIMIT {limit}"#
        )
    })
}

/// Matching inventories and epochs qualify the cluster population. A nullable reset clock precludes a known lifetime.
pub fn common_epoch<'a>(
    expected: &BTreeSet<NodeId>,
    rechecked: &BTreeSet<NodeId>,
    before: &'a ReadOutcome<CounterEpoch>,
    after: &ReadOutcome<CounterEpoch>,
) -> Option<&'a UtcInstant> {
    fn indexed(rows: &[CounterEpoch]) -> Option<BTreeMap<&NodeId, &UtcInstant>> {
        let mut result = BTreeMap::new();
        for row in rows {
            if result.insert(&row.node, row.reset.as_ref()?).is_some() {
                return None;
            }
        }
        Some(result)
    }
    let before = indexed(before.complete()?)?;
    let after = indexed(after.complete()?)?;
    if expected != rechecked || before != after || !before.keys().copied().eq(expected) {
        return None;
    }
    before
        .into_values()
        .filter_map(|at| Some((parse_utc_instant(at.as_str()).ok()?, at)))
        .max_by_key(|(instant, _)| *instant)
        .map(|(_, at)| at)
}

/// An aggregate zero is meaningful only if the expected contributors all answered.
pub fn index_reads(row: &IndexUsage, expected_nodes: usize, stable: bool) -> Option<Counter> {
    if !stable || expected_nodes == 0 || expected_nodes != row.nodes as usize {
        return None;
    }
    row.reads
}

pub fn plan_history_sql(global_view: bool, visible: Visibility, database_oid: u32, limit: u32) -> Result<String> {
    if visible != Visibility::AllStatistics {
        return Err(Error::new(ErrorCode::PermissionDenied, t!("provider.yugabyte.error.plan_history_privilege"))
            .with_hint(t!("provider.yugabyte.error.plan_history_privilege_hint")));
    }
    let relation = crate::plan_capture::plan_relation(global_view)?;
    let limit = limit.clamp(1, MAX_HISTORY) + 1;
    // The dependency on the permission subquery must survive planning before the materializing native view runs.
    // Bind the already-selected query IDs to $1.
    Ok(format!(
        "SELECT queryid::text AS query,planid::text AS id,sum(calls)::text AS calls,
        sum(calls::float8*avg_exec_time) AS total_ms,
        sum(calls::float8*avg_exec_time)/NULLIF(sum(calls::float8),0) AS mean_ms,max(max_exec_time)::float8 AS max_ms,
        {} AS first,{} AS last FROM {relation}
        WHERE dbid={database_oid} AND queryid=ANY($1::bigint[]) AND calls>0 AND {ALL_STATS}
        GROUP BY queryid,planid ORDER BY total_ms DESC,queryid,planid LIMIT {limit}",
        iso("min(first_used)"),
        iso("max(last_used)")
    ))
}

pub struct Window {
    start: f64,
    end: f64,
}

impl Window {
    pub fn new(from: &UtcInstant, until: &UtcInstant) -> Result<Self> {
        let start = format::epoch_seconds(from.as_str()).ok_or_else(invalid)?;
        let end = format::epoch_seconds(until.as_str()).ok_or_else(invalid)?;
        Self::from_epoch_seconds(start, end)
    }

    pub fn from_epoch_seconds(start: f64, end: f64) -> Result<Self> {
        if !start.is_finite() || !end.is_finite() || end <= start || end - start > MAX_HISTORY_WINDOW_SECONDS {
            return Err(invalid());
        }
        Ok(Self { start, end })
    }

    pub fn contains(&self, at: &UtcInstant) -> bool {
        format::epoch_seconds(at.as_str()).is_some_and(|at| self.start <= at && at < self.end)
    }
}

/// What the node that answers has sampled itself. The function goes only through the time that it is asked for.
pub(crate) const LOCAL_SAMPLES: &str = "pg_catalog.yb_active_session_history(to_timestamp((($1::text[])[1])::float8),to_timestamp((($1::text[])[2])::float8))";

/// The samples of all nodes. Only a login that may turn on the global views can ask for them.
pub(crate) const ALL_SAMPLES: &str = "pg_catalog.\"gv$yb_active_session_history\"";

fn samples_of(visibility: Visibility) -> String {
    match visibility {
        Visibility::OwnRole(id) => format!("ysql_userid={id}"),
        Visibility::AllStatistics => ALL_STATS.into(),
    }
}

fn local_node_param(node: Option<&NodeId>) -> String {
    // An ambiguous local sample is read for coverage, but the row decoder cannot admit it as an owned point.
    node.map_or("unknown", NodeId::as_str).to_owned()
}

/// Binds `[start, end]` for cluster or `[start, end, node]` for local reads via `$1::text[]`.
pub fn activity_sql(
    population: Population<'_>,
    visibility: Visibility,
    database_oid: u32,
    window: &Window,
    limit: u32,
) -> (String, Vec<String>) {
    let mut params = vec![window.start.to_string(), window.end.to_string()];
    let (relation, node) = match population {
        Population::Cluster => (ALL_SAMPLES, "server_uuid::text"),
        Population::Local(node) => {
            params.push(local_node_param(node));
            (LOCAL_SAMPLES, "(($1::text[])[3])::text")
        }
    };
    let role = samples_of(visibility);
    let limit = limit.clamp(1, MAX_ACTIVITY) + 1;
    let sql = format!(
        "SELECT {} AS at,query_id::text AS query,wait_event_component AS component,
        wait_event_type AS kind,wait_event AS event,sample_weight::float8 AS weight,{node} AS node
        FROM {relation} WHERE ysql_dbid={database_oid} AND sample_time>=to_timestamp((($1::text[])[1])::float8)
        AND sample_time<to_timestamp((($1::text[])[2])::float8) AND {role}
        ORDER BY sample_time DESC,query_id,wait_event_component,wait_event LIMIT {limit}",
        iso("sample_time")
    );
    (sql, params)
}

/// Whose samples a question about long waits is for.
pub enum LongWaits<'a> {
    /// Those that this node took of its own sessions, and of the calls to its storage from any node.
    OfThisNode(Option<&'a NodeId>),
    /// Those that these nodes took of the calls of these requests. Nobody asks the other nodes.
    OfRequests { requests: &'a [&'a str], on: &'a [NodeId] },
}

/// A line for each call that waited long, and one for each time in which a session showed the same wait long enough
/// without anything else between. The calls come first, because only they say why, and of each the longest ones. The
/// history has only the newest samples, and on a busy node those cover a few seconds, so the server itself looks for them.
///
/// Without "nothing else between", a loop that quickly changes one row after the other would look like one long wait.
///
/// None on a server whose samples don't say to which request they belong. Binds `[start, end, node]` or `[start, end,
/// requests, nodes]` via `$1::text[]`. Those are constants for the server, so each node looks through its own samples and
/// sends only the result. The server leaves a node out only if its condition compares a `uuid`, and not its text.
pub fn long_waits_sql(
    whose: &LongWaits<'_>,
    visibility: Visibility,
    database_oid: u32,
    window: &Window,
    requests: AshRequests,
    limit: u32,
) -> Option<(String, Vec<String>)> {
    let process = match requests {
        AshRequests::Unknown => return None,
        AshRequests::Named => "NULL::text",
        AshRequests::WithSession => "pid::text",
    };
    let names = |events: &[&str]| events.iter().map(|event| format!("'{event}'")).collect::<Vec<_>>().join(",");
    let sessions = names(&YsqlStorageOperation::ALL.map(YsqlStorageOperation::event));
    let calls = names(&[&SLOW_STORAGE[..], &[HELD_ROW]].concat());
    let calls = format!("wait_event_component='TServer' AND wait_event IN ({calls})");
    let (relation, node, picked, bound) = match whose {
        LongWaits::OfThisNode(node) => (
            LOCAL_SAMPLES,
            "(($1::text[])[3])::text",
            format!("(wait_event_component='YSQL' OR {calls})"),
            vec![local_node_param(*node)],
        ),
        LongWaits::OfRequests { requests, on } => (
            ALL_SAMPLES,
            "server_uuid::text",
            format!(
                "{calls} AND root_request_id=ANY(pg_catalog.string_to_array((($1::text[])[3])::text,',')::uuid[])
                AND server_uuid=ANY(pg_catalog.string_to_array((($1::text[])[4])::text,',')::uuid[])"
            ),
            vec![requests.join(","), on.iter().map(NodeId::as_str).collect::<Vec<_>>().join(",")],
        ),
    };
    let role = samples_of(visibility);
    let limit = limit.clamp(1, MAX_ACTIVITY) + 1;
    let samples = format!(
        "SELECT sample_time,{node} AS node,root_request_id::text AS request,query_id::text AS query,
            top_level_node_id::text AS session_on,{process} AS process,wait_event_component AS component,wait_event AS event,
            rpc_request_id AS call
        FROM {relation} WHERE ysql_dbid={database_oid} AND sample_time>=to_timestamp((($1::text[])[1])::float8)
        AND sample_time<to_timestamp((($1::text[])[2])::float8) AND {role} AND query_id NOT BETWEEN 0 AND 12 AND {picked}"
    );
    let calls_in = |samples: &str| {
        format!(
            "SELECT node,request,query,session_on,shown,NULL::text AS process,min(sample_time) AS first,max(sample_time) AS last
            FROM (SELECT *,CASE event WHEN '{HELD_ROW}' THEN '{SHOWS_ROW}' ELSE '{SHOWS_STORAGE}' END AS shown FROM {samples}
                WHERE component='TServer') AS of_calls
            GROUP BY node,request,query,session_on,shown,call
            HAVING max(sample_time)-min(sample_time)>=CASE shown WHEN '{SHOWS_ROW}' THEN interval '{LONG_ROW_WAIT_SECONDS} seconds'
                ELSE interval '{LONG_CALL_SECONDS} seconds' END"
        )
    };
    let long = format!("HAVING max(sample_time)-min(sample_time)>=interval '{LONG_CALL_SECONDS} seconds'");
    let waits = match whose {
        LongWaits::OfRequests { .. } => calls_in(&format!("({samples}) AS samples")),
        // The same event has the same difference of its two numbers until another one comes between. Only the few requests
        // that can have a long wait are sorted for that.
        LongWaits::OfThisNode(_) => format!(
            "WITH samples AS ({samples}) {} UNION ALL
            SELECT node,request,query,session_on,event,process,min(sample_time),max(sample_time)
            FROM (SELECT *,row_number() OVER (PARTITION BY request,process ORDER BY sample_time,event)
                    -row_number() OVER (PARTITION BY request,process,event ORDER BY sample_time) AS stretch
                FROM samples WHERE component='YSQL' AND request IN (SELECT request FROM samples
                    WHERE component='YSQL' AND event IN ({sessions}) GROUP BY request {long})) AS of_sessions
            WHERE event IN ({sessions}) GROUP BY node,request,query,session_on,event,process,stretch {long}",
            calls_in("samples")
        ),
    };
    let sql = format!(
        "SELECT node,request,query,session_on,shown,process,{} AS first,{} AS last FROM ({waits}) AS waits
        ORDER BY shown IN ({sessions}),last-first DESC,request,shown,first LIMIT {limit}",
        iso("first"),
        iso("last")
    );
    Some((sql, [vec![window.start.to_string(), window.end.to_string()], bound].concat()))
}

pub fn termination_permission(visibility: Visibility) -> String {
    match visibility {
        Visibility::OwnRole(id) => format!(
            "NOT {ALL_STATS} AND EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=current_user AND oid={id})"
        ),
        Visibility::AllStatistics => ALL_STATS.into(),
    }
}

/// Binds `[start, end]` for cluster or `[start, end, node]` for local reads via `$1::text[]`.
pub fn terminations_sql(
    population: Population<'_>,
    visibility: Visibility,
    window: &Window,
    limit: u32,
) -> Result<(String, Vec<String>)> {
    let mut params = vec![window.start.to_string(), window.end.to_string()];
    let (relation, node) = match (population, visibility) {
        (Population::Cluster, Visibility::OwnRole(_)) => return Err(invalid()),
        (Population::Cluster, _) => ("pg_catalog.\"gv$yb_terminated_queries\"", "server_uuid::text"),
        (Population::Local(node), _) => {
            params.push(local_node_param(node));
            ("pg_catalog.yb_terminated_queries", "(($1::text[])[3])::text")
        }
    };
    let role = termination_permission(visibility);
    let limit = limit.clamp(1, MAX_HISTORY) + 1;
    let sql = format!(
        "SELECT query_id::text AS query,{node} AS node,{} AS started,{} AS ended,
        CASE WHEN termination_reason='Terminated by SIGKILL' THEN 'sigkill'
        WHEN termination_reason='Terminated by SIGSEGV' THEN 'sigsegv'
        WHEN termination_reason LIKE 'temporary file size exceeds temp_file_limit%' THEN 'temp-file-limit'
        ELSE 'other' END AS reason FROM {relation}
        WHERE databasename=current_database() AND query_end_time>=to_timestamp((($1::text[])[1])::float8) AND query_end_time<to_timestamp((($1::text[])[2])::float8)
        AND {role} ORDER BY query_end_time DESC,query_start_time DESC,query_id LIMIT {limit}",
        iso("query_start_time"),
        iso("query_end_time")
    );
    Ok((sql, params))
}

/// The nodes that come closest to their memory limit come first, so a list that ends early still names them.
pub fn resources_sql(limit: u32) -> String {
    let limit = limit.clamp(1, MAX_NODES) + 1;
    let bytes =
        |name: &str| format!("CASE WHEN (metrics->>'{name}')~'^[0-9]{{1,18}}$' THEN (metrics->>'{name}')::numeric END");
    let used = format!("{}/nullif({},0)", bytes("tserver_root_memory_consumption"), bytes("tserver_root_memory_limit"));
    format!("SELECT uuid,status,metrics->>'cpu_usage_user' AS cpu_user,metrics->>'cpu_usage_system' AS cpu_system,
        metrics->>'memory_total' AS total,metrics->>'memory_available' AS available,metrics->>'memory_free' AS free,
        metrics->>'tserver_root_memory_consumption' AS tracked,metrics->>'tserver_root_memory_limit' AS hard_limit,
        metrics->>'tserver_root_memory_soft_limit' AS soft_limit FROM pg_catalog.yb_servers_metrics() ORDER BY {used} DESC NULLS LAST,uuid LIMIT {limit}")
}

pub fn clock_sql() -> String {
    format!("SELECT {} AS at", timestamp("clock_timestamp()"))
}

/// Binds `[start, end]` via `$1::text[]`. The node takes a sample every `sampled_every` milliseconds. That is empty if
/// it has no such setting or doesn't show it to this login.
pub fn activity_bounds_sql(window: &Window) -> (String, Vec<String>) {
    let sql = format!(
        "SELECT {} AS start,{} AS end,{ALL_STATS} AS all_stats,
        (SELECT setting FROM pg_catalog.pg_settings WHERE name='yb_ash_sampling_interval_ms') AS sampled_every",
        timestamp("to_timestamp((($1::text[])[1])::float8)"),
        timestamp("to_timestamp((($1::text[])[2])::float8)"),
    );
    (sql, vec![window.start.to_string(), window.end.to_string()])
}

/// Binds `[start, end]` via `$1::text[]`.
pub fn termination_bounds_sql(window: &Window, visibility: Visibility) -> (String, Vec<String>) {
    let sql = format!(
        "SELECT {} AS start,{} AS end,{} AS allowed",
        timestamp("to_timestamp((($1::text[])[1])::float8)"),
        timestamp("to_timestamp((($1::text[])[2])::float8)"),
        termination_permission(visibility)
    );
    (sql, vec![window.start.to_string(), window.end.to_string()])
}

pub fn database_counters_sql(database_oid: u32) -> String {
    format!(
        "SELECT datid::text AS id,numbackends::text AS sessions,xact_commit::text AS commits,xact_rollback::text AS rollbacks,deadlocks::text AS deadlocks,conflicts::text AS conflicts,{} AS reset FROM pg_catalog.pg_stat_database WHERE datid={database_oid}",
        timestamp("stats_reset")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_window_bounds_local_ash_function_and_termination_filter() {
        let start = 1_700_000_000.125;
        let end = start + 90.0 * 86_400.0;
        let window = Window::from_epoch_seconds(start, end).unwrap();
        assert!(Window::from_epoch_seconds(start - 1.0, end).is_err());
        let (local, local_params) = activity_sql(Population::Local(None), Visibility::OwnRole(8), 42, &window, 10_000);
        assert!(local.contains(
            "yb_active_session_history(to_timestamp((($1::text[])[1])::float8),to_timestamp((($1::text[])[2])::float8))"
        ));
        assert!(local.contains("sample_time<to_timestamp((($1::text[])[2])::float8) AND ysql_userid=8"));
        assert!(local.ends_with("LIMIT 10001"));
        let waits =
            |requests| long_waits_sql(&LongWaits::OfThisNode(None), Visibility::OwnRole(8), 42, &window, requests, 10);
        assert!(waits(AshRequests::Unknown).is_none());
        for (requests, names_the_session) in [(AshRequests::Named, false), (AshRequests::WithSession, true)] {
            let (sql, params) = waits(requests).unwrap();
            assert!(sql.contains(LOCAL_SAMPLES) && sql.contains("ysql_userid=8") && sql.ends_with("LIMIT 11"));
            assert_eq!((sql.contains("pid::text AS process"), &params), (names_the_session, &local_params));
        }
        // Every wait of a session, or nobody would notice what lies between two of the same kind.
        let (here, _) = waits(AshRequests::WithSession).unwrap();
        assert!(here.contains("(wait_event_component='YSQL' OR wait_event_component='TServer' AND wait_event IN ("));
        assert!(here.contains("event,process,stretch HAVING max(sample_time)-min(sample_time)>=interval '5 seconds'"));
        let both = ["12345678-1111-2222-3333-444444444444", "77777777-1111-2222-3333-444444444444"];
        let nodes = ["3d2d9e10-555b-4ae2-a683-a8402505e411", "3d2d9e10555b4ae2a683a8402505e417"];
        let nodes = nodes.map(|node| NodeId::parse(node).unwrap());
        let of_others = LongWaits::OfRequests { requests: &both, on: &nodes };
        let (sql, params) =
            long_waits_sql(&of_others, Visibility::OwnRole(8), 42, &window, AshRequests::WithSession, 10).unwrap();
        assert!(sql.contains(ALL_SAMPLES) && sql.contains("ysql_userid=8") && !sql.contains(both[0]));
        assert!(!sql.contains("now()") && !sql.contains("clock_timestamp()"), "no node would filter by itself");
        assert!(!sql.contains("'YSQL'") && !sql.contains("WITH samples"), "only the calls of these requests");
        assert!(sql.contains("AND server_uuid=ANY("), "a text of the node would ask all of them");
        let nodes = "3d2d9e10555b4ae2a683a8402505e411,3d2d9e10555b4ae2a683a8402505e417".to_owned();
        assert_eq!(params, [start.to_string(), end.to_string(), both.join(","), nodes]);
        assert_eq!(local_params, [start.to_string(), end.to_string(), "unknown".to_owned()]);
        let (cluster, cluster_params) =
            activity_sql(Population::Cluster, Visibility::AllStatistics, 42, &window, 10_000);
        assert!(cluster.contains(r#"pg_catalog."gv$yb_active_session_history""#));
        assert!(!cluster.contains("root_request_id") && !cluster.contains("pid"));
        assert_eq!(cluster_params, [start.to_string(), end.to_string()]);
        let (ended, ended_params) =
            terminations_sql(Population::Local(None), Visibility::OwnRole(8), &window, 1000).unwrap();
        assert!(ended.contains("query_end_time<to_timestamp((($1::text[])[2])::float8)"));
        assert!(ended.contains("databasename=current_database()") && ended.contains("oid=8"));
        assert!(ended.ends_with("LIMIT 1001"));
        assert_eq!(ended_params, [start.to_string(), end.to_string(), "unknown".to_owned()]);
    }

    #[test]
    fn epoch_sql_keeps_configured_global_relation_and_local_process_witness() {
        let global = statement_epochs_sql(StatementEpochSource::Global {
            schema: "stats views",
            relation: "gv$pg_stat_statements_info",
        })
        .unwrap();
        assert!(global.contains(r#"FROM "stats views"."#));
        assert!(global.contains("gv$pg_stat_statements_info") && global.contains("server_uuid::text"));
        assert!(!global.contains("pg_postmaster_start_time"));
        let local =
            statement_epochs_sql(StatementEpochSource::Local { node: OwnNode::Function, info_schema: None }).unwrap();
        assert!(local.contains("NULL::text AS reset"));
        assert!(local.contains("pg_catalog.pg_postmaster_start_time()") && local.contains(" AS started"));
        assert!(!local.contains("pg_stat_statements_info"));
    }

    #[test]
    fn denied_or_partial_docdb_inventory_does_not_establish_a_measured_zero() {
        assert_eq!(ReadOutcome::<IndexUsage>::Denied.state(), SourceState::Unavailable);
        assert!(ReadOutcome::<IndexUsage>::Partial(vec![]).complete().is_none());
        assert_eq!(ReadOutcome::<IndexUsage>::Complete(vec![]).state(), SourceState::Empty);

        let row = IndexUsage {
            schemaname: "public".into(),
            relname: "orders".into(),
            indexrelname: "orders_key".into(),
            reads: Some(Counter::new(0)),
            nodes: 1,
        };
        assert_eq!(index_reads(&row, 2, true), None);
        assert_eq!(index_reads(&row, 1, false), None);
        assert_eq!(index_reads(&row, 1, true), Some(Counter::new(0)));
        assert!(index_usage_sql(false, 10).is_none());
        assert!(plan_history_sql(false, Visibility::OwnRole(10), 20, 2).is_err());
    }
}
