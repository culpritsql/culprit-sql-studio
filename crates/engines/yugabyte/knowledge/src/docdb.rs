//! Bounded projections of typed YSQL rows. The caller retains the original role, clock and population proof.

use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{Counter, Error, ErrorCode, Result, SourceState, UtcInstant, format, parse_utc_instant, t};
use culprit_protocol::CollectionStop;

mod decode;

const ALL_STATS: &str = "(EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND rolsuper) OR pg_has_role(current_user,'pg_read_all_stats','USAGE'))";
const MAX_NODES: u32 = 1_000;
const MAX_ACTIVITY: u32 = 10_000;
const MAX_HISTORY: u32 = 1_000;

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
    pub root_request: Option<String>,
    pub origin_node: Option<NodeId>,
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
pub struct NodeResources {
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

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners,
)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
#[serde(rename_all = "kebab-case")]
pub enum TerminationReason {
    Sigkill,
    Sigsegv,
    TempFileLimit,
    Other,
}

pub enum Population<'a> {
    Local(&'a NodeId),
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

pub fn epochs_sql(population: Population<'_>, qualified_info_schema: Option<&str>, limit: u32) -> Option<String> {
    let limit = limit.clamp(1, MAX_NODES) + 1;
    let (relation, node) = match population {
        Population::Cluster => ("pg_catalog.\"gv$pg_stat_statements_info\"".into(), "server_uuid::text".into()),
        Population::Local(node) => (
            format!(
                "{}.pg_stat_statements_info",
                culprit_yugabyte_portable::PROFILE.grammar().quote_strict(qualified_info_schema?)
            ),
            format!("'{}'::text", node.as_str()),
        ),
    };
    Some(format!("SELECT {node} AS node,{} AS reset FROM {relation} ORDER BY node LIMIT {limit}", iso("stats_reset")))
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

pub fn index_usage_sql(global_index_view: bool, limit: u32) -> Option<String> {
    let limit = limit.min(culprit_protocol::CollectionBudget::upper_limits().max_snapshot_rows) + 1;
    global_index_view.then(|| {
        format!(
            "SELECT schemaname,relname,indexrelname,sum(idx_scan)::text AS reads,
        count(DISTINCT server_uuid)::text AS nodes FROM pg_catalog.\"gv$pg_stat_user_indexes\"
        GROUP BY schemaname,relname,indexrelname ORDER BY schemaname,relname,indexrelname LIMIT {limit}"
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
    let relation = if global_view { "pg_catalog.\"gv$yb_pg_stat_plans\"" } else { "pg_catalog.yb_pg_stat_plans" };
    let limit = limit.clamp(1, MAX_HISTORY) + 1;
    // The dependency on the permission subquery must survive planning before the materializing native view runs.
    // Bind the already-selected query IDs to $1.
    Ok(format!(
        "SELECT queryid::text AS query,planid::text AS id,sum(calls)::text AS calls,
        sum(calls::float8*avg_exec_time) AS total_ms,
        sum(calls::float8*avg_exec_time)/NULLIF(sum(calls::float8),0) AS mean_ms,max(max_exec_time)::float8 AS max_ms,
        {} AS first,{} AS last FROM
        (SELECT safe.* FROM (SELECT {ALL_STATS} AS allowed OFFSET 0) permission CROSS JOIN LATERAL
        (SELECT native.* FROM {relation} native WHERE permission.allowed OFFSET 0) safe) guarded_plans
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
        if end <= start || end - start > 86_400.0 {
            return Err(invalid());
        }
        Ok(Self { start, end })
    }

    pub fn contains(&self, at: &UtcInstant) -> bool {
        format::epoch_seconds(at.as_str()).is_some_and(|at| self.start <= at && at < self.end)
    }
}

pub fn activity_sql(
    population: Population<'_>,
    visibility: Visibility,
    database_oid: u32,
    window: &Window,
    request_ids: bool,
    limit: u32,
) -> String {
    let (relation, node, request) = match population {
        Population::Cluster => ("pg_catalog.\"gv$yb_active_session_history\"", "server_uuid::text".into(), ""),
        Population::Local(node) => (
            "pg_catalog.yb_active_session_history",
            format!("'{}'::text", node.as_str()),
            if request_ids {
                ",root_request_id::text AS root_request,top_level_node_id::text AS origin_node"
            } else {
                ""
            },
        ),
    };
    let role = match visibility {
        Visibility::OwnRole(id) => format!("ysql_userid={id}"),
        Visibility::AllStatistics => ALL_STATS.into(),
    };
    let Window { start, end } = window;
    let limit = limit.clamp(1, MAX_ACTIVITY) + 1;
    format!(
        "SELECT {} AS at,query_id::text AS query,wait_event_component AS component,
        wait_event_type AS kind,wait_event AS event,sample_weight::float8 AS weight,{node} AS node{request}
        FROM {relation} WHERE ysql_dbid={database_oid} AND sample_time>=to_timestamp({start})
        AND sample_time<to_timestamp({end}) AND {role}
        ORDER BY sample_time DESC,query_id,wait_event_component,wait_event LIMIT {limit}",
        iso("sample_time")
    )
}

pub fn terminations_sql(
    population: Population<'_>,
    visibility: Visibility,
    window: &Window,
    limit: u32,
) -> Result<String> {
    let (relation, node) = match (population, visibility) {
        (Population::Cluster, Visibility::OwnRole(_)) => return Err(invalid()),
        (Population::Cluster, _) => ("pg_catalog.\"gv$yb_terminated_queries\"", "server_uuid::text".into()),
        (Population::Local(node), _) => ("pg_catalog.yb_terminated_queries", format!("'{}'::text", node.as_str())),
    };
    let role = match visibility {
        Visibility::OwnRole(id) => format!(
            "NOT {ALL_STATS} AND EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=current_user AND oid={id})"
        ),
        Visibility::AllStatistics => ALL_STATS.into(),
    };
    let Window { start, end } = window;
    let limit = limit.clamp(1, MAX_HISTORY) + 1;
    Ok(format!("SELECT query_id::text AS query,{node} AS node,{} AS started,{} AS ended,
        CASE WHEN termination_reason='Terminated by SIGKILL' THEN 'sigkill'
        WHEN termination_reason='Terminated by SIGSEGV' THEN 'sigsegv'
        WHEN termination_reason LIKE 'temporary file size exceeds temp_file_limit%' THEN 'temp-file-limit'
        ELSE 'other' END AS reason FROM {relation}
        WHERE databasename=current_database() AND query_end_time>=to_timestamp({start}) AND query_end_time<to_timestamp({end})
        AND {role} ORDER BY query_end_time DESC,query_start_time DESC,query_id LIMIT {limit}",
        iso("query_start_time"), iso("query_end_time")))
}

pub fn resources_sql(limit: u32) -> String {
    let limit = limit.clamp(1, MAX_NODES) + 1;
    format!("SELECT uuid,status,metrics->>'cpu_usage_user' AS cpu_user,metrics->>'cpu_usage_system' AS cpu_system,
        metrics->>'memory_total' AS total,metrics->>'memory_available' AS available,metrics->>'memory_free' AS free,
        metrics->>'tserver_root_memory_consumption' AS tracked,metrics->>'tserver_root_memory_limit' AS hard_limit,
        metrics->>'tserver_root_memory_soft_limit' AS soft_limit FROM pg_catalog.yb_servers_metrics() ORDER BY uuid LIMIT {limit}")
}

#[cfg(test)]
mod tests {
    use super::*;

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
