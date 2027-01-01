//! Source declarations shared by scan, selected reads and replay.
use culprit_model::{Capability, Result, Source, SourceId, catalog_key};
use culprit_protocol::{CollectionBudget, CollectionStop, EngineTypes, activity::MOST_SESSIONS};
use serde::{Deserialize, de::DeserializeOwned};
use std::future::Future;

mod capture;
mod catalog;
mod health;
mod identity;
mod live;
mod node_work;
mod parameters;
mod query_log;
mod reach;
mod recipes;
mod recorded;
mod recorded_plans;
mod rows;
mod scan;
mod sending_stops;
pub mod shown;
pub mod source_id;
mod validation;
pub use capture::{ActivityFocus, ActivityFrame, Capture, CaptureReader, CaptureSelection, OperationalCapture};
pub use health::{CapturedRows, WorkerPoolRead};
pub use identity::server_version;
pub use live::{LiveProcess, LiveProcessesRead};
pub use parameters::{
    Identity, Parameters, Window, WorkerPoolAdmission, instant, parameter, parse_utc, profile_events,
    worker_pool_admission,
};
pub use query_log::{ComparedPeriods, FamilyPeriods, HISTORY_WORDING};
pub use reach::{Effort, Reach};
pub use recipes::{
    Availability, Cost, DECLARED_READS, HISTORY_MINUTES, IDENTITY_READS, MAX_ROWS_PER_SOURCE, Recipe, RecipeKind,
    SCAN_SOURCES, recipes, scan_health_reads,
};
pub use recorded::{
    MAX_RETENTION_PARTS, MAX_SAMPLE_PLAN_BYTES, compare_terminal_plans, keeps_retention_context,
    recorded_plan_parameters, required_queries, select_terminal_plan,
};
pub use recorded_plans::sample_examples;
pub use rows::{
    ColumnRow, ExampleRow, ExecutionRow, FailureRow, FamilyRow, LiveProcessRow, NodeStatementRow, PlanAvailabilityRow,
    ProcessRow, SendingStopRow, ServerVersionRow, TableRow, TerminalPlanRow, TimelineRow,
};
pub use scan::acquire;
pub use validation::{
    CheckedCapture, ClickHouseDataset, NativeRow, Operational, QualifiedOperationalPoint, ReadScope, check_capture,
    check_operational, check_operational_header, operational_point_fits, operational_row_matches, qualify_operational,
};

use crate::evidence::*;

pub const IDENTITY_SQL: &str = include_str!("sql/identity.sql");
pub const SERVER_VERSION_SQL: &str = "/* culprit */ SELECT version() AS version";
pub const EDITOR_COLUMNS_SQL: &str = "/* culprit */ SELECT c.database, c.table, if(t.engine = 'View', 'VIEW', 'BASE TABLE'), c.name, c.type FROM system.columns AS c INNER JOIN system.tables AS t ON (t.database,t.name)=(c.database,c.table) WHERE c.database=currentDatabase() ORDER BY c.table,c.position";
pub const EDITOR_DATABASES_SQL: &str = "/* culprit */ SELECT name FROM system.databases ORDER BY name";
pub const PLAN_AVAILABILITY_SQL: &str = concat!(
    "/* culprit */ SELECT owner.*, (SELECT count() FROM system.columns WHERE database='system' AND table='query_log' AND name='query_plan' AND type='JSON') AS present FROM (",
    include_str!("sql/identity.sql"),
    ") AS owner"
);

/// Everybody who may read `system.processes` sees the requests of all logins, unless a row policy hides them. Only the
/// plan says that without a further right: with such a policy it has a filter that nobody asked for.
pub const PROCESS_POLICY_SQL: &str = "/* culprit */ EXPLAIN PLAN json=1 SELECT user FROM system.processes";

/// Render the estimate command for a statement already admitted by the host.
pub fn explain_statement(statement: &str) -> String {
    format!("EXPLAIN PLAN json=1, indexes=1 {statement}")
}

/// ClickHouse 25.9+ accepts the pruning-plan HTTP output setting when explaining a query.
pub fn supports_pruning_plan_output(version: &str) -> bool {
    culprit_model::version_at_least(version, [25, 9, 0])
}

/// Whether a read may give up waiting for a locked table. On 23.8.4 that lets the statement that waits before it change
/// the table while another read still holds the lock. 24.8.14, 25.8.33, 26.8.36 and 26.11.5 keep it out. Older versions
/// than the first of these weren't tested, so they count as unsafe, and so does a version that isn't known.
pub fn can_give_up_a_lock(version: &str) -> bool {
    version.starts_with(|first: char| first.is_ascii_digit()) && culprit_model::version_at_least(version, [24, 8, 14])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Required native scope. The session that supplies these rows must be able to read the selected
/// system tables. None of these reads needs a writable role.
pub enum Target {
    Database,
    Node,
    DatabaseOrNode,
    RecordedRequest,
    ProcessList,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    Scan,
    Operational(u8),
    /// Only while a table of the database doesn't send its rows.
    OperationalTrouble,
    NodeHealth,
    /// Only while the node is in a trouble that its statements can be named for.
    NodeTrouble,
    OperationalAndNode(u8),
    QueryFamilies,
    Activity,
    Recorded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sharing {
    /// Identifier masking and SQL redaction follow the native observation's declared shape.
    Observation,
    /// Catalog facts or numeric buckets do not contain raw statement or connection detail.
    Measurements,
    /// Only the checked projection can be shared. The driver row carries statement or actor data.
    Projection,
}

#[derive(Clone)]
pub struct Read {
    pub source: Source,
    pub statements: &'static [&'static str],
    pub target: Target,
    pub usage: Use,
    pub row_limit: u32,
    pub reach: Reach,
    pub sharing: Sharing,
    decode_health: Option<health::HealthDecoder>,
}

impl Read {
    pub fn source_id(&self) -> Result<SourceId> {
        SourceId::parse(self.source.name)
    }

    /// The SQL uses the session's system-table permissions, including optional logs. No declaration
    /// requires a writable primary. The target distinguishes unscoped reads from exact native witnesses.
    /// A native refusal is emitted as coverage by the host rather than pre-empted by a new probe.
    pub fn budget(&self) -> CollectionBudget {
        CollectionBudget { max_snapshot_rows: self.row_limit, ..CollectionBudget::default() }
    }

    pub fn limit(&self, caller: &CollectionBudget) -> u32 {
        self.row_limit.min(caller.max_snapshot_rows)
    }
}

pub trait DeclaredRead: EngineTypes<Scope = ReadScope, Target = ReadScope, Dataset = ClickHouseDataset> {
    type DriverRow: DeserializeOwned;
    const READ: Read;
}

/// One held native session. The provider owns dispatch, response limits, and settlement.
pub trait Session: Sync {
    fn endpoint_labels(&self) -> &str;
    fn profiled(&self) -> bool;
    fn remember_version(&self, version: &str);
    fn shutdown(&self) -> culprit_protocol::SourceShutdown;

    fn rows<T: DeserializeOwned>(
        &self,
        statement: &'static str,
        parameters: Parameters,
    ) -> impl Future<Output = Result<Vec<T>>> + Send {
        async move { decode_response(&self.query(statement, parameters, Reach::STATE).await?) }
    }

    fn query(
        &self,
        statement: &'static str,
        parameters: Parameters,
        reach: Reach,
    ) -> impl Future<Output = Result<Vec<u8>>> + Send;
}

pub fn decode_response<T: DeserializeOwned>(bytes: &[u8]) -> Result<Vec<T>> {
    #[derive(Deserialize)]
    struct Response<T> {
        data: Vec<T>,
    }

    let response: Response<T> = serde_json::from_slice(bytes).map_err(|_| invalid_response())?;
    Ok(response.data)
}

/// The name by which the checks know the timings of the disks. They come with the minutes of the node's activity.
pub const DISK_TIMINGS: Source = Source {
    name: culprit_model::coverage::sources::FILE_LATENCY,
    reads: catalog_key!("provider.clickhouse.source.disk_timings"),
    delivers: &[],
    needs: ActivityMinutes::READ.source.needs,
};

async fn query_rows<D: DeclaredRead>(
    session: &impl Session,
    statement: &'static str,
    parameters: Parameters,
) -> Result<Vec<D::DriverRow>> {
    decode_response(&session.query(statement, parameters, D::READ.reach).await?)
}

macro_rules! health_decoder {
    ($wire:ty, Operational) => {
        Some(health::decode_health::<$wire>)
    };
    ($wire:ty, OperationalAndNode) => {
        Some(health::decode_health::<$wire>)
    };
    ($wire:ty, $other:ident) => {
        None
    };
}

macro_rules! reach {
    () => {
        Reach::STATE
    };
    ($rows:literal) => {
        Reach::log($rows)
    };
}

macro_rules! reads {
    ($(
        $marker:ident: $name:ident, $key:expr, [$($delivers:ident),*], $right:literal,
        $wire:ty => $row:ty, $target:ident, $usage:ident $(($rank:literal))?, $max:expr, $share:ident,
        [$($sql:expr),+ $(,)?] $(, log($rows:literal))?;
    )+) => {
        $(
            pub struct $marker;

            impl EngineTypes for $marker {
                type Row = $row;
                type Scope = ReadScope;
                type Target = ReadScope;
                type Dataset = ClickHouseDataset;
            }

            impl DeclaredRead for $marker {
                type DriverRow = $wire;
                const READ: Read = Read {
                    source: Source {
                        name: source_id::$name,
                        reads: $key,
                        delivers: &[$(Capability::$delivers),*],
                        needs: &[shown::declared($right)],
                    },
                    statements: &[$($sql),+],
                    target: Target::$target,
                    usage: Use::$usage$(($rank))?,
                    row_limit: $max,
                    reach: reach!($($rows)?),
                    sharing: Sharing::$share,
                    decode_health: health_decoder!($wire, $usage),
                };
            }
        )+

        pub const READS: &[Read] = &[$($marker::READ),+];
        // The minute read also supplies the shared storage-latency source. It needs no additional query.
        pub const SOURCES: &[Source] = &[$($marker::READ.source),+, DISK_TIMINGS];
    };
}

reads! {
    Tables: TABLES, catalog_key!("provider.clickhouse.source.tables"), [TableStats],
    "SHOW TABLES",
    TableRow => TableRow, Database, Scan, 1024, Measurements, [include_str!("sql/tables.sql")];
    Columns: COLUMNS, catalog_key!("provider.clickhouse.source.columns"), [],
    "SHOW COLUMNS",
    ColumnRow => ColumnRow, Database, Scan, 8192, Measurements, [include_str!("sql/columns.sql")];
    WorkloadLog: WORKLOAD, catalog_key!("provider.clickhouse.history"), [TerminalQueryLog],
    "SELECT ON system.query_log",
    FamilyRow => ClickHouseQueryFamily, Database, Scan, 500, Projection, [include_str!("sql/workload.sql")], log(2_500_000);
    LogTimeline: CLICKHOUSE_TIMELINE, catalog_key!("provider.clickhouse.source.timeline"), [],
    "SELECT ON system.query_log",
    TimelineRow => TimelineRow, Database, Scan, 72 * 33, Measurements, [include_str!("sql/timeline.sql")], log(6_000_000);
    NodeMinutes: CLICKHOUSE_NODE_MINUTES, catalog_key!("provider.clickhouse.source.node_minutes"), [],
    "SELECT ON system.asynchronous_metric_log",
    ClickHouseNodeMinute => ClickHouseNodeMinute, DatabaseOrNode, OperationalAndNode(0), 128, Observation,
    [include_str!("sql/node_minutes.sql")];
    WorkerPool: CLICKHOUSE_WORKER_POOL_WINDOW, catalog_key!("provider.clickhouse.source.worker_pool_window"), [],
    "SELECT ON system.metric_log",
    ClickHouseWorkerPoolMinute => ClickHouseWorkerPoolWindow, Node, NodeHealth, 5, Observation,
    [include_str!("sql/worker_pool_window.sql")];
    // It goes over the log twice, and both times count. A statement has two rows there, so this is enough for 162,500
    // statements: five minutes of a node with 540 a second, or its last minute with 2,700 a second. With more it names
    // nobody. ClickHouse can notice that as late as in the second pass, and then a poll pays for that and the last minute.
    NodeStatements: CLICKHOUSE_NODE_STATEMENTS, catalog_key!("provider.clickhouse.source.node_statements"), [],
    "SELECT ON system.query_log",
    NodeStatementRow => ClickHouseNodeStatement, Node, NodeTrouble, 8, Observation,
    [include_str!("sql/node_statements.sql")], log(650_000);
    RunningStatements: CLICKHOUSE_RUNNING_STATEMENTS, catalog_key!("provider.clickhouse.source.running_statements"), [],
    "SELECT ON system.processes",
    NodeStatementRow => ClickHouseNodeStatement, Node, NodeTrouble, 8, Observation,
    [include_str!("sql/running_statements.sql")];
    ActivityMinutes: CLICKHOUSE_ACTIVITY_MINUTES, catalog_key!("provider.clickhouse.source.activity_minutes"), [],
    "SELECT ON system.metric_log",
    ClickHouseActivityMinute => ClickHouseActivityMinute, Database, Operational(1), 128, Observation,
    [include_str!("sql/activity_minutes.sql")];
    DiskSpace: CLICKHOUSE_DISK_SPACE, catalog_key!("provider.clickhouse.source.disk_space"), [],
    "SELECT ON system.disks",
    ClickHouseDiskSpace => ClickHouseDiskSpace, Database, Operational(2), 128, Observation,
    [include_str!("sql/disk_space.sql")];
    PartMinutes: CLICKHOUSE_PART_MINUTES, catalog_key!("provider.clickhouse.source.part_minutes"), [],
    "SELECT ON system.part_log",
    ClickHousePartsMinute => ClickHousePartsMinute, Database, Operational(3), 128, Observation,
    [include_str!("sql/part_minutes.sql")];
    LiveProcesses: CLICKHOUSE_LIVE, catalog_key!("provider.clickhouse.live"), [Sessions],
    "SELECT ON system.processes",
    LiveProcessRow => LiveProcessRow, Database, Activity, MOST_SESSIONS, Projection,
    [include_str!("sql/live.sql")];
    ViewEvents: CLICKHOUSE_VIEW_EVENTS, catalog_key!("provider.clickhouse.source.view_events"), [],
    "SHOW TABLES + SELECT ON system.query_views_log",
    ClickHouseViewEvent => ClickHouseViewEvent, Database, Operational(12), 128, Observation,
    [include_str!("sql/view_events.sql")], log(2_000_000);
    WorkerExecutions: CLICKHOUSE_WORKER_EXECUTIONS, catalog_key!("provider.clickhouse.source.worker_executions"), [],
    "SELECT ON system.query_log",
    ClickHouseWorkerExecution => ClickHouseWorkerExecution, Database, Operational(13), 128, Observation,
    [include_str!("sql/worker_executions.sql")], log(40_000_000);
    DistributedRegressions: CLICKHOUSE_DISTRIBUTED_REGRESSIONS, catalog_key!("provider.clickhouse.source.distributed_regressions"), [],
    "SHOW TABLES + SELECT ON system.query_log",
    ClickHouseDistributedRegression => ClickHouseDistributedRegression, Database, Operational(14), 128, Observation,
    [include_str!("sql/distributed_regressions.sql")], log(8_000_000);
    ExecutionPressure: CLICKHOUSE_EXECUTION_PRESSURE, catalog_key!("provider.clickhouse.source.execution_pressure"), [],
    "SELECT ON system.query_log",
    ClickHouseExecutionPressure => ClickHouseExecutionPressure, Database, Operational(15), 128, Observation,
    [include_str!("sql/execution_pressure.sql")], log(10_000_000);
    Failures: CLICKHOUSE_FAILURES, catalog_key!("provider.clickhouse.source.failures"), [],
    "SELECT ON system.query_log",
    FailureRow => ClickHouseFailure, Database, Operational(4), 128, Observation,
    [include_str!("sql/failures.sql")], log(30_000_000);
    Parts: CLICKHOUSE_PARTS, catalog_key!("provider.clickhouse.source.parts"), [],
    "SHOW TABLES + SELECT ON system.parts",
    ClickHouseParts => ClickHouseParts, Database, Operational(5), 128, Observation, [include_str!("sql/active_parts.sql")];
    PartLimits: CLICKHOUSE_PART_LIMITS, catalog_key!("provider.clickhouse.source.part_limits"), [],
    "SHOW TABLES + SELECT ON system.merge_tree_settings + parts + replicated_merge_tree_settings",
    ClickHousePartLimit => ClickHousePartLimit, Database, Operational(16), 128, Observation,
    [include_str!("sql/part_limits.sql")];
    Merges: CLICKHOUSE_MERGES, catalog_key!("provider.clickhouse.source.merges"), [],
    "SHOW TABLES + SELECT ON system.merges",
    ClickHouseMerge => ClickHouseMerge, Database, Operational(6), 128, Observation, [include_str!("sql/merges.sql")];
    Mutations: CLICKHOUSE_MUTATIONS, catalog_key!("provider.clickhouse.source.mutations"), [],
    "SHOW TABLES + SELECT ON system.mutations",
    ClickHouseMutation => ClickHouseMutation, Database, Operational(7), 128, Observation, [include_str!("sql/mutations.sql")];
    Replicas: CLICKHOUSE_REPLICAS, catalog_key!("provider.clickhouse.source.replicas"), [],
    "SHOW TABLES + SELECT ON system.replicas",
    ClickHouseReplica => ClickHouseReplica, Database, Operational(8), 128, Observation, [include_str!("sql/replicas.sql")];
    ReplicationQueue: CLICKHOUSE_REPLICATION_QUEUE, catalog_key!("provider.clickhouse.source.replication_queue"), [],
    "SHOW TABLES + SELECT ON system.replication_queue",
    ClickHouseReplicationTask => ClickHouseReplicationTask, Database, Operational(9), 128, Observation,
    [include_str!("sql/replication_queue.sql")];
    DistributionQueue: CLICKHOUSE_DISTRIBUTION_QUEUE, catalog_key!("provider.clickhouse.source.distribution_queue"), [],
    "SHOW TABLES + SELECT ON system.distribution_queue",
    ClickHouseDistributedQueue => ClickHouseDistributedQueue, Database, Operational(10), 128, Observation,
    [include_str!("sql/distribution_queue.sql")];
    SendingStops: CLICKHOUSE_SENDING_STOPS, catalog_key!("provider.clickhouse.source.sending_stops"), [],
    "SELECT ON system.query_log",
    SendingStopRow => ClickHouseSendingStop, Database, OperationalTrouble, 128, Observation,
    [include_str!("sql/sending_stops.sql")], log(30_000_000);
    AsyncInserts: CLICKHOUSE_ASYNC_INSERTS, catalog_key!("provider.clickhouse.source.async_inserts"), [],
    "SELECT ON system.asynchronous_insert_log",
    ClickHouseAsyncInsert => ClickHouseAsyncInsert, Database, Operational(11), 128, Observation,
    [include_str!("sql/async_inserts.sql")], log(2_000_000);
    RecordedExecution: CLICKHOUSE_EXECUTION, catalog_key!("provider.clickhouse.source.execution"), [],
    "SELECT ON system.query_log",
    ExecutionRow => ClickHouseExecution, RecordedRequest, Recorded, 1, Observation,
    [include_str!("sql/execution.sql")], log(15_000_000);
    QueryMetrics: CLICKHOUSE_QUERY_METRICS, catalog_key!("provider.clickhouse.source.query_metrics"), [],
    "SELECT ON system.query_metric_log",
    ClickHouseQuerySample => ClickHouseQuerySample, RecordedRequest, Recorded, 128, Observation,
    [include_str!("sql/query_samples.sql")];
    PartHistory: CLICKHOUSE_PART_HISTORY, catalog_key!("provider.clickhouse.source.part_history"), [],
    "SELECT ON system.part_log",
    ClickHousePartEvent => ClickHousePartEvent, RecordedRequest, Recorded, 128, Observation, [include_str!("sql/part_history.sql")];
    PartRetention: CLICKHOUSE_PART_RETENTION, catalog_key!("provider.clickhouse.source.part_retention"), [],
    "SHOW TABLES + SELECT ON system.parts",
    ClickHousePartRetention => ClickHousePartRetention, RecordedRequest, Recorded, 16, Observation,
    [include_str!("sql/part_retention.sql")];
    PlanComparison: CLICKHOUSE_PLAN_COMPARISON, catalog_key!("provider.clickhouse.source.plan_comparison"), [],
    "SHOW DATABASES + SELECT ON system.query_log",
    TerminalPlanRow => ClickHousePlanComparison, RecordedRequest, Recorded, 1, Observation,
    [PLAN_AVAILABILITY_SQL, include_str!("sql/recorded_plans.sql")], log(15_000_000);
    QueryFamilies: CLICKHOUSE_QUERY_FAMILIES, catalog_key!("provider.clickhouse.scope"), [],
    "SELECT ON system.query_log",
    FamilyRow => ClickHouseQueryFamily, Database, QueryFamilies, 128, Observation, [include_str!("sql/workload.sql")], log(2_500_000);
}

/// Current request and live activity have a distinct driver projection from the interactive live list.
pub struct Activity;
impl EngineTypes for Activity {
    type Row = CurrentRequestWork;
    type Scope = ReadScope;
    type Target = ReadScope;
    type Dataset = ClickHouseDataset;
}
impl DeclaredRead for Activity {
    type DriverRow = ProcessRow;
    const READ: Read = Read {
        statements: &[include_str!("sql/current_work.sql")],
        target: Target::ProcessList,
        ..LiveProcesses::READ
    };
}

/// Only the selected declaration's native decoder sees these bytes. Page limits and session settlement
/// remain in the host, which may need to cancel a read that exceeds its allowance.
pub fn decode_row<D: DeclaredRead>(bytes: &[u8], budget: &CollectionBudget) -> Result<D::DriverRow> {
    if bytes.len() > budget.page_bytes.min(budget.total_bytes) as usize {
        return Err(CollectionStop::ByteLimit.error());
    }
    serde_json::from_slice(bytes).map_err(|_| invalid_response())
}

pub fn invalid_response() -> culprit_model::Error {
    culprit_model::Error::new(
        culprit_model::ErrorCode::QueryFailed,
        culprit_model::message!("provider.clickhouse.response"),
    )
}

pub const EDITOR_CATALOG: culprit_protocol::editor::EditorCatalogQueries =
    culprit_protocol::editor::EditorCatalogQueries {
        columns: EDITOR_COLUMNS_SQL,
        databases: EDITOR_DATABASES_SQL,
        supplemental: None,
    };

#[cfg(test)]
mod tests;
