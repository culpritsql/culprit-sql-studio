//! Node-local ClickHouse system table records. Source queries omit raw SQL, users and free-form errors.
use crate::reads::source_id;
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::{
    DatabaseIdentity, DatabaseLocation, NativeIdentity, ObservationBounds, Result,
    ids::valid_evidence_key as valid_key,
    plan::{ActivityClient, DefinitionPayload, digest},
};
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use std::ops::RangeInclusive;
use ts_rs::TS;

/// The reads for slow executions and for slower ones look no further back, however much a scan asks for.
pub const CLICKHOUSE_RECENT_WINDOW: TimeDelta = TimeDelta::minutes(15);

mod execution_pressure;
pub use execution_pressure::{
    CLICKHOUSE_PRESSURE_SOURCE, ClickHouseExecutionPressure, ClickHousePressureEvent, MIN_PRESSURE_EXECUTION_MS,
};
mod fact;
#[cfg(test)]
pub(crate) use fact::tests::request_work;
pub use fact::{CapturedFact, ClickhouseFact};
mod acquisition;
pub use acquisition::ClickHouseAcquisition;
mod execution_context;
pub use execution_context::{
    CLICKHOUSE_REGRESSION_DELTA_MS, CLICKHOUSE_REGRESSION_FACTOR, CLICKHOUSE_REGRESSION_MIN_RUNS,
    CLICKHOUSE_SLOW_VIEW_MS, ClickHouseDistributedRegression, ClickHousePostponement, ClickHouseQuerySample,
    ClickHouseViewEvent, ClickHouseWorkerExecution,
};
mod activity;
pub use activity::{
    ActivityClocks, CURRENT_REQUEST_WORK, ClickHouseProcessInterval, CurrentRequestWork, RequestCounters,
    RequestWorkDeclaration, RequestWorkScope, Unnamed, clickhouse_running_actor, clickhouse_running_statement,
    observed_partition, verifies_partition,
};
mod async_failures;
mod health;
mod pressure;
mod worker_pool;
pub use async_failures::ClickHouseInsertFailures;
pub use pressure::{ClickHouseNodePressure, ClickHousePressureMetric};
pub use worker_pool::{
    CLICKHOUSE_WORKER_POOL_MINUTES, CLICKHOUSE_WORKER_POOL_SOURCE, ClickHouseWorkerPoolMinute,
    ClickHouseWorkerPoolWindow,
};
mod incident;
mod node_work;
mod performance;
mod plan_comparison;
mod sending_stop;
mod storage;
use health::closed_minute;
pub(crate) use health::minute_precedes_capture;
pub use health::{
    ClickHouseActivityMinute, ClickHouseDiskSpace, ClickHouseNodeMinute, ClickHousePartLimit, ClickHousePartsMinute,
};
pub(crate) use node_work::NODE_WORK_MINUTES;
pub use node_work::{ClickHouseNodeStatement, ClickHouseNodeWork};
pub use performance::{ClickHouseQueryResources, valid_clickhouse_endpoint};
pub use plan_comparison::{
    CLICKHOUSE_MAX_PLAN_NODES, CLICKHOUSE_PLAN_COMPARISON_SOURCE, ClickHouseOperatorShape, ClickHousePlanComparison,
};
pub use sending_stop::ClickHouseSendingStop;
mod validation;
mod workload;
pub use workload::{CapturedWorkload, ClickHouseLoggedWork, ClickHousePopulation, ClickHousePopulationPart};
mod sharing;
pub(crate) use incident::table_argument;
pub use incident::{CLICKHOUSE_INCIDENT_SOURCES, ClickHouseIncident, ClickHouseKind, InClickHouse, ItsOwnWork};

/// Additional pressure counters are governed by the same policy that interprets them.
pub fn clickhouse_profile_events() -> impl Iterator<Item = &'static str> {
    CLICKHOUSE_PROFILE_EVENTS
        .iter()
        .copied()
        .chain(ClickHousePressureEvent::ALL.iter().map(|event| event.native_name()))
}

pub const CLICKHOUSE_PROFILE_EVENTS: &[&str] = &[
    "UserTimeMicroseconds",
    "SystemTimeMicroseconds",
    "OSCPUWaitMicroseconds",
    "OSIOWaitMicroseconds",
    "SelectedParts",
    "SelectedMarks",
    "ExternalAggregationWritePart",
    "ExternalSortWritePart",
    "DiskReadElapsedMicroseconds",
    "NetworkReceiveElapsedMicroseconds",
];

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case", tag = "kind", content = "observation")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub enum ClickHouseObservation {
    NodeMinute(ClickHouseNodeMinute),
    NodePressure(ClickHouseNodePressure),
    WorkerPoolWindow(ClickHouseWorkerPoolWindow),
    /// Its runs have ended.
    NodeStatement(ClickHouseNodeStatement),
    /// It still ran.
    RunningStatement(ClickHouseNodeStatement),
    ActivityMinute(ClickHouseActivityMinute),
    DiskSpace(ClickHouseDiskSpace),
    PartsMinute(ClickHousePartsMinute),
    QuerySample(ClickHouseQuerySample),
    ViewEvent(ClickHouseViewEvent),
    WorkerExecution(ClickHouseWorkerExecution),
    DistributedRegression(ClickHouseDistributedRegression),
    ExecutionPressure(ClickHouseExecutionPressure),
    Failure(ClickHouseFailure),
    Execution(ClickHouseExecution),
    PartEvent(ClickHousePartEvent),
    PartRetention(ClickHousePartRetention),
    PlanComparison(ClickHousePlanComparison),
    QueryFamily(ClickHouseQueryFamily),
    Parts(ClickHouseParts),
    PartLimit(ClickHousePartLimit),
    Merge(ClickHouseMerge),
    Mutation(ClickHouseMutation),
    Replica(ClickHouseReplica),
    ReplicationTask(ClickHouseReplicationTask),
    DistributedQueue(ClickHouseDistributedQueue),
    SendingStop(ClickHouseSendingStop),
    AsyncInsert(ClickHouseAsyncInsert),
}

/// The server counted both in one pass over the time of the read, however few of the failures the read itself shows.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseCountedFailures {
    #[ts(type = "number")]
    pub failures: u64,
    /// With the runs that failed.
    #[ts(type = "number")]
    pub runs: u64,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseFailure {
    pub node: String,
    pub database: String,
    pub query_id: String,
    pub initial_query_id: String,
    pub family: String,
    pub started_us: i64,
    pub ended_us: i64,
    pub outcome: String,
    pub exception_code: u32,
    pub exception_name: String,
    pub query_duration_ms: u64,
    pub read_rows: u64,
    pub read_bytes: u64,
    pub written_rows: u64,
    pub written_bytes: u64,
    pub memory_usage: u64,
    pub tables: Vec<String>,
    pub total_tables: u64,
    /// How often this statement ran, and how often it failed with this error. `None` if nobody counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub counted: Option<ClickHouseCountedFailures>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub profile: std::collections::BTreeMap<String, u64>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseParts {
    pub node: String,
    pub database: String,
    pub table: String,
    pub partition_id: String,
    pub active_parts: u64,
    pub total_rows: u64,
    pub bytes_on_disk: u64,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseMerge {
    pub node: String,
    pub database: String,
    pub table: String,
    pub partition_id: String,
    pub result_part_name: String,
    pub elapsed: f64,
    pub progress: f64,
    pub num_parts: u64,
    pub is_mutation: u8,
    pub rows_read: u64,
    pub rows_written: u64,
    pub memory_usage: u64,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseMutation {
    pub node: String,
    pub database: String,
    pub table: String,
    pub mutation_id: String,
    pub created_seconds: u64,
    pub parts_to_do: u64,
    pub latest_failed_part: String,
    pub last_failure_seconds: u64,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseReplica {
    pub node: String,
    pub database: String,
    pub table: String,
    pub replica_name: String,
    pub is_readonly: u8,
    pub is_session_expired: u8,
    pub queue_size: u64,
    pub oldest_seconds: u64,
    pub absolute_delay: u64,
    /// The clock of the server when it answered.
    pub read_seconds: u64,
    /// Since when it takes no writes. `None` if it does, or if the server is too old to say: the column is in 24.10 and in
    /// the later releases of 24.6 to 24.9. The read asks for it by a pattern, so without it the row has one value less.
    #[serde(default, alias = "toUnixTimestamp(readonly_start_time)", skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub readonly_start_seconds: Option<u64>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseReplicationTask {
    pub node: String,
    pub database: String,
    pub table: String,
    pub replica_name: String,
    pub node_name: String,
    #[serde(rename = "type")]
    pub task_type: String,
    /// The replica that the task comes from. It can be this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub source_replica: Option<String>,
    pub num_tries: u64,
    pub num_postponed: u64,
    pub created_seconds: u64,
    pub attempted_seconds: u64,
    pub has_exception: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub postpone_reason: Option<ClickHousePostponement>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseAsyncInsert {
    pub node: String,
    pub database: String,
    pub table: String,
    pub query_id: String,
    pub flush_query_id: Option<String>,
    pub status: String,
    pub queued_us: i64,
    pub flushed_us: Option<i64>,
    pub bytes: u64,
}

pub const CLICKHOUSE_PART_CONTEXT_US: i64 = 5 * 60 * 1_000_000;
/// The scan's combined payload retains per-read coverage under the declared native sources.
pub const SCAN_OBSERVATION_SOURCE: &str = "clickhouse";
pub const CLICKHOUSE_NODE_SOURCE: &str = "clickhouse-node-health-v1";
pub const CLICKHOUSE_OPERATIONAL_SOURCE: &str = "clickhouse-system-tables-v3";
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OperationalSource {
    Database,
    Node,
}

impl OperationalSource {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Database => CLICKHOUSE_OPERATIONAL_SOURCE,
            Self::Node => CLICKHOUSE_NODE_SOURCE,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Database, Self::Node].into_iter().find(|source| source.name() == name)
    }
}
// The same declaration binds a native row to its source on the collector and in Studio coverage.
macro_rules! observation_sources {
    ($($variant:ident => $source:expr),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
        #[serde(rename_all = "kebab-case")]
        pub enum ClickHouseObservationKind { $($variant),+ }

        /// The binding emitter consumes this table with the same Serde names as the native observation.
        pub const OBSERVATION_SOURCES: &[(ClickHouseObservationKind, &str)] = &[
            $((ClickHouseObservationKind::$variant, $source)),+
        ];

        impl ClickHouseObservation {
            pub fn source_name(&self) -> &'static str {
                match self { $(Self::$variant(_) => $source),+ }
            }
        }
    };
}
observation_sources! {
    WorkerPoolWindow => CLICKHOUSE_WORKER_POOL_SOURCE,
    NodeStatement => source_id::CLICKHOUSE_NODE_STATEMENTS,
    RunningStatement => source_id::CLICKHOUSE_RUNNING_STATEMENTS,
    NodePressure => source_id::CLICKHOUSE_NODE_MINUTES,
    NodeMinute => source_id::CLICKHOUSE_NODE_MINUTES,
    ActivityMinute => source_id::CLICKHOUSE_ACTIVITY_MINUTES,
    DiskSpace => source_id::CLICKHOUSE_DISK_SPACE,
    PartsMinute => source_id::CLICKHOUSE_PART_MINUTES,
    Execution => source_id::CLICKHOUSE_EXECUTION,
    PartEvent => source_id::CLICKHOUSE_PART_HISTORY,
    PartRetention => CLICKHOUSE_PART_RETENTION_SOURCE,
    PlanComparison => CLICKHOUSE_PLAN_COMPARISON_SOURCE,
    QueryFamily => source_id::CLICKHOUSE_QUERY_FAMILIES,
    Failure => source_id::CLICKHOUSE_FAILURES,
    QuerySample => source_id::CLICKHOUSE_QUERY_METRICS,
    ViewEvent => source_id::CLICKHOUSE_VIEW_EVENTS,
    DistributedRegression => source_id::CLICKHOUSE_DISTRIBUTED_REGRESSIONS,
    ExecutionPressure => CLICKHOUSE_PRESSURE_SOURCE,
    WorkerExecution => source_id::CLICKHOUSE_WORKER_EXECUTIONS,
    Parts => source_id::CLICKHOUSE_PARTS,
    PartLimit => source_id::CLICKHOUSE_PART_LIMITS,
    Merge => source_id::CLICKHOUSE_MERGES,
    Mutation => source_id::CLICKHOUSE_MUTATIONS,
    Replica => source_id::CLICKHOUSE_REPLICAS,
    ReplicationTask => source_id::CLICKHOUSE_REPLICATION_QUEUE,
    AsyncInsert => source_id::CLICKHOUSE_ASYNC_INSERTS,
    DistributedQueue => source_id::CLICKHOUSE_DISTRIBUTION_QUEUE,
    SendingStop => source_id::CLICKHOUSE_SENDING_STOPS,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseRequestIdentity {
    pub node: String,
    pub database: String,
    pub query_id: String,
    pub started_us: i64,
    pub ended_us: i64,
}
impl ClickHouseRequestIdentity {
    pub fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-execution-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("query_id", &self.query_id)
            .qualified("start", self.started_us.to_string())
            .qualified("end", self.ended_us.to_string())
    }
    pub fn is_valid(&self) -> bool {
        self.identity().is_valid()
            && self.started_us > 0
            && self.ended_us >= self.started_us
            && DateTime::<Utc>::from_timestamp_micros(self.ended_us).is_some()
    }
}
impl ClickHouseFailure {
    pub fn request(&self) -> ClickHouseRequestIdentity {
        ClickHouseRequestIdentity {
            node: self.node.clone(),
            database: self.database.clone(),
            query_id: self.query_id.clone(),
            started_us: self.started_us,
            ended_us: self.ended_us,
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseExecution {
    /// At most 32 table names from this exact terminal query log record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tables: Vec<String>,
    /// Exact application label selected in the source connection's explicit allowlist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub endpoint: Option<String>,
    pub focus: ClickHouseRequestIdentity,
    pub family: String,
    /// Who ran it. Only the answer about this one run says it, and not the example of a family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub client: Option<ActivityClient>,
    /// Its text, which only that answer has, too. The server has taken the values out of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement: Option<DefinitionPayload>,
    pub outcome: String,
    pub exception_code: u32,
    pub query_duration_ms: u64,
    pub read_rows: u64,
    pub read_bytes: u64,
    pub written_rows: u64,
    pub written_bytes: u64,
    pub memory_usage: u64,
    pub profile: std::collections::BTreeMap<String, u64>,
}
pub use crate::reads::source_id::CLICKHOUSE_PART_RETENTION as CLICKHOUSE_PART_RETENTION_SOURCE;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHousePartRetention {
    pub node: String,
    pub database: String,
    pub table: String,
    pub part_name: String,
    pub bytes_on_disk: u64,
    pub attempted_s: u32,
    pub observed_us: i64,
    /// The cleanup thread's native verdict at the latest removal attempt.
    pub removal_state: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHousePartEvent {
    pub node: String,
    pub database: String,
    pub table: String,
    pub partition_id: String,
    pub part_name: String,
    pub query_id: String,
    pub event: String,
    pub occurred_us: i64,
    pub duration_ms: u64,
    pub rows: u64,
    pub size_in_bytes: u64,
    pub error: u32,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseQueryFamily {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub resources: Option<Box<ClickHouseQueryResources>>,
    pub node: String,
    pub database: String,
    pub family: String,
    pub from: String,
    pub until: String,
    pub population: ClickHousePopulation,
    /// What it did in the same parts as its population.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<ClickHouseLoggedWork>>", optional)]
    pub parts: Vec<ClickHouseLoggedWork>,
    pub first_seen: String,
    pub last_seen: String,
    pub sample: DefinitionPayload,
    pub executions: u64,
    pub failures: u64,
    pub elapsed_ms: u64,
    pub max_ms: u64,
    pub rows_read: u64,
    pub bytes_read: u64,
    pub rows_returned: u64,
}
/// What the row that leads to a run says about it.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub enum ClickHouseMention {
    /// Another log than the one of queries says that the server did something for it.
    Ran,
    /// Another log says that the server can't read the rows that it sent.
    SentMalformedRows,
    /// The log of queries says that its query got slower because each run read more rows.
    ReadMoreRows,
}
impl ClickHouseMention {
    /// Whether the query itself did what is wrong.
    pub(crate) fn blames_the_query(self) -> bool {
        matches!(self, Self::SentMalformedRows | Self::ReadMoreRows)
    }

    /// Whether the row has only its own time and not those of the run.
    fn is_in_another_log(self) -> bool {
        matches!(self, Self::Ran | Self::SentMalformedRows)
    }
}

/// Another log can have its entry some time before the run ends, or just after it.
const LONGEST_AFTER_A_MENTION_US: i64 = 10 * 60 * 1_000_000;
const LONGEST_BEFORE_A_MENTION_US: i64 = 60 * 1_000_000;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseInvestigation {
    pub target: DatabaseIdentity,
    pub request: ClickHouseRequestIdentity,
    /// If only another log names the run, both times of `request` are the one of its entry, and the log of queries says when
    /// the run began and ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub mentioned: Option<ClickHouseMention>,
    /// Part activity is independent context. The source accepts a table only when the original exception named it.
    pub table: Option<String>,
    /// The original coordinator request from the earlier half of a recorded regression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub earlier_request: Option<ClickHouseRequestIdentity>,
}
impl ClickHouseInvestigation {
    pub fn key(&self) -> Result<String> {
        serde_json::to_vec(self)
            .map(|value| digest(&value))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }
    pub fn is_valid(&self) -> bool {
        self.target.engine == culprit_clickhouse_portable::ID
            && self.target.incarnation.as_deref().is_some_and(valid_key)
            && self.target.database == self.request.database
            && matches!(&self.target.location, DatabaseLocation::Server {instance:Some(node),..} if node==&self.request.node)
            && self.request.is_valid()
            && self.table.as_deref().is_none_or(culprit_model::dialect::is_valid_quoted_identifier_content)
            && self
                .earlier_request
                .as_ref()
                .is_none_or(|prior| self.table.is_none() && prior.precedes_for_plan_comparison(&self.request))
    }

    /// When the run that is asked for can have begun, and when it can have ended.
    pub fn times(&self) -> [RangeInclusive<i64>; 2] {
        let ClickHouseRequestIdentity { started_us, ended_us, .. } = self.request;
        if !self.mentioned.is_some_and(ClickHouseMention::is_in_another_log) {
            return [started_us..=started_us, ended_us..=ended_us];
        }
        let earliest = ended_us.saturating_sub(LONGEST_BEFORE_A_MENTION_US).max(0);
        [0..=started_us, earliest..=ended_us.saturating_add(LONGEST_AFTER_A_MENTION_US)]
    }

    pub fn is_about(&self, run: &ClickHouseRequestIdentity) -> bool {
        let asked = &self.request;
        let [began, ended] = self.times();
        (&run.node, &run.database, &run.query_id) == (&asked.node, &asked.database, &asked.query_id)
            && began.contains(&run.started_us)
            && ended.contains(&run.ended_us)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseDistributedQueue {
    pub node: String,
    pub database: String,
    pub table: String,
    pub queue_id: String,
    pub is_blocked: u8,
    pub error_count: u64,
    pub data_files: u64,
    pub data_compressed_bytes: u64,
    pub last_error_seconds: u64,
}

/// Stable key used by the existing native observation receipts.
pub fn identity_key(identity: &NativeIdentity) -> Result<String> {
    serde_json::to_vec(identity).map(|bytes| digest(&bytes)).map_err(|_| CollectionStop::InvalidPage.error())
}

#[cfg(test)]
mod tests;
