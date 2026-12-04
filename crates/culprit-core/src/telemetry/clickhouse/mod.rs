//! Node-local ClickHouse system table records. Source queries omit raw SQL, users and free-form errors.
use super::*;
use crate::source_id;
mod execution_pressure;
pub use execution_pressure::*;
mod execution_context;
pub use execution_context::*;
mod async_failures;
mod health;
mod pressure;
mod worker_pool;
pub use async_failures::*;
pub use pressure::*;
pub use worker_pool::*;
mod incident;
mod performance;
mod plan_comparison;
pub use health::*;
pub use performance::*;
pub use plan_comparison::*;
mod validation;
mod workload;
pub use workload::ClickHousePopulation;
mod sharing;
#[cfg(test)]
mod tests;
pub use incident::*;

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
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum ClickHouseObservation {
    NodeMinute(ClickHouseNodeMinute),
    NodePressure(ClickHouseNodePressure),
    WorkerPoolWindow(ClickHouseWorkerPoolWindow),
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
    Merge(ClickHouseMerge),
    Mutation(ClickHouseMutation),
    Replica(ClickHouseReplica),
    ReplicationTask(ClickHouseReplicationTask),
    DistributedQueue(ClickHouseDistributedQueue),
    AsyncInsert(ClickHouseAsyncInsert),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub profile: std::collections::BTreeMap<String, u64>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ClickHouseParts {
    pub node: String,
    pub database: String,
    pub table: String,
    pub partition_id: String,
    pub active_parts: u64,
    pub total_rows: u64,
    pub bytes_on_disk: u64,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ClickHouseReplicationTask {
    pub node: String,
    pub database: String,
    pub table: String,
    pub replica_name: String,
    pub node_name: String,
    #[serde(rename = "type")]
    pub task_type: String,
    pub num_tries: u64,
    pub num_postponed: u64,
    pub created_seconds: u64,
    pub attempted_seconds: u64,
    pub has_exception: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub postpone_reason: Option<ClickHousePostponement>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
pub const CLICKHOUSE_NODE_SOURCE: &str = "clickhouse-node-health-v1";
pub const CLICKHOUSE_OPERATIONAL_SOURCE: &str = "clickhouse-system-tables-v3";
pub fn clickhouse_groups_query_families(source: &str) -> bool {
    matches!(source, "clickhouse-system-tables-v2" | CLICKHOUSE_OPERATIONAL_SOURCE | CLICKHOUSE_NODE_SOURCE)
}
pub fn is_clickhouse_operational_source(source: &str) -> bool {
    source == "clickhouse-system-tables-v1" || clickhouse_groups_query_families(source)
}
// The same declaration binds a native row to its source on the collector and in Studio coverage.
macro_rules! observation_sources {
    ($($variant:ident => $source:expr),+ $(,)?) => {
        impl ClickHouseObservation {
            pub fn source_name(&self) -> &'static str {
                match self { $(Self::$variant(_) => $source),+ }
            }
        }

        #[cfg(test)]
        #[test]
        fn export_observation_sources() {
            // Serde applies the same wire naming as the tagged observation above.
            #[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
            #[serde(rename_all = "kebab-case")]
            enum Kind { $($variant),+ }
            let sources = std::collections::BTreeMap::from([ $((Kind::$variant, $source)),+ ]);
            if let Some(dir) = std::env::var_os("TS_RS_EXPORT_DIR") {
                let path = std::path::Path::new(&dir).join("clickhouse-observation-sources.json");
                std::fs::write(path, serde_json::to_string_pretty(&sources).unwrap() + "\n").unwrap();
            }
        }
    };
}
observation_sources! {
    WorkerPoolWindow => CLICKHOUSE_WORKER_POOL_SOURCE,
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
    Merge => source_id::CLICKHOUSE_MERGES,
    Mutation => source_id::CLICKHOUSE_MUTATIONS,
    Replica => source_id::CLICKHOUSE_REPLICAS,
    ReplicationTask => source_id::CLICKHOUSE_REPLICATION_QUEUE,
    AsyncInsert => source_id::CLICKHOUSE_ASYNC_INSERTS,
    DistributedQueue => source_id::CLICKHOUSE_DISTRIBUTION_QUEUE,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
pub const CLICKHOUSE_PART_RETENTION_SOURCE: &str = "system.parts.removal";
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ClickHouseInvestigation {
    pub target: crate::DatabaseIdentity,
    pub request: ClickHouseRequestIdentity,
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
            .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))
    }
    pub fn is_valid(&self) -> bool {
        self.target.engine == crate::engine_ids::CLICKHOUSE
            && self.target.incarnation.as_deref().is_some_and(valid_key)
            && self.target.database == self.request.database
            && matches!(&self.target.location, crate::DatabaseLocation::Server {instance:Some(node),..} if node==&self.request.node)
            && self.request.is_valid()
            && self.table.as_deref().is_none_or(valid_key)
            && self
                .earlier_request
                .as_ref()
                .is_none_or(|prior| self.table.is_none() && prior.precedes_for_plan_comparison(&self.request))
    }

    pub fn selection(&self) -> CollectionSelection {
        crate::facts::clickhouse::investigation_selection(Box::new(self.clone()))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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

impl TelemetryRecord {
    pub fn clickhouse_observation(&self) -> Option<&ClickHouseObservation> {
        match self {
            Self::Operational(crate::Observation {
                body:
                    crate::ObservationBody::EngineId(crate::facts::EngineFact::Clickhouse(
                        crate::facts::ClickhouseFact::Observation(point),
                    )),
                ..
            }) => Some(point),
            _ => None,
        }
    }
}
