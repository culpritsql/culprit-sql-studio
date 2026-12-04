//! Closed UTC minutes use native clocks. The database is the connection used to observe a node.
use super::*;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseNodeMinute {
    pub node: String,
    pub database: String,
    pub minute: i64,
    pub quota_cpu_fraction: Option<f64>,
    pub host_cpu_fraction: Option<f64>,
    pub resident_bytes: Option<f64>,
    pub cgroup_headroom_bytes: Option<f64>,
    pub host_available_bytes: Option<f64>,
    pub replica_queue: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub queued_merges: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cgroup_memory_limit_bytes: Option<f64>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseActivityMinute {
    pub node: String,
    pub database: String,
    pub minute: i64,
    pub running_queries: u64,
    pub merges: u64,
    pub mutations: u64,
    pub replica_fetches: u64,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseDiskSpace {
    pub node: String,
    pub database: String,
    pub observed_us: i64,
    pub disk: String,
    pub available_bytes: u64,
    pub total_bytes: u64,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHousePartsMinute {
    pub node: String,
    pub database: String,
    pub minute: i64,
    pub table: String,
    pub new_parts: u64,
    pub merged_parts: u64,
    pub inserted_rows: u64,
    pub merge_input_parts: u64,
}

impl ClickHouseNodeMinute {
    pub(super) fn is_valid(&self) -> bool {
        [
            self.resident_bytes,
            self.cgroup_headroom_bytes,
            self.host_available_bytes,
            self.quota_cpu_fraction,
            self.host_cpu_fraction,
            self.replica_queue,
            self.queued_merges,
            self.cgroup_memory_limit_bytes,
        ]
        .iter()
        .flatten()
        .all(|v| v.is_finite() && *v >= 0.0)
    }
}
pub(super) fn closed_minute(seconds: i64) -> bool {
    seconds > 0 && seconds % 60 == 0 && DateTime::<Utc>::from_timestamp(seconds, 0).is_some()
}

impl ClickHousePartsMinute {
    pub fn summary(&self) -> String {
        culprit_model::t!(
            "provider.clickhouse.part_flow",
            table = &self.table,
            at = DateTime::<Utc>::from_timestamp(self.minute, 0).map(|at| at.to_rfc3339()).unwrap_or_default(),
            created = culprit_model::format::count(self.new_parts as f64),
            inserted = culprit_model::format::count(self.inserted_rows as f64),
            merged = culprit_model::format::count(self.merged_parts as f64),
            inputs = culprit_model::format::count(self.merge_input_parts as f64)
        )
    }
}

pub(crate) fn minute_precedes_capture(minute: i64, observed_from: &str) -> bool {
    let Ok(start) = DateTime::parse_from_rfc3339(observed_from) else { return false };
    let closed = start.timestamp().div_euclid(60) * 60;
    (closed - 3600..closed).contains(&minute)
}
