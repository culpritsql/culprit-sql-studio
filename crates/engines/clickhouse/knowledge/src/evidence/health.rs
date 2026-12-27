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
    /// Reads that waited for a local disk, because the page cache of the operating system didn't have the data.
    pub disk_reads: u64,
    pub disk_read_us: u64,
    pub disk_read_bytes: u64,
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
/// A partition with many active parts, and from how many on ClickHouse acts.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHousePartLimit {
    pub node: String,
    pub database: String,
    pub observed_us: i64,
    pub table: String,
    pub partition_id: String,
    pub active_parts: u64,
    pub bytes_on_disk: u64,
    /// With this many parts each insert waits. 0 if none ever does.
    pub slows_from: u64,
    /// With this many parts an insert fails.
    pub refuses_from: u64,
    /// If the average part is larger, ClickHouse allows any number. 0 if the size doesn't matter.
    pub largest_average_bytes: u64,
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
        self.summary_message().render()
    }

    pub(crate) fn summary_message(&self) -> culprit_model::i18n::Message {
        use culprit_model::i18n::MessageValue;
        let time = DateTime::<Utc>::from_timestamp(self.minute, 0).map(|at| at.to_rfc3339()).unwrap_or_default();
        culprit_model::message!(
            "provider.clickhouse.part_flow",
            table = super::table_argument(&self.table),
            at = MessageValue::Timestamp(time),
            created = self.new_parts,
            inserted = MessageValue::Count(self.inserted_rows as f64),
            merged = self.merged_parts,
            inputs = self.merge_input_parts
        )
    }
}

pub(crate) fn minute_precedes_capture(minute: i64, observed_from: &str) -> bool {
    let Ok(start) = culprit_model::parse_utc_instant(observed_from) else { return false };
    let closed = start.timestamp().div_euclid(60) * 60;
    (closed - 3600..closed).contains(&minute)
}
