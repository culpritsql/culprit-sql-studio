//! What the machine and the server were busy with, by the minute.
use super::{
    Reach, RecipeKind,
    declaration::{
        HEALTH, MEASURED, ReadBy, Recipe, RowTime, Servers, Statement, SystemRead, SystemRow, Turn, nothing_else,
        whole_time,
    },
};
use crate::evidence::closed_minute;
use culprit_model::{NativeIdentity, catalog_key, hide_secrets, redact::HiddenValues};
use culprit_protocol::declared_reads::Texts;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct NodeMinutes;

impl SystemRead for NodeMinutes {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.asynchronous_metric_log",
            words: Some(catalog_key!("provider.clickhouse.source.node_minutes")),
            delivers: &[],
            right: "SELECT ON system.asynchronous_metric_log",
            sql: &[include_str!("sql/node_minutes.sql")],
            max_rows: 128,
            reach: Reach::STATE,
        },
        version: 1,
        asked_for: &[RecipeKind::Operational, RecipeKind::NodeHealth],
        servers: Servers::Every,
        approval: MEASURED,
        turn: Turn::InOrder,
        asks: whole_time,
        binds: nothing_else,
    };
    type Sent = ClickHouseNodeMinute;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","minute":1767322980,"quota_cpu_fraction":0.5,"host_cpu_fraction":0.4,
            "resident_bytes":1024.0,"cgroup_headroom_bytes":512.0,"host_available_bytes":2048.0,"replica_queue":3.0,
            "queued_merges":2.0,"cgroup_memory_limit_bytes":4096.0},
        {"node":"node","database":"demo","minute":1767322920,"quota_cpu_fraction":null,"host_cpu_fraction":null,
            "resident_bytes":null,"cgroup_headroom_bytes":null,"host_available_bytes":null,"replica_queue":null,
            "queued_merges":null,"cgroup_memory_limit_bytes":null}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "minute": 1767322980, "quota_cpu_fraction": 0.5, "resident_bytes": 1024.0 })
    }
}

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

impl SystemRow for ClickHouseNodeMinute {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::Minute(|row| row.minute);
    const SHOWN: &'static [&'static str] = &[];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-node-minutes-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("minute", self.minute.to_string())
    }

    fn is_valid(&self) -> bool {
        closed_minute(self.minute)
            && [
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

    fn hide(&mut self, _: &mut HiddenValues) {
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::declaration::is_valid;
    use crate::reads::tests::example;

    /// The current minute isn't over, so its average would be another one a moment later.
    #[test]
    fn a_minute_is_whole_and_no_measurement_is_below_zero() {
        let [whole, _] = example::<NodeMinutes>().try_into().unwrap();
        assert!(is_valid(&whole));
        assert!(!is_valid(&ClickHouseNodeMinute { minute: whole.minute + 1, ..whole.clone() }));
        for impossible in [-1.0, f64::NAN, f64::INFINITY] {
            assert!(!is_valid(&ClickHouseNodeMinute { resident_bytes: Some(impossible), ..whole.clone() }));
        }
    }
}
