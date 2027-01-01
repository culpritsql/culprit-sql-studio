//! What a distributed table still has to send to the other servers.
use super::{
    Reach, RecipeKind,
    declaration::{
        HEALTH, MEASURED, ReadBy, Recipe, RowTime, Servers, Statement, SystemRead, SystemRow, Turn, nothing_else,
        whole_time,
    },
};
use culprit_model::{NativeIdentity, catalog_key, hide_secrets, redact::HiddenValues};
use culprit_protocol::declared_reads::Texts;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct DistributionQueue;

impl SystemRead for DistributionQueue {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.distribution_queue",
            words: Some(catalog_key!("provider.clickhouse.source.distribution_queue")),
            delivers: &[],
            right: "SHOW TABLES + SELECT ON system.distribution_queue",
            sql: &[include_str!("sql/distribution_queue.sql")],
            max_rows: 128,
            reach: Reach::STATE,
        },
        version: 1,
        asked_for: &[RecipeKind::Operational],
        servers: Servers::Every,
        approval: MEASURED,
        turn: Turn::InOrder,
        asks: whole_time,
        binds: nothing_else,
    };
    type Sent = ClickHouseDistributedQueue;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","table":"everywhere",
            "queue_id":"0A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F9","is_blocked":1,"error_count":5,
            "data_files":4,"data_compressed_bytes":4096,"last_error_seconds":1767323000},
        {"node":"node","database":"demo","table":"elsewhere",
            "queue_id":"1A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F9","is_blocked":1,"error_count":0,
            "data_files":1,"data_compressed_bytes":512,"last_error_seconds":0}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "table": "everywhere", "error_count": 5, "data_compressed_bytes": 4096 })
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

impl SystemRow for ClickHouseDistributedQueue {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::AtTheCapture;
    const SHOWN: &'static [&'static str] = &["table"];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-distribution-queue-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("table", &self.table)
            .qualified("queue", &self.queue_id)
    }

    fn is_valid(&self) -> bool {
        self.is_blocked <= 1 && self.queue_id.len() == 64 && self.queue_id.bytes().all(|b| b.is_ascii_hexdigit())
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

    /// The path of a queue can have a user in it, so the server sends only a print of it.
    #[test]
    fn a_queue_is_known_by_the_print_of_its_path() {
        let [blocked, _] = example::<DistributionQueue>().try_into().unwrap();
        assert!(is_valid(&blocked));
        let path = "shard1_replica1/reader@node".into();
        assert!(!is_valid(&ClickHouseDistributedQueue { queue_id: path, ..blocked }));
    }
}
