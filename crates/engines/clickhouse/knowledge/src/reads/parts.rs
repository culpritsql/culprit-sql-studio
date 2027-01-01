//! The active parts of each partition.
use super::{
    Reach, RecipeKind,
    declaration::{
        HEALTH, MEASURED, ReadBy, Recipe, RowTime, Servers, Statement, SystemRead, SystemRow, Turn, label,
        nothing_else, whole_time,
    },
};
use culprit_model::{NativeIdentity, catalog_key, hide_secrets, redact::HiddenValues};
use culprit_protocol::declared_reads::Texts;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct Parts;

impl SystemRead for Parts {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.parts",
            words: Some(catalog_key!("provider.clickhouse.source.parts")),
            delivers: &[],
            right: "SHOW TABLES + SELECT ON system.parts",
            sql: &[include_str!("sql/active_parts.sql")],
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
    type Sent = ClickHouseParts;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","table":"events","partition_id":"value of a customer","active_parts":120,
            "total_rows":1000,"bytes_on_disk":4096},
        {"node":"node","database":"demo","table":"orders","partition_id":"all","active_parts":3,"total_rows":20,
            "bytes_on_disk":512}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "table": "events", "active_parts": 120, "total_rows": 1000 })
    }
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

impl SystemRow for ClickHouseParts {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::AtTheCapture;
    const SHOWN: &'static [&'static str] = &["table"];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-parts-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("table", &self.table)
            .qualified("partition_id", &self.partition_id)
    }

    fn is_valid(&self) -> bool {
        self.active_parts > 0
    }

    fn hide(&mut self, hidden: &mut HiddenValues) {
        label(hidden, "partition", &mut self.partition_id);
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::declaration::is_valid;
    use crate::reads::tests::example;

    #[test]
    fn a_partition_has_at_least_one_active_part() {
        let [crowded, _] = example::<Parts>().try_into().unwrap();
        assert!(is_valid(&crowded));
        assert!(!is_valid(&ClickHouseParts { active_parts: 0, ..crowded }));
    }
}
