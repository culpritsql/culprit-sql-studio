//! The merges and mutations that run now.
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

pub struct Merges;

impl SystemRead for Merges {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.merges",
            words: Some(catalog_key!("provider.clickhouse.source.merges")),
            delivers: &[],
            right: "SHOW TABLES + SELECT ON system.merges",
            sql: &[include_str!("sql/merges.sql")],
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
    type Sent = ClickHouseMerge;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","table":"events","partition_id":"value of a customer",
            "result_part_name":"value of a customer_1_9_1","elapsed":12.5,"progress":0.5,"num_parts":9,"is_mutation":0,
            "rows_read":100,"rows_written":90,"memory_usage":4096},
        {"node":"node","database":"demo","table":"orders","partition_id":"all","result_part_name":"all_1_1_0_7","elapsed":0.0,
            "progress":1.0,"num_parts":1,"is_mutation":1,"rows_read":0,"rows_written":0,"memory_usage":0}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "table": "events", "elapsed": 12.5, "num_parts": 9 })
    }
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

impl SystemRow for ClickHouseMerge {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::AtTheCapture;
    const SHOWN: &'static [&'static str] = &["table"];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-merge-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("table", &self.table)
            .qualified("result_part_name", &self.result_part_name)
    }

    fn is_valid(&self) -> bool {
        self.elapsed.is_finite() && self.elapsed >= 0.0 && (0.0..=1.0).contains(&self.progress) && self.is_mutation <= 1
    }

    fn hide(&mut self, hidden: &mut HiddenValues) {
        label(hidden, "partition", &mut self.partition_id);
        label(hidden, "part", &mut self.result_part_name);
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::declaration::is_valid;
    use crate::reads::tests::example;

    #[test]
    fn no_merge_is_more_than_done() {
        let [_, done] = example::<Merges>().try_into().unwrap();
        assert!(is_valid(&done));
        assert!(!is_valid(&ClickHouseMerge { progress: 1.1, ..done.clone() }));
        assert!(!is_valid(&ClickHouseMerge { elapsed: f64::NAN, ..done }));
    }
}
