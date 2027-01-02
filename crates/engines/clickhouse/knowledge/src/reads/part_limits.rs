//! The partitions with many active parts, and from how many on ClickHouse acts.
use super::{
    DeclaredRead, Reach, RecipeKind,
    declaration::{
        MEASURED, ReadBy, Recipe, RowTime, Servers, Statement, SystemRead, SystemRow, Turn, label, nothing_else,
        whole_time,
    },
};
use crate::ClickhouseCheck;
use culprit_model::{NativeIdentity, Source, catalog_key, hide_secrets, redact::HiddenValues};
use culprit_protocol::declared_reads::{CheckedRow, CheckedRows, Texts};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct PartLimits;

impl SystemRead for PartLimits {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.parts.limits",
            words: Some(catalog_key!("provider.clickhouse.source.part_limits")),
            delivers: &[],
            right: "SHOW TABLES + SELECT ON system.merge_tree_settings + parts + replicated_merge_tree_settings",
            sql: &[include_str!("sql/part_limits.sql")],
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
    type Sent = ClickHousePartLimit;
    const READ_BY: ReadBy =
        ReadBy::TheRowItself(&[ClickhouseCheck::PartLimit.name()], CheckedRows::of::<ClickHousePartLimit>());
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","observed_us":1767323040000000,"table":"events",
            "partition_id":"value of a customer","active_parts":1900,"bytes_on_disk":4096,"slows_from":1000,
            "refuses_from":3000,"largest_average_bytes":1073741824},
        {"node":"node","database":"demo","observed_us":1767323040000000,"table":"events","partition_id":"all",
            "active_parts":50,"bytes_on_disk":512,"slows_from":0,"refuses_from":3000,"largest_average_bytes":0}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "active_parts": 1900, "slows_from": 1000, "refuses_from": 3000 })
    }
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

impl CheckedRow for ClickHousePartLimit {
    const SOURCE: &'static Source = &PartLimits::READ.source;

    /// Two servers behind one address each have their own parts of a table.
    fn subject_key(&self) -> String {
        format!("{}:{}", self.node, self.table)
    }
}

impl SystemRow for ClickHousePartLimit {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::Within(|row| row.observed_us);
    const SHOWN: &'static [&'static str] = &["table"];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-part-limit-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("table", &self.table)
            .qualified("partition_id", &self.partition_id)
            .qualified("at", self.observed_us.to_string())
    }

    fn is_valid(&self) -> bool {
        self.observed_us > 0 && self.active_parts > 0 && self.refuses_from > 0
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
    fn a_table_that_never_slows_down_inserts_still_refuses_them_at_some_number() {
        let [_, never_slows] = example::<PartLimits>().try_into().unwrap();
        assert!(is_valid(&never_slows));
        assert!(!is_valid(&ClickHousePartLimit { refuses_from: 0, ..never_slows }));
    }
}
