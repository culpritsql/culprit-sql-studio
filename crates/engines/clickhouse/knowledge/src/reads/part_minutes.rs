//! How many parts each table got and merged, by the minute.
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

pub struct PartMinutes;

impl SystemRead for PartMinutes {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.part_log.minutes",
            words: Some(catalog_key!("provider.clickhouse.source.part_minutes")),
            delivers: &[],
            right: "SELECT ON system.part_log",
            sql: &[include_str!("sql/part_minutes.sql")],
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
    type Sent = ClickHousePartsMinute;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","minute":1767322980,"table":"events","new_parts":12,"merged_parts":3,
            "inserted_rows":1200,"merge_input_parts":18},
        {"node":"node","database":"demo","minute":1767322980,"table":"orders","new_parts":1,"merged_parts":0,
            "inserted_rows":5,"merge_input_parts":0}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "table": "events", "new_parts": 12, "merge_input_parts": 18 })
    }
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

impl SystemRow for ClickHousePartsMinute {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::Minute(|row| row.minute);
    const SHOWN: &'static [&'static str] = &["table"];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-part-minutes-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("table", &self.table)
            .qualified("minute", self.minute.to_string())
    }

    fn is_valid(&self) -> bool {
        closed_minute(self.minute) && self.new_parts.saturating_add(self.merged_parts) > 0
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

    #[test]
    fn a_minute_without_a_new_or_merged_part_is_no_row() {
        let [busy, _] = example::<PartMinutes>().try_into().unwrap();
        assert!(is_valid(&ClickHousePartsMinute { new_parts: 0, ..busy.clone() }));
        assert!(!is_valid(&ClickHousePartsMinute { new_parts: 0, merged_parts: 0, ..busy }));
    }
}
