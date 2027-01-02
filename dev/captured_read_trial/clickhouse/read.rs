//! Parts that the server has put aside, because one was broken or because somebody asked for it.
use crate::reads::{
    Reach, RecipeKind,
    declaration::{
        Approval, ReadBy, Recipe, RowTime, Servers, Statement, SystemRead, SystemRow, Turn, nothing_else, whole_time,
    },
};
use culprit_model::{NativeIdentity, derived_diagnosis::EvidenceUse, hide_secrets, redact::HiddenValues};
use culprit_protocol::{declared_reads::Texts, saved_scan::RowUse};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

const DETACHED: &str = "/* culprit */
SELECT hostName() AS node, currentDatabase() AS database, table, nullIf(system.detached_parts.reason, '') AS reason, count() AS parts
FROM system.detached_parts
WHERE database = currentDatabase()
GROUP BY table, reason
ORDER BY parts DESC, table, reason
LIMIT {row_limit:UInt32}";

pub struct DetachedParts;

impl SystemRead for DetachedParts {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.detached_parts",
            // The name of the table says enough.
            words: None,
            delivers: &[],
            right: "SHOW TABLES + SELECT ON system.detached_parts",
            sql: &[DETACHED],
            max_rows: 128,
            reach: Reach::STATE,
        },
        version: 1,
        asked_for: &[RecipeKind::Operational],
        servers: Servers::Every,
        approval: Approval::NotYet("not measured yet"),
        turn: Turn::InOrder,
        asks: whole_time,
        binds: nothing_else,
    };
    type Sent = ClickHouseDetachedParts;
    // It says why a table has fewer rows than somebody wrote into it.
    const READ_BY: ReadBy = ReadBy::Rows(RowUse::EvidenceOnly(EvidenceUse::OtherCaptures));
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","table":"events","reason":"broken-on-start","parts":2},
        {"node":"node","database":"demo","table":"events","reason":null,"parts":1}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "table": "events", "reason": "broken-on-start", "parts": 2 })
    }
}

/// The parts of one table that were put aside for the same reason.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseDetachedParts {
    pub node: String,
    pub database: String,
    pub table: String,
    /// None if somebody asked for it.
    pub reason: Option<String>,
    pub parts: u64,
}

impl SystemRow for ClickHouseDetachedParts {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::AtTheCapture;
    const SHOWN: &'static [&'static str] = &["table", "reason"];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        let table = NativeIdentity::new("clickhouse-detached-parts-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("table", &self.table);
        match &self.reason {
            Some(reason) => table.qualified("reason", reason),
            None => table,
        }
    }

    fn is_valid(&self) -> bool {
        self.parts > 0
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::tests::example;

    #[test]
    fn a_reason_without_a_part_is_no_row() {
        let [broken, _] = example::<DetachedParts>().try_into().unwrap();
        assert!(broken.is_valid());
        assert!(!ClickHouseDetachedParts { parts: 0, ..broken }.is_valid());
    }
}
