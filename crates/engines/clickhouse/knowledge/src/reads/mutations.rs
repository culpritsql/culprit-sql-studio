//! The mutations that aren't done.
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

pub struct Mutations;

impl SystemRead for Mutations {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.mutations",
            words: Some(catalog_key!("provider.clickhouse.source.mutations")),
            delivers: &[],
            right: "SHOW TABLES + SELECT ON system.mutations",
            sql: &[include_str!("sql/mutations.sql")],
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
    type Sent = ClickHouseMutation;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","table":"events","mutation_id":"mutation_7.txt","created_seconds":1767320000,
            "parts_to_do":3,"latest_failed_part":"value of a customer_1_1_0","last_failure_seconds":1767323000},
        {"node":"node","database":"demo","table":"events","mutation_id":"mutation_8.txt","created_seconds":1767323000,
            "parts_to_do":1,"latest_failed_part":"","last_failure_seconds":0}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "mutation_id": "mutation_7.txt", "parts_to_do": 3, "last_failure_seconds": 1767323000 })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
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

impl SystemRow for ClickHouseMutation {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::AtTheCapture;
    const SHOWN: &'static [&'static str] = &["table"];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-mutation-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("table", &self.table)
            .qualified("mutation_id", &self.mutation_id)
    }

    fn is_valid(&self) -> bool {
        self.created_seconds > 0
    }

    fn hide(&mut self, hidden: &mut HiddenValues) {
        hide_secrets([&mut self.mutation_id]);
        label(hidden, "part", &mut self.latest_failed_part);
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{ClickHouseObservation, tests::worth_an_incident};

    #[test]
    fn a_mutation_that_the_server_tries_again_counts_only_if_it_still_fails_later() {
        for (failed_after, expected) in [(299, false), (300, true)] {
            let created_seconds = 1_799_880_000;
            let row = ClickHouseObservation::Mutation(ClickHouseMutation {
                node: "node".into(),
                database: "demo".into(),
                table: "events".into(),
                mutation_id: "mutation_7.txt".into(),
                created_seconds,
                parts_to_do: 1,
                latest_failed_part: "all_1_1_0".into(),
                last_failure_seconds: created_seconds + failed_after,
            });
            assert_eq!(worth_an_incident(&row, 1), expected, "{failed_after} s");
        }
    }
}
