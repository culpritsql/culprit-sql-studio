//! Old parts that the server tried to remove, and why it keeps them.
use super::{
    Reach, RecipeKind,
    declaration::{
        Asked, EXPLAINS_AN_INCIDENT, MEASURED, Question, ReadBy, Recipe, Recorded, RowTime, Servers, Statement,
        SystemRead, SystemRow, Turn, label, whole_time,
    },
    part_history::its_table,
    validation::instant_in_bounds,
};
use crate::evidence::ClickHouseIncident;
use culprit_model::{
    NativeIdentity, catalog_key, hide_secrets, ids::valid_evidence_key as valid_key, redact::HiddenValues,
};
use culprit_protocol::declared_reads::Texts;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct PartRetention;

impl SystemRead for PartRetention {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.parts.removal",
            words: Some(catalog_key!("provider.clickhouse.source.part_retention")),
            delivers: &[],
            right: "SHOW TABLES + SELECT ON system.parts",
            sql: &[include_str!("sql/part_retention.sql")],
            max_rows: 16,
            reach: Reach::STATE,
        },
        version: 1,
        asked_for: &[RecipeKind::RecordedExecution],
        servers: Servers::Every,
        approval: MEASURED,
        turn: Turn::InOrder,
        asks: if_old_parts_can_be_the_reason,
        binds: |asked, _| its_table(asked),
    };
    type Sent = ClickHousePartRetention;
    const READ_BY: ReadBy = EXPLAINS_AN_INCIDENT;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","table":"events","part_name":"value of a customer_1_1_0","bytes_on_disk":83,
            "attempted_s":1767323000,"observed_us":1767323040000000,"removal_state":"Part is in use"},
        {"node":"node","database":"demo","table":"events","part_name":"all_1_1_0","bytes_on_disk":0,
            "attempted_s":1767323040,"observed_us":1767323040000000,"removal_state":"Not reached the removal time"}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "bytes_on_disk": 83, "removal_state": "Part is in use" })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHousePartRetention {
    pub node: String,
    pub database: String,
    pub table: String,
    pub part_name: String,
    pub bytes_on_disk: u64,
    pub attempted_s: u32,
    pub observed_us: i64,
    /// The cleanup thread's native verdict at the latest removal attempt.
    pub removal_state: String,
}

impl SystemRow for ClickHousePartRetention {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::OfTheExecution(|row, focus, from, until| {
        focus.table.as_ref() == Some(&row.table)
            && row.observed_us >= focus.request.ended_us
            && instant_in_bounds(row.observed_us, from, until)
    });
    const SHOWN: &'static [&'static str] = &["table"];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-part-retention-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("table", &self.table)
            .qualified("part", &self.part_name)
            .qualified("at", self.observed_us.to_string())
    }

    fn is_valid(&self) -> bool {
        valid_key(&self.part_name)
            && valid_key(&self.removal_state)
            && self.attempted_s > 0
            && i64::from(self.attempted_s) <= self.observed_us.div_euclid(1_000_000)
    }

    fn hide(&mut self, hidden: &mut HiddenValues) {
        hide_secrets([&mut self.removal_state]);
        label(hidden, "part", &mut self.part_name);
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

/// Old parts matter only if the insert failed because there were too many parts, or no room.
fn if_old_parts_can_be_the_reason(asked: &Asked<'_>) -> Question {
    let Some(Recorded { focus, execution: Some(execution) }) = asked.recorded else { return Question::NotAsked };
    let matters = matches!(
        ClickHouseIncident::from_exception_name(&execution.exception_name),
        Some(ClickHouseIncident::PartsLimit | ClickHouseIncident::DiskSpace)
    );
    if focus.table.is_some() && matters { whole_time(asked) } else { Question::NotAsked }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::declaration::is_valid;
    use crate::reads::tests::example;

    #[test]
    fn a_part_cannot_be_tried_after_the_read() {
        let [_, tried_now] = example::<PartRetention>().try_into().unwrap();
        assert!(is_valid(&tried_now));
        assert!(!is_valid(&ClickHousePartRetention { attempted_s: tried_now.attempted_s + 1, ..tried_now }));
    }
}
