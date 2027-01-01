//! The memory of one execution while it ran.
use super::{
    Reach, RecipeKind, Window,
    declaration::{
        Asked, EXPLAINS_AN_INCIDENT, MEASURED, Question, ReadBy, Recipe, Recorded, RowTime, Servers, Statement,
        SystemRead, SystemRow, Turn,
    },
    invalid_response,
};
use crate::evidence::CLICKHOUSE_PART_CONTEXT_US;
use chrono::{DateTime, TimeDelta};
use culprit_model::{NativeIdentity, catalog_key, hide_secrets, redact::HiddenValues};
use culprit_protocol::declared_reads::Texts;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct QueryMetrics;

impl SystemRead for QueryMetrics {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.query_metric_log",
            words: Some(catalog_key!("provider.clickhouse.source.query_metrics")),
            delivers: &[],
            right: "SELECT ON system.query_metric_log",
            sql: &[include_str!("sql/query_samples.sql")],
            max_rows: 128,
            reach: Reach::STATE,
        },
        version: 1,
        asked_for: &[RecipeKind::RecordedExecution],
        servers: Servers::Every,
        approval: MEASURED,
        turn: Turn::InOrder,
        asks: its_last_minutes,
        binds: |asked, _| {
            let Recorded { focus, .. } = asked.recorded.ok_or_else(invalid_response)?;
            Ok(vec![("query_id", focus.request.query_id.clone())])
        },
    };
    type Sent = ClickHouseQuerySample;
    const READ_BY: ReadBy = EXPLAINS_AN_INCIDENT;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","query_id":"query-1","sampled_us":1767322900005000,"memory_usage":100,
            "peak_memory_usage":120,"sort_spills":1,"aggregation_spills":0},
        {"node":"node","database":"demo","query_id":"query-1","sampled_us":1767322900001000,"memory_usage":80,
            "peak_memory_usage":80,"sort_spills":0,"aggregation_spills":0}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "sampled_us": 1767322900005000i64, "peak_memory_usage": 120, "sort_spills": 1 })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseQuerySample {
    pub node: String,
    pub database: String,
    pub query_id: String,
    pub sampled_us: i64,
    pub memory_usage: u64,
    pub peak_memory_usage: u64,
    pub sort_spills: u64,
    pub aggregation_spills: u64,
}

impl SystemRow for ClickHouseQuerySample {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::OfTheExecution(|row, focus, _, _| {
        let [began, ended] = focus.times();
        focus.request.query_id == row.query_id && (*began.start()..=*ended.end()).contains(&row.sampled_us)
    });
    const SHOWN: &'static [&'static str] = &[];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |row| vec![&mut row.query_id];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-query-sample-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("query_id", &self.query_id)
            .qualified("sampled_us", self.sampled_us.to_string())
    }

    fn is_valid(&self) -> bool {
        self.sampled_us > 0 && self.peak_memory_usage >= self.memory_usage
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

/// A long execution has more samples than anybody reads, so it's asked for its last ones.
fn its_last_minutes(asked: &Asked<'_>) -> Question {
    let Some(Recorded { focus, .. }) = asked.recorded else { return Question::NotAsked };
    let clocks = [focus.request.started_us, focus.request.ended_us].map(DateTime::from_timestamp_micros);
    let [Some(start), Some(end)] = clocks else { return Question::NotAsked };
    let time = Window { start, end }.at_most(TimeDelta::microseconds(CLICKHOUSE_PART_CONTEXT_US));
    Question::About { is_all: time.start == start, time }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::HISTORY_MINUTES;
    use crate::{
        evidence::{ClickHouseInvestigation, ClickHouseRequestIdentity},
        reads::tests::{fixture, recorded_insert, request},
    };

    #[test]
    fn a_long_execution_is_asked_for_its_last_five_minutes_and_that_is_not_all_of_it() {
        let focus = |minutes: i64| {
            let ended_us = 1_767_322_900_000_000;
            let request =
                ClickHouseRequestIdentity { started_us: ended_us - minutes * 60_000_000, ended_us, ..request() };
            ClickHouseInvestigation { request, ..recorded_insert() }
        };
        let owner = fixture();
        let window = Window::ending(owner.clock().unwrap(), HISTORY_MINUTES).unwrap();
        for (minutes, asked_minutes, all) in [(4, 4, true), (5, 5, true), (6, 5, false)] {
            let focus = focus(minutes);
            let recorded = Some(Recorded { focus: &focus, execution: None });
            let asked = Asked { recorded, ..Asked::about(&owner, &window, "") };
            let Question::About { time, is_all } = its_last_minutes(&asked) else { panic!("{minutes} minutes") };
            assert_eq!((time.length().num_minutes(), is_all), (asked_minutes, all), "{minutes} minutes");
        }
    }
}
