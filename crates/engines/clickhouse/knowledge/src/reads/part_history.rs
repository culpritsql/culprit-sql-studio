//! What happened to the parts of the table shortly before an execution ended.
use super::{
    Parameters, Reach, RecipeKind, Window,
    declaration::{
        Asked, EXPLAINS_AN_INCIDENT, MEASURED, Question, ReadBy, Recipe, Recorded, RowTime, Servers, Statement,
        SystemRead, SystemRow, Turn, label,
    },
    invalid_response,
};
use crate::evidence::{CLICKHOUSE_PART_CONTEXT_US, ClickHouseInvestigation};
use chrono::{DateTime, TimeDelta};
use culprit_model::{
    NativeIdentity, Result, catalog_key, hide_secrets, ids::valid_evidence_key as valid_key, redact::HiddenValues,
};
use culprit_protocol::declared_reads::Texts;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct PartHistory;

impl SystemRead for PartHistory {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.part_log",
            words: Some(catalog_key!("provider.clickhouse.source.part_history")),
            delivers: &[],
            right: "SELECT ON system.part_log",
            sql: &[include_str!("sql/part_history.sql")],
            max_rows: 128,
            reach: Reach::STATE,
        },
        version: 1,
        asked_for: &[RecipeKind::RecordedExecution],
        servers: Servers::Every,
        approval: MEASURED,
        turn: Turn::Kept,
        asks: before_it_ended,
        binds: |asked, _| its_table(asked),
    };
    type Sent = ClickHousePartEvent;
    const READ_BY: ReadBy = EXPLAINS_AN_INCIDENT;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","table":"events","partition_id":"value of a customer",
            "part_name":"value of a customer_1_1_0","query_id":"insert-1","event":"NewPart","occurred_us":1767322900000000,
            "duration_ms":20,"rows":5,"size_in_bytes":83,"error":0},
        {"node":"node","database":"demo","table":"events","partition_id":"all","part_name":"all_1_9_1","query_id":"",
            "event":"MergeParts","occurred_us":1767322800000000,"duration_ms":200,"rows":50,"size_in_bytes":830,"error":0}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "event": "MergeParts", "part_name": "all_1_9_1", "size_in_bytes": 830 })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHousePartEvent {
    pub node: String,
    pub database: String,
    pub table: String,
    pub partition_id: String,
    pub part_name: String,
    pub query_id: String,
    pub event: String,
    pub occurred_us: i64,
    pub duration_ms: u64,
    pub rows: u64,
    pub size_in_bytes: u64,
    pub error: u32,
}

impl SystemRow for ClickHousePartEvent {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::OfTheExecution(|row, focus, _, _| {
        focus.table.as_ref() == Some(&row.table)
            && (focus.request.ended_us.saturating_sub(CLICKHOUSE_PART_CONTEXT_US)..=focus.request.ended_us)
                .contains(&row.occurred_us)
    });
    const SHOWN: &'static [&'static str] = &["table"];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |row| {
        // The server merges parts without a request.
        Some(&mut row.query_id).into_iter().filter(|id| !id.is_empty()).collect()
    };

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-part-event-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("table", &self.table)
            .qualified("part", &self.part_name)
            .qualified("event", &self.event)
            .qualified("at", self.occurred_us.to_string())
    }

    fn is_valid(&self) -> bool {
        self.occurred_us > 0 && valid_key(&self.event)
    }

    fn hide(&mut self, hidden: &mut HiddenValues) {
        hide_secrets([&mut self.event]);
        label(hidden, "part", &mut self.part_name);
        label(hidden, "partition", &mut self.partition_id);
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

fn before_it_ended(asked: &Asked<'_>) -> Question {
    let Some(Recorded { focus: ClickHouseInvestigation { table: Some(_), request, .. }, .. }) = asked.recorded else {
        return Question::NotAsked;
    };
    let Some(end) = DateTime::from_timestamp_micros(request.ended_us) else { return Question::NotAsked };
    let start = end - TimeDelta::microseconds(CLICKHOUSE_PART_CONTEXT_US);
    Question::about(Window { start, end: end + TimeDelta::microseconds(1) })
}

/// The table that the error of the execution named.
pub(super) fn its_table(asked: &Asked<'_>) -> Result<Parameters> {
    let table = asked.recorded.and_then(|recorded| recorded.focus.table.clone());
    Ok(vec![("table", table.ok_or_else(invalid_response)?)])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::ClickHouseObservation;
    use crate::reads::part_retention::ClickHousePartRetention;

    #[test]
    fn a_shared_part_keeps_its_state_and_hides_the_values_in_its_name() {
        use culprit_model::redact::HiddenValues;
        let retention = ClickHouseObservation::PartRetention(ClickHousePartRetention {
            node: "node".into(),
            database: "shop".into(),
            table: "events".into(),
            part_name: "customer-804512_1_1_0".into(),
            bytes_on_disk: 83,
            attempted_s: 2,
            observed_us: 4_000_000,
            removal_state: "NewState".into(),
        });
        let event = ClickHouseObservation::PartEvent(ClickHousePartEvent {
            node: "node".into(),
            database: "shop".into(),
            table: "events".into(),
            partition_id: "customer-804512".into(),
            part_name: "customer-804512_1_1_0".into(),
            query_id: "request".into(),
            event: "NewState".into(),
            occurred_us: 4_000_000,
            duration_ms: 20,
            rows: 5,
            size_in_bytes: 83,
            error: 0,
        });
        let share = |hidden: &mut HiddenValues| {
            [&retention, &event].map(|point| {
                let mut point = (*point).clone();
                point.redact_for_sharing(hidden).unwrap();
                point
            })
        };
        let shared = share(&mut HiddenValues::default());
        let wire = serde_json::to_string(&shared).unwrap();
        assert!(!wire.contains("804512"), "{wire}");
        assert_eq!(wire.matches("NewState").count(), 2, "{wire}");
        // The same part has the same label in both rows, so a reader still sees that they belong together.
        assert_eq!(wire.matches("[part]#1").count(), 2, "{wire}");
        assert_eq!(wire.matches("[partition]#2").count(), 1, "{wire}");
        // A report that is shared again stays as it is.
        let mut again = shared.clone();
        let mut hidden = HiddenValues::default();
        for point in &mut again {
            point.redact_for_sharing(&mut hidden).unwrap();
        }
        assert_eq!(again, shared);
    }

    #[test]
    fn an_event_without_a_time_is_no_row_of_the_log() {
        let [event, _] = serde_json::from_str::<[ClickHousePartEvent; 2]>(PartHistory::EXAMPLE).unwrap();
        assert!(event.is_valid());
        assert!(!ClickHousePartEvent { occurred_us: 0, ..event }.is_valid());
    }
}
