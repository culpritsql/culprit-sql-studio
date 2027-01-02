//! The plans of a slow execution and of an earlier one that was faster.
use super::{
    Identity, Reach, RecipeKind, Window,
    declaration::{
        Answer, Asked, EXPLAINS_AN_INCIDENT, MEASURED, Question, ReadBy, Recipe, Recorded, RowTime, SentRow, Servers,
        Statement, SystemRead, SystemRow, Turn,
    },
    invalid_response,
    recorded_plans::{compare_terminal_plans, most_bytes, recorded_plan_parameters},
};
use crate::evidence::{ClickHouseOperatorShape, ClickHouseRequestIdentity};
use chrono::DateTime;
use culprit_model::{
    NativeIdentity, Result, catalog_key, coverage::WhyPartial, error::DatabaseCode, redact::HiddenValues,
};
use culprit_protocol::declared_reads::Texts;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Whether the server keeps plans at all. A scan asks this before it asks for one.
pub const PLAN_AVAILABILITY_SQL: &str = concat!(
    "/* culprit */ SELECT owner.*, (SELECT count() FROM system.columns WHERE database='system' AND table='query_log' AND name='query_plan' AND type='JSON') AS present FROM (",
    include_str!("sql/identity.sql"),
    ") AS owner"
);

/// ClickHouse's `UNKNOWN_IDENTIFIER`.
const UNKNOWN_COLUMN: DatabaseCode = DatabaseCode::Number(47);

pub struct PlanComparison;

impl SystemRead for PlanComparison {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.query_log.plan-comparison",
            words: Some(catalog_key!("provider.clickhouse.source.plan_comparison")),
            delivers: &[],
            right: "SHOW DATABASES + SELECT ON system.query_log",
            sql: &[PLAN_AVAILABILITY_SQL, include_str!("sql/recorded_plans.sql")],
            max_rows: 1,
            reach: Reach::one_query(15_000_000),
        },
        version: 1,
        asked_for: &[RecipeKind::RecordedExecution],
        // A server that records no plans lacks the column for them in its log, as 26.8 does. Its own text names the column, and
        // only the person who asked may see that text. So only the code is left to go by. The log's other columns are also
        // in the statement for the execution itself, which the server has answered by then.
        servers: Servers::OthersRefuse(UNKNOWN_COLUMN),
        approval: MEASURED,
        turn: Turn::InOrder,
        asks: with_the_earlier_one,
        binds: |asked, _| {
            let (family, earlier, recent) = both(asked).ok_or_else(invalid_response)?;
            recorded_plan_parameters(asked.owner, family, earlier, recent, most_bytes(asked.max_plan_bytes))
        },
    };
    type Sent = TerminalPlanRow;
    const READ_BY: ReadBy = EXPLAINS_AN_INCIDENT;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"query_id":"query-1","started_us":1767322800000000,"ended_us":1767322800010000,"plan_bytes":187,
            "payload":"{\"Version\":1,\"Root\":\"1\",\"Nodes\":[{\"NodeId\":\"1\",\"NodeType\":\"Aggregating\",\"Children\":[\"2\"]},{\"NodeId\":\"2\",\"NodeType\":\"ReadFromMergeTree\",\"Description\":\"value of a customer\",\"Children\":[]}]}"},
        {"query_id":"query-1","started_us":1767322900000000,"ended_us":1767322900010000,"plan_bytes":184,
            "payload":"{\"Version\":1,\"Root\":\"1\",\"Nodes\":[{\"NodeId\":\"1\",\"NodeType\":\"Aggregating\",\"Children\":[\"2\"]},{\"NodeId\":\"2\",\"NodeType\":\"ReadFromRemote\",\"Description\":\"value of a customer\",\"Children\":[]}]}"}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "earlier": { "started_us": 1767322800000000i64 }, "recent": { "started_us": 1767322900000000i64 } })
    }
}

#[derive(Deserialize)]
pub struct PlanAvailabilityRow {
    #[serde(flatten)]
    pub owner: Identity,
    pub present: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct TerminalPlanRow {
    pub query_id: String,
    pub started_us: i64,
    pub ended_us: i64,
    pub plan_bytes: u64,
    pub payload: String,
}

impl TerminalPlanRow {
    pub fn matches(&self, request: &ClickHouseRequestIdentity) -> bool {
        self.query_id == request.query_id && self.started_us == request.started_us && self.ended_us == request.ended_us
    }

    pub fn payload(&self, max_bytes: u32) -> Result<Option<&str>> {
        if self.plan_bytes > u64::from(max_bytes) {
            return if self.payload.is_empty() { Ok(None) } else { Err(invalid_response()) };
        }
        if self.plan_bytes != self.payload.len() as u64 {
            return Err(invalid_response());
        }
        Ok(Some(&self.payload))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHousePlanComparison {
    pub family: String,
    pub earlier: ClickHouseRequestIdentity,
    pub recent: ClickHouseRequestIdentity,
    pub earlier_shape: ClickHouseOperatorShape,
    pub recent_shape: ClickHouseOperatorShape,
}

impl SystemRow for ClickHousePlanComparison {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::OfTheExecution(|row, focus, _, _| {
        focus.request == row.recent && focus.earlier_request.as_ref() == Some(&row.earlier)
    });
    const SHOWN: &'static [&'static str] = &[];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-recorded-plan-comparison-v1")
            .qualified("node", &self.recent.node)
            .qualified("database", &self.recent.database)
            .qualified("recent_id", &self.recent.query_id)
            .qualified("recent_start", self.recent.started_us.to_string())
            .qualified("recent_end", self.recent.ended_us.to_string())
            .qualified("earlier_id", &self.earlier.query_id)
            .qualified("earlier_start", self.earlier.started_us.to_string())
            .qualified("earlier_end", self.earlier.ended_us.to_string())
    }

    fn is_valid(&self) -> bool {
        self.earlier.precedes_for_plan_comparison(&self.recent)
            && self.family.parse::<u64>().is_ok_and(|value| value.to_string() == self.family)
            && self.earlier_shape.is_valid()
            && self.recent_shape.is_valid()
            && (self.earlier_shape.fingerprint != self.recent_shape.fingerprint
                || self.earlier_shape == self.recent_shape)
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        self.earlier.redact_for_sharing();
        self.recent.redact_for_sharing();
    }
}

/// The kind of the statement, and the earlier and the later execution.
fn both<'a>(asked: &Asked<'a>) -> Option<(&'a str, &'a ClickHouseRequestIdentity, &'a ClickHouseRequestIdentity)> {
    let Recorded { focus, execution } = asked.recorded?;
    Some((&execution?.family, focus.earlier_request.as_ref()?, &focus.request))
}

fn with_the_earlier_one(asked: &Asked<'_>) -> Question {
    let Some((_, earlier, recent)) = both(asked) else { return Question::NotAsked };
    let clocks = [earlier.ended_us.min(recent.ended_us), earlier.ended_us.max(recent.ended_us)];
    let [Some(start), Some(end)] = clocks.map(DateTime::from_timestamp_micros) else { return Question::NotAsked };
    Question::about(Window { start, end })
}

/// Both terminal rows must match their original clocks and the same normalized family.
/// Query text, descriptions, object names and the raw plan never enter the archived comparison.
impl SentRow for TerminalPlanRow {
    type Row = ClickHousePlanComparison;

    fn rows(sent: Vec<Self>, asked: &Asked<'_>, _: &Window) -> Result<Answer<Self::Row>> {
        let (family, earlier, recent) = both(asked).ok_or_else(invalid_response)?;
        let compared = compare_terminal_plans(&sent, family, earlier, recent, asked.max_plan_bytes)?;
        let part = compared.is_none().then_some(WhyPartial::LeftOut);
        Ok(Answer { part, ..Answer::of(compared.into_iter().collect()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::declaration::is_valid;
    use crate::reads::tests::{example, request, request_at};

    #[test]
    fn a_plan_that_is_missing_leaves_nothing_to_compare() {
        let [earlier, recent] = [request_at(1_767_322_800_000_000), request()];
        let rows = example::<PlanComparison>();
        let compare = |rows: &[TerminalPlanRow]| compare_terminal_plans(rows, "42", &earlier, &recent, 4096).unwrap();
        let compared = compare(&rows).unwrap();
        assert!(is_valid(&compared));
        assert!(compare(&rows[..1]).is_none());

        // The name of a plan says all about its shape.
        let same = ClickHousePlanComparison { recent_shape: compared.earlier_shape.clone(), ..compared };
        assert!(is_valid(&same));
        let sorts = same.recent_shape.sorts + 1;
        let recent_shape = ClickHouseOperatorShape { sorts, ..same.recent_shape.clone() };
        assert!(!is_valid(&ClickHousePlanComparison { recent_shape, ..same }));
    }
}
