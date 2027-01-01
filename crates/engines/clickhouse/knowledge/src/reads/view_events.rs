//! The materialized views that failed or slowed down an insert.
use super::{
    Reach, RecipeKind,
    declaration::{
        HEALTH, MEASURED, ReadBy, Recipe, RowTime, Servers, Statement, SystemRead, SystemRow, Turn, whole_time,
    },
};
use crate::evidence::{CLICKHOUSE_SLOW_VIEW_MS, plain_name, project_relation};
use culprit_model::{
    NativeIdentity, catalog_key, hide_secrets, ids::valid_evidence_key as valid_key, redact::HiddenValues,
};
use culprit_protocol::declared_reads::Texts;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct ViewEvents;

impl SystemRead for ViewEvents {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.query_views_log",
            words: Some(catalog_key!("provider.clickhouse.source.view_events")),
            delivers: &[],
            right: "SHOW TABLES + SELECT ON system.query_views_log",
            sql: &[include_str!("sql/view_events.sql")],
            max_rows: 128,
            reach: Reach::log(2_000_000),
        },
        version: 1,
        asked_for: &[RecipeKind::Operational],
        servers: Servers::Every,
        approval: MEASURED,
        turn: Turn::InOrder,
        asks: whole_time,
        binds: |_, _| Ok(vec![("slow_ms", CLICKHOUSE_SLOW_VIEW_MS.to_string())]),
    };
    type Sent = ClickHouseViewEvent;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","view_name":"demo.totals","view_target":"demo.sums","initial_query_id":"insert-1",
            "ended_us":1767322900000000,"view_duration_ms":2000,"outcome":"QueryFinish","exception_code":0,"read_rows":100,
            "written_rows":8,"cpu_us":1900000},
        {"node":"node","database":"demo","view_name":"demo.totals","view_target":"","initial_query_id":"insert-2",
            "ended_us":1767322900000000,"view_duration_ms":5,"outcome":"ExceptionWhileProcessing","exception_code":60,
            "read_rows":100,"written_rows":0,"cpu_us":null}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "view_name": "demo.totals", "view_target": "demo.sums", "written_rows": 8 })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseViewEvent {
    pub node: String,
    pub database: String,
    pub view_name: String,
    pub view_target: String,
    pub initial_query_id: String,
    pub ended_us: i64,
    pub view_duration_ms: u64,
    pub outcome: String,
    pub exception_code: i32,
    pub read_rows: u64,
    pub written_rows: u64,
    /// The processor time of the view alone. The log leaves out what nobody counted.
    pub cpu_us: Option<u64>,
}

impl ClickHouseViewEvent {
    /// Whether it computed for at least half of its time. Otherwise it waited, and the log doesn't say for what.
    pub(crate) fn did_the_work(&self) -> bool {
        self.cpu_us.is_some_and(|cpu| cpu / 1_000 >= self.view_duration_ms / 2)
    }
}

impl SystemRow for ClickHouseViewEvent {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::AtTheCapture;
    const SHOWN: &'static [&'static str] = &[];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |row| vec![&mut row.initial_query_id];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-view-event-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("table", &self.view_name)
            .qualified("initial_query_id", &self.initial_query_id)
            .qualified("ended_us", self.ended_us.to_string())
    }

    fn is_valid(&self) -> bool {
        self.ended_us > 0
            && valid_key(&self.view_name)
            && valid_key(&self.initial_query_id)
            && plain_name(&self.view_name).starts_with(&format!("{}.", self.database))
            && match self.outcome.as_str() {
                "QueryFinish" => self.exception_code == 0 && self.view_duration_ms >= CLICKHOUSE_SLOW_VIEW_MS,
                "ExceptionBeforeStart" | "ExceptionWhileProcessing" => self.exception_code > 0,
                _ => false,
            }
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        project_relation(&mut self.view_name, &self.database);
        project_relation(&mut self.view_target, &self.database);
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{ClickHouseIncident, ClickHouseObservation};
    use crate::reads::{declaration::is_valid, tests::example};
    use culprit_check_kit::named_parts::named_by;
    use culprit_model::derived_diagnosis::DerivedPartKind;
    use culprit_protocol::derived_diagnosis::responsibility::{Named, NamedPart, PartEvidence, PartName};

    #[test]
    fn a_view_that_worked_is_a_row_only_if_it_was_slow() {
        let [slow, failed] = example::<ViewEvents>().try_into().unwrap();
        assert!(is_valid(&slow) && is_valid(&failed));
        let view_duration_ms = CLICKHOUSE_SLOW_VIEW_MS - 1;
        assert!(!is_valid(&ClickHouseViewEvent { view_duration_ms, ..slow }));
        assert!(!is_valid(&ClickHouseViewEvent { exception_code: 0, ..failed.clone() }));
        assert!(!is_valid(&ClickHouseViewEvent { view_name: "other.totals".into(), ..failed }));
    }

    #[test]
    fn a_slow_view_is_named_only_if_it_computed_for_at_least_half_of_its_time() {
        let named = |cpu_us: Option<u64>| {
            let row = ClickHouseObservation::ViewEvent(ClickHouseViewEvent {
                node: "node".into(),
                database: "demo".into(),
                view_name: "demo.totals".into(),
                view_target: "demo.sums".into(),
                initial_query_id: "write".into(),
                ended_us: 1_799_880_000_500_000,
                view_duration_ms: 4_000,
                outcome: "QueryFinish".into(),
                exception_code: 0,
                read_rows: 1,
                written_rows: 1,
                cpu_us,
            });
            assert_eq!(row.incident(), Some(ClickHouseIncident::SlowMaterializedView));
            named_by(ClickHouseIncident::SlowMaterializedView.declared().names, &row)
        };
        let view = NamedPart {
            kind: DerivedPartKind::Maintenance,
            shown_by: PartEvidence::EngineReported,
            name: PartName::new("demo.totals").on("demo.sums"),
        };
        assert_eq!(named(Some(2_000_000)), [Named::Part(view)]);
        for slept in [Some(1_999_000), Some(0), None] {
            assert_eq!(named(slept), [], "{slept:?}");
        }
    }
}
