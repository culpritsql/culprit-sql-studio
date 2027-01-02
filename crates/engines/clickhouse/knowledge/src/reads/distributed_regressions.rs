//! The distributed statements that got slower, compared with as much time before.
use super::{
    Reach, RecipeKind,
    declaration::{
        HEALTH, MEASURED, Question, ReadBy, Recipe, RowTime, Servers, Statement, SystemRead, SystemRow, Turn,
    },
    parameter,
};
use crate::evidence::{
    CLICKHOUSE_RECENT_WINDOW, CLICKHOUSE_REGRESSION_DELTA_MS, CLICKHOUSE_REGRESSION_FACTOR,
    CLICKHOUSE_REGRESSION_MIN_RUNS,
};
use culprit_model::{NativeIdentity, catalog_key, hide_secrets, redact::HiddenValues};
use culprit_protocol::declared_reads::Texts;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct DistributedRegressions;

impl SystemRead for DistributedRegressions {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.query_log.distributed-regressions",
            words: Some(catalog_key!("provider.clickhouse.source.distributed_regressions")),
            delivers: &[],
            right: "SHOW TABLES + SELECT ON system.query_log",
            sql: &[include_str!("sql/distributed_regressions.sql")],
            max_rows: 128,
            reach: Reach::log(8_000_000),
        },
        version: 1,
        asked_for: &[RecipeKind::Operational],
        servers: Servers::Every,
        approval: MEASURED,
        turn: Turn::InOrder,
        asks: |asked| Question::about(asked.window.at_most(CLICKHOUSE_RECENT_WINDOW)),
        binds: |_, time| {
            Ok(vec![
                ("compared_since", parameter(time.start - time.length())),
                ("min_runs", CLICKHOUSE_REGRESSION_MIN_RUNS.to_string()),
                ("factor", CLICKHOUSE_REGRESSION_FACTOR.to_string()),
                ("delta_ms", CLICKHOUSE_REGRESSION_DELTA_MS.to_string()),
            ])
        },
    };
    type Sent = ClickHouseDistributedRegression;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","family":"42","from_us":1767321240000000,"boundary_us":1767322140000000,
            "until_us":1767323040000000,"earlier_runs":5,"recent_runs":5,"earlier_ms":500,"recent_ms":10000,
            "earlier_rows":5000,"recent_rows":100000,"example":["query-1",1767322900000000,1767322902000000],
            "earlier_example":["query-0",1767322000000000,1767322000100000]},
        {"node":"node","database":"demo","family":"43","from_us":1767321240000000,"boundary_us":1767322140000000,
            "until_us":1767323040000000,"earlier_runs":9,"recent_runs":5,"earlier_ms":900,"recent_ms":10000,
            "earlier_rows":9000,"recent_rows":5000,"example":["query-2",1767322900000000,1767322902000000],"earlier_example":null}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "family": "42", "earlier_ms": 500, "recent_ms": 10000 })
    }
}

/// Adjacent equal windows of successful coordinator executions, with exact terminal examples when retained. They are
/// `CLICKHOUSE_RECENT_WINDOW` long, or shorter where the log had too much for one read.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseDistributedRegression {
    pub node: String,
    pub database: String,
    pub family: String,
    pub from_us: i64,
    pub boundary_us: i64,
    pub until_us: i64,
    pub earlier_runs: u64,
    pub recent_runs: u64,
    pub earlier_ms: u64,
    pub recent_ms: u64,
    /// What all servers of the query read for these runs. Each of them tells the one that asked.
    pub earlier_rows: u64,
    pub recent_rows: u64,
    pub example: (String, i64, i64),
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub earlier_example: Option<(String, i64, i64)>,
}

impl SystemRow for ClickHouseDistributedRegression {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::Before(|row, from| {
        culprit_model::parse_utc_instant(from).is_ok_and(|clock| clock.timestamp_micros() == row.until_us)
    });
    const SHOWN: &'static [&'static str] = &[];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |row| {
        let earlier = row.earlier_example.as_mut().map(|(id, ..)| id);
        std::iter::once(&mut row.example.0).chain(earlier).collect()
    };

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-distributed-regression-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("family", &self.family)
            .qualified("until", self.until_us.to_string())
    }

    fn is_valid(&self) -> bool {
        self.family.parse::<u64>().is_ok()
            && self.from_us > 0
            && self.request().is_valid()
            && self.boundary_us > self.from_us
            && self.boundary_us.checked_sub(self.from_us) == self.until_us.checked_sub(self.boundary_us)
            && self.window() <= CLICKHOUSE_RECENT_WINDOW
            && (self.boundary_us..self.until_us).contains(&self.example.2)
            && self
                .earlier_request()
                .is_none_or(|prior| prior.is_valid() && (self.from_us..self.boundary_us).contains(&prior.ended_us))
            && self.earlier_runs >= CLICKHOUSE_REGRESSION_MIN_RUNS
            && self.recent_runs >= CLICKHOUSE_REGRESSION_MIN_RUNS
            && {
                let earlier = self.earlier_ms as f64 / self.earlier_runs as f64;
                let recent = self.recent_ms as f64 / self.recent_runs as f64;
                recent >= (earlier * CLICKHOUSE_REGRESSION_FACTOR).max(earlier + CLICKHOUSE_REGRESSION_DELTA_MS as f64)
            }
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{ClickHouseIncident, ClickHouseObservation};
    use culprit_check_kit::named_parts::named_by;
    use culprit_protocol::derived_diagnosis::responsibility::{Named, StatementPart};

    /// A slower statement that ran 5 times a minute before and since, in two windows of so many minutes.
    fn slower(minutes: i64, more_ms: u64) -> ClickHouseDistributedRegression {
        let (until_us, window_us) = (1_799_880_000_000_000, minutes * 60_000_000);
        let runs = 5 * minutes as u64;
        ClickHouseDistributedRegression {
            node: "node".into(),
            database: "demo".into(),
            family: "42".into(),
            from_us: until_us - 2 * window_us,
            boundary_us: until_us - window_us,
            until_us,
            earlier_runs: runs,
            recent_runs: runs,
            earlier_ms: runs * 1_000,
            recent_ms: runs * (1_000 + more_ms),
            earlier_rows: runs * 500,
            recent_rows: runs * 500,
            example: ("slow".into(), until_us - 10_000_000, until_us - 5_000_000),
            earlier_example: None,
        }
    }

    #[test]
    fn a_shorter_comparison_is_valid_and_needs_as_much_more_time_as_the_usual_one() {
        let [usual, short] = [15, 1].map(|minutes| slower(minutes, 2_000));
        assert!(usual.is_valid() && short.is_valid());
        assert!(!slower(16, 2_000).is_valid(), "no read looks back that far");
        let uneven = ClickHouseDistributedRegression { from_us: short.from_us - 1, ..slower(1, 2_000) };
        assert!(!uneven.is_valid(), "the two windows have to be equal");
        // Each run needs two seconds more in both. That is 150 seconds in a quarter of an hour, and 10 in one minute.
        let lasts = |row: &ClickHouseDistributedRegression| row.more_time().lasts.unwrap().as_secs();
        assert_eq!((lasts(&usual), lasts(&short)), (600, 40));
        let words = ClickHouseObservation::DistributedRegression(short).summary();
        assert!(words.contains(&culprit_model::format::duration(60_000.0)), "{words}");
    }

    #[test]
    fn a_slower_query_did_the_work_itself_only_if_its_servers_read_that_many_rows_more() {
        let named = |more_rows: u64| {
            let row = slower(15, 2_000);
            let recent_rows = row.recent_rows * more_rows;
            let row =
                ClickHouseObservation::DistributedRegression(ClickHouseDistributedRegression { recent_rows, ..row });
            named_by(ClickHouseIncident::DistributedQueryRegression.declared().names, &row)
        };
        // Each run takes three times as long.
        assert_eq!(named(3), [Named::Statement(StatementPart::DidTheWork)]);
        assert_eq!(named(1), [], "one of the servers can have been slow");
    }
}
