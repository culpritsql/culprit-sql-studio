//! What this server did for queries that another one coordinates.
use super::{
    Reach, RecipeKind,
    declaration::{
        HEALTH, MEASURED, ReadBy, Recipe, RowTime, Servers, Statement, SystemRead, SystemRow, Turn, nothing_else,
        whole_time,
    },
};
use crate::evidence::ClickHouseRequestIdentity;
use culprit_model::{
    NativeIdentity, catalog_key, hide_secrets, ids::valid_evidence_key as valid_key, redact::HiddenValues,
};
use culprit_protocol::declared_reads::Texts;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct WorkerExecutions;

impl SystemRead for WorkerExecutions {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.query_log.workers",
            words: Some(catalog_key!("provider.clickhouse.source.worker_executions")),
            delivers: &[],
            right: "SELECT ON system.query_log",
            sql: &[include_str!("sql/worker_executions.sql")],
            max_rows: 128,
            reach: Reach::log(40_000_000),
        },
        version: 1,
        asked_for: &[RecipeKind::Operational],
        servers: Servers::Every,
        approval: MEASURED,
        turn: Turn::InOrder,
        asks: whole_time,
        binds: nothing_else,
    };
    type Sent = ClickHouseWorkerExecution;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","query_id":"part-1","initial_query_id":"query-1",
            "initial_started_us":1767322900000000,"started_us":1767322900001000,"ended_us":1767322900009000,
            "query_duration_ms":8,"read_rows":10,"read_bytes":80,"memory_usage":1024,"exception_code":0},
        {"node":"node","database":"demo","query_id":"part-2","initial_query_id":"query-1",
            "initial_started_us":1767322900000000,"started_us":1767322900002000,"ended_us":1767322900002000,
            "query_duration_ms":0,"read_rows":0,"read_bytes":0,"memory_usage":0,"exception_code":210}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "query_id": "part-1", "initial_query_id": "query-1", "read_bytes": 80 })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseWorkerExecution {
    pub node: String,
    pub database: String,
    pub query_id: String,
    pub initial_query_id: String,
    pub initial_started_us: i64,
    pub started_us: i64,
    pub ended_us: i64,
    pub query_duration_ms: u64,
    pub read_rows: u64,
    pub read_bytes: u64,
    pub memory_usage: u64,
    pub exception_code: u32,
}

impl ClickHouseWorkerExecution {
    pub fn belongs_to(&self, request: &ClickHouseRequestIdentity) -> bool {
        self.database == request.database
            && self.initial_query_id == request.query_id
            && self.initial_started_us == request.started_us
    }
}

impl SystemRow for ClickHouseWorkerExecution {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::AtTheCapture;
    const SHOWN: &'static [&'static str] = &[];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |row| vec![&mut row.query_id, &mut row.initial_query_id];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-worker-execution-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("query_id", &self.query_id)
            .qualified("started_us", self.started_us.to_string())
            .qualified("ended_us", self.ended_us.to_string())
    }

    fn is_valid(&self) -> bool {
        valid_key(&self.initial_query_id)
            && self.initial_started_us > 0
            && self.started_us > 0
            && self.ended_us >= self.started_us
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::declaration::is_valid;
    use crate::reads::tests::{example, request};

    #[test]
    fn a_part_of_the_work_names_the_query_that_it_belongs_to() {
        let [part, _] = example::<WorkerExecutions>().try_into().unwrap();
        assert!(is_valid(&part));
        assert!(!is_valid(&ClickHouseWorkerExecution { initial_query_id: String::new(), ..part.clone() }));
        assert!(!is_valid(&ClickHouseWorkerExecution { ended_us: part.started_us - 1, ..part }));
    }

    #[test]
    fn work_belongs_to_the_one_execution_that_started_it() {
        let [part, _] = example::<WorkerExecutions>().try_into().unwrap();
        let request = request();
        assert!(part.belongs_to(&request));
        let others = [
            ClickHouseRequestIdentity { database: "other".into(), ..request.clone() },
            ClickHouseRequestIdentity { query_id: "query-2".into(), ..request.clone() },
            ClickHouseRequestIdentity { started_us: request.started_us - 1, ..request },
        ];
        for other in others {
            assert!(!part.belongs_to(&other), "{other:?}");
        }
    }
}
