//! The inserts that the server collected before it wrote them.
use super::{
    Reach, RecipeKind,
    declaration::{
        HEALTH, MEASURED, ReadBy, Recipe, RowTime, Servers, Statement, SystemRead, SystemRow, Turn, nothing_else,
        whole_time,
    },
};
use culprit_model::{
    NativeIdentity, catalog_key, hide_secrets, ids::valid_evidence_key as valid_key, redact::HiddenValues,
};
use culprit_protocol::declared_reads::Texts;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct AsyncInserts;

impl SystemRead for AsyncInserts {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.asynchronous_insert_log",
            words: Some(catalog_key!("provider.clickhouse.source.async_inserts")),
            delivers: &[],
            right: "SELECT ON system.asynchronous_insert_log",
            sql: &[include_str!("sql/async_inserts.sql")],
            max_rows: 128,
            reach: Reach::log(2_000_000),
        },
        version: 1,
        asked_for: &[RecipeKind::Operational],
        servers: Servers::Every,
        approval: MEASURED,
        turn: Turn::InOrder,
        asks: whole_time,
        binds: nothing_else,
    };
    type Sent = ClickHouseAsyncInsert;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","table":"events","query_id":"insert-1","flush_query_id":"flush-1",
            "status":"FlushError","queued_us":1767322900000000,"flushed_us":1767322901000000,"bytes":42},
        {"node":"node","database":"demo","table":"events","query_id":"insert-2","flush_query_id":null,
            "status":"ParsingError","queued_us":1767322900000000,"flushed_us":null,"bytes":8}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "flush_query_id": "flush-1", "status": "FlushError", "bytes": 42 })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseAsyncInsert {
    pub node: String,
    pub database: String,
    pub table: String,
    pub query_id: String,
    pub flush_query_id: Option<String>,
    pub status: String,
    pub queued_us: i64,
    pub flushed_us: Option<i64>,
    pub bytes: u64,
}

impl SystemRow for ClickHouseAsyncInsert {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::AtTheCapture;
    const SHOWN: &'static [&'static str] = &["table"];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> =
        |row| std::iter::once(&mut row.query_id).chain(row.flush_query_id.as_mut()).collect();

    fn identity(&self) -> NativeIdentity {
        let queued = NativeIdentity::new("clickhouse-asyncinsert-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("table", &self.table)
            .qualified("query_id", &self.query_id)
            .qualified("queued_us", self.queued_us.to_string());
        match &self.flush_query_id {
            Some(id) => queued.qualified("flush_query_id", id),
            None => queued,
        }
    }

    fn is_valid(&self) -> bool {
        valid_key(&self.status) && self.queued_us > 0
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        hide_secrets([&mut self.status]);
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

#[cfg(test)]
mod tests {
    use crate::evidence::{ClickHouseIncident, ClickHouseObservation, tests::async_insert};

    #[test]
    fn shared_async_outcomes_keep_the_state_that_the_server_reports() {
        for (status, failed) in [("Ok", false), ("ParsingError", true), ("FlushError", true), ("NewStatus", false)] {
            let mut point = async_insert(status, "orders");
            let incident = failed.then_some(ClickHouseIncident::AsyncInsertFailure);
            assert_eq!(point.incident(), incident);
            point.redact_for_sharing(&mut Default::default()).unwrap();
            assert_eq!(point.incident(), incident);
            let ClickHouseObservation::AsyncInsert(row) = &point else { unreachable!() };
            assert_eq!(row.status, status);
            assert_eq!(row.bytes, 42);
            let shared = point.clone();
            point.redact_for_sharing(&mut Default::default()).unwrap();
            assert_eq!(point, shared);
        }
    }
}
