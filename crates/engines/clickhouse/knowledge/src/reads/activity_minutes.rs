//! How much ran on the server, by the minute.
use super::{
    Reach, RecipeKind,
    declaration::{
        MEASURED, ReadBy, Recipe, RowTime, Servers, Statement, SystemRead, SystemRow, Turn, nothing_else, whole_time,
    },
};
use crate::{ClickhouseCheck, evidence::closed_minute};
use culprit_check_kit::SharedCheck;
use culprit_model::{NativeIdentity, catalog_key, hide_secrets, redact::HiddenValues};
use culprit_protocol::{declared_reads::Texts, saved_scan::RowUse};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct ActivityMinutes;

impl SystemRead for ActivityMinutes {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.metric_log",
            words: Some(catalog_key!("provider.clickhouse.source.activity_minutes")),
            delivers: &[],
            right: "SELECT ON system.metric_log",
            sql: &[include_str!("sql/activity_minutes.sql")],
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
    type Sent = ClickHouseActivityMinute;
    const READ_BY: ReadBy =
        ReadBy::Rows(RowUse::Judged(&[ClickhouseCheck::ClickhouseHealth.name(), SharedCheck::SlowStorage.name()]));
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","minute":1767322980,"running_queries":4,"merges":2,"mutations":1,
            "replica_fetches":0,"disk_reads":100,"disk_read_us":250000,"disk_read_bytes":1048576},
        {"node":"node","database":"demo","minute":1767322920,"running_queries":0,"merges":0,"mutations":0,
            "replica_fetches":0,"disk_reads":0,"disk_read_us":0,"disk_read_bytes":0}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "minute": 1767322980, "running_queries": 4, "disk_read_bytes": 1048576 })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseActivityMinute {
    pub node: String,
    pub database: String,
    pub minute: i64,
    pub running_queries: u64,
    pub merges: u64,
    pub mutations: u64,
    pub replica_fetches: u64,
    /// Reads that waited for a local disk, because the page cache of the operating system didn't have the data.
    pub disk_reads: u64,
    pub disk_read_us: u64,
    pub disk_read_bytes: u64,
}

impl SystemRow for ClickHouseActivityMinute {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::Minute(|row| row.minute);
    const SHOWN: &'static [&'static str] = &[];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-activity-minutes-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("minute", self.minute.to_string())
    }

    fn is_valid(&self) -> bool {
        closed_minute(self.minute)
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::declaration::is_valid;
    use crate::reads::tests::example;

    #[test]
    fn a_quiet_minute_counts_and_an_open_one_does_not() {
        let [_, quiet] = example::<ActivityMinutes>().try_into().unwrap();
        assert!(is_valid(&quiet));
        assert!(!is_valid(&ClickHouseActivityMinute { minute: quiet.minute + 59, ..quiet }));
    }
}
