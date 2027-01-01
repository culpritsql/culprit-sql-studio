//! The room on each local disk.
use super::{
    DeclaredRead, Reach, RecipeKind,
    declaration::{
        MEASURED, ReadBy, Recipe, RowTime, Servers, Statement, SystemRead, SystemRow, Turn, nothing_else, whole_time,
    },
};
use crate::ClickhouseCheck;
use culprit_model::{NativeIdentity, Source, catalog_key, hide_secrets, redact::HiddenValues};
use culprit_protocol::declared_reads::{CheckedRow, CheckedRows, Texts};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct DiskSpace;

impl SystemRead for DiskSpace {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.disks",
            words: Some(catalog_key!("provider.clickhouse.source.disk_space")),
            delivers: &[],
            right: "SELECT ON system.disks",
            sql: &[include_str!("sql/disk_space.sql")],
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
    type Sent = ClickHouseDiskSpace;
    const READ_BY: ReadBy =
        ReadBy::TheRowItself(&[ClickhouseCheck::DiskSpace.name()], CheckedRows::of::<ClickHouseDiskSpace>());
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","observed_us":1767323040000000,"disk":"default","available_bytes":1000,
            "total_bytes":4000},
        {"node":"node","database":"demo","observed_us":1767323040000000,"disk":"fast","available_bytes":0,"total_bytes":10}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "disk": "default", "available_bytes": 1000, "total_bytes": 4000 })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseDiskSpace {
    pub node: String,
    pub database: String,
    pub observed_us: i64,
    pub disk: String,
    pub available_bytes: u64,
    pub total_bytes: u64,
}

impl CheckedRow for ClickHouseDiskSpace {
    const SOURCE: &'static Source = &DiskSpace::READ.source;

    /// Two servers behind one address each have a disk of the same name.
    fn subject_key(&self) -> String {
        format!("{}:{}", self.node, self.disk)
    }
}

impl SystemRow for ClickHouseDiskSpace {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::Within(|row| row.observed_us);
    const SHOWN: &'static [&'static str] = &[];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-disk-space-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("disk", &self.disk)
            .qualified("at", self.observed_us.to_string())
    }

    fn is_valid(&self) -> bool {
        self.observed_us > 0 && self.total_bytes > 0 && self.available_bytes <= self.total_bytes
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        hide_secrets([&mut self.disk]);
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::declaration::is_valid;
    use crate::reads::tests::example;

    #[test]
    fn a_full_disk_is_possible_and_one_with_more_room_than_it_has_is_not() {
        let [_, full] = example::<DiskSpace>().try_into().unwrap();
        assert!(is_valid(&full));
        assert!(!is_valid(&ClickHouseDiskSpace { available_bytes: 11, ..full.clone() }));
        assert!(!is_valid(&ClickHouseDiskSpace { total_bytes: 0, ..full }));
    }
}
