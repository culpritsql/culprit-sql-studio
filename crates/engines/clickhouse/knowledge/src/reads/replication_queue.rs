//! What a replica still has to do and has already tried.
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

pub struct ReplicationQueue;

impl SystemRead for ReplicationQueue {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.replication_queue",
            words: Some(catalog_key!("provider.clickhouse.source.replication_queue")),
            delivers: &[],
            right: "SHOW TABLES + SELECT ON system.replication_queue",
            sql: &[include_str!("sql/replication_queue.sql")],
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
    type Sent = ClickHouseReplicationTask;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","table":"events","replica_name":"replica-1","node_name":"queue-0000000001",
            "type":"GET_PART","source_replica":"replica-2","num_tries":3,"num_postponed":2,"created_seconds":1767320000,"attempted_seconds":1767323000,
            "has_exception":1,"postpone_reason":"retry-backoff"},
        {"node":"node","database":"demo","table":"events","replica_name":"replica-1","node_name":"queue-0000000002",
            "type":"MERGE_PARTS","source_replica":null,"num_tries":0,"num_postponed":1,"created_seconds":1767320000,"attempted_seconds":0,
            "has_exception":0,"postpone_reason":null}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "node_name": "queue-0000000001", "type": "GET_PART", "num_tries": 3 })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseReplicationTask {
    pub node: String,
    pub database: String,
    pub table: String,
    pub replica_name: String,
    pub node_name: String,
    #[serde(rename = "type")]
    pub task_type: String,
    /// The replica that the task comes from. It can be this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub source_replica: Option<String>,
    pub num_tries: u64,
    pub num_postponed: u64,
    pub created_seconds: u64,
    pub attempted_seconds: u64,
    pub has_exception: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub postpone_reason: Option<ClickHousePostponement>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub enum ClickHousePostponement {
    RetryBackoff,
    ConflictingPart,
    MergesPaused,
    Dependency,
    Other,
}

impl SystemRow for ClickHouseReplicationTask {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::AtTheCapture;
    const SHOWN: &'static [&'static str] = &["table"];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-replicationtask-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("table", &self.table)
            .qualified("replica_name", &self.replica_name)
            .qualified("node_name", &self.node_name)
    }

    fn is_valid(&self) -> bool {
        self.has_exception <= 1 && valid_key(&self.task_type)
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        self.task_type = culprit_model::REDACTED_PLACEHOLDER.into();
        hide_secrets([&mut self.replica_name, &mut self.node_name].into_iter().chain(&mut self.source_replica));
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::declaration::is_valid;
    use crate::reads::tests::example;
    use crate::test_capture::task_of;

    #[test]
    fn a_task_says_what_it_does_and_whether_it_failed() {
        let [failed, _] = example::<ReplicationQueue>().try_into().unwrap();
        assert!(is_valid(&failed));
        assert!(!is_valid(&ClickHouseReplicationTask { task_type: String::new(), ..failed.clone() }));
        assert!(!is_valid(&ClickHouseReplicationTask { has_exception: 2, ..failed }));
    }

    #[test]
    fn a_task_names_the_replica_that_it_comes_from_if_it_has_one() {
        // As a reader gets it: whatever isn't a name is hidden.
        let said = |source| {
            let mut message = task_of(100, source).summary_message();
            culprit_model::redact::redact_message_values(&mut message, &|_| "hidden".to_owned());
            message.render()
        };
        assert!(said(Some("r2")).ends_with("The task comes from replica r2."), "{}", said(Some("r2")));
        for none in [None, Some("")] {
            assert!(said(none).starts_with("Node node recorded this condition for"), "{}", said(none));
        }
    }
}
