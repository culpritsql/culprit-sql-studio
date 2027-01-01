//! How far behind each replica is, and whether it takes writes.
use super::{
    Reach, RecipeKind,
    declaration::{
        HEALTH, MEASURED, ReadBy, Recipe, RowTime, Servers, Statement, SystemRead, SystemRow, Turn, nothing_else,
        whole_time,
    },
};
use culprit_model::{NativeIdentity, catalog_key, hide_secrets, redact::HiddenValues};
use culprit_protocol::declared_reads::Texts;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub struct Replicas;

impl SystemRead for Replicas {
    const RECIPE: Recipe = Recipe {
        statement: Statement {
            source: "system.replicas",
            words: Some(catalog_key!("provider.clickhouse.source.replicas")),
            delivers: &[],
            right: "SHOW TABLES + SELECT ON system.replicas",
            sql: &[include_str!("sql/replicas.sql")],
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
    type Sent = ClickHouseReplica;
    const READ_BY: ReadBy = HEALTH;
    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = r#"[
        {"node":"node","database":"demo","table":"events","replica_name":"replica-1","is_readonly":1,
            "is_session_expired":0,"queue_size":4,"oldest_seconds":1767322000,"absolute_delay":900,
            "read_seconds":1767323041,"toUnixTimestamp(readonly_start_time)":1767322000},
        {"node":"node","database":"demo","table":"orders","replica_name":"replica-1","is_readonly":0,
            "is_session_expired":0,"queue_size":0,"oldest_seconds":0,"absolute_delay":0,"read_seconds":1767323041,
            "toUnixTimestamp(readonly_start_time)":null}
    ]"#;
    #[cfg(test)]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "replica_name": "replica-1", "queue_size": 4, "absolute_delay": 900 })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseReplica {
    pub node: String,
    pub database: String,
    pub table: String,
    pub replica_name: String,
    pub is_readonly: u8,
    pub is_session_expired: u8,
    pub queue_size: u64,
    pub oldest_seconds: u64,
    pub absolute_delay: u64,
    /// The clock of the server when it answered.
    pub read_seconds: u64,
    /// Since when it takes no writes. `None` if it does, or if the server is too old to say: the column is in 24.10 and in
    /// the later releases of 24.6 to 24.9. The read asks for it by a pattern, so without it the row has one value less.
    #[serde(default, alias = "toUnixTimestamp(readonly_start_time)", skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub readonly_start_seconds: Option<u64>,
}

impl SystemRow for ClickHouseReplica {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::AtTheCapture;
    const SHOWN: &'static [&'static str] = &["table"];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-replica-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("table", &self.table)
            .qualified("replica_name", &self.replica_name)
    }

    fn is_valid(&self) -> bool {
        self.is_readonly <= 1 && self.is_session_expired <= 1
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        hide_secrets([&mut self.replica_name]);
        hide_secrets([&mut self.node, &mut self.database]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evidence::{ClickHouseIncident, ClickHouseObservation},
        reads::tests::replica,
    };

    #[test]
    fn a_replica_queue_needs_native_delay_or_a_positive_fault_to_raise_an_incident() {
        let mut replica = ClickHouseReplica {
            node: "n".into(),
            database: "d".into(),
            table: "events".into(),
            replica_name: "r".into(),
            is_readonly: 0,
            is_session_expired: 0,
            queue_size: 10,
            oldest_seconds: 0,
            absolute_delay: 0,
            read_seconds: 0,
            readonly_start_seconds: None,
        };
        let classify = |row: &ClickHouseReplica| ClickHouseObservation::Replica(row.clone()).incident();
        assert_eq!(classify(&replica), None);
        replica.absolute_delay = 300;
        assert_eq!(classify(&replica), Some(ClickHouseIncident::ReplicaDelay));
        replica.queue_size = 0;
        assert_eq!(classify(&replica), None);
        replica.is_readonly = 1;
        assert_eq!(classify(&replica), Some(ClickHouseIncident::ReplicaReadOnly));
        replica.is_session_expired = 1;
        assert_eq!(classify(&replica), Some(ClickHouseIncident::ReplicaSessionExpired));
    }

    #[test]
    fn a_replica_that_takes_no_writes_has_that_trouble_also_when_it_is_behind() {
        let of = |is_readonly, is_session_expired| {
            let row = ClickHouseReplica {
                node: "n".into(),
                database: "d".into(),
                table: "events".into(),
                replica_name: "r".into(),
                is_readonly,
                is_session_expired,
                queue_size: 10,
                oldest_seconds: 0,
                absolute_delay: 900,
                read_seconds: 0,
                readonly_start_seconds: None,
            };
            ClickHouseObservation::Replica(row).incident().unwrap()
        };
        assert_eq!(of(0, 0), ClickHouseIncident::ReplicaDelay);
        assert_eq!(of(1, 0), ClickHouseIncident::ReplicaReadOnly);
        assert_eq!([of(0, 1), of(1, 1)], [ClickHouseIncident::ReplicaSessionExpired; 2]);
    }

    /// After a restart of Keeper each replica is read-only for a moment.
    #[test]
    fn a_replica_that_takes_no_writes_opens_an_incident_after_five_minutes() {
        let opens = |lasts: Option<u64>, is_session_expired, (queue_size, absolute_delay)| {
            let point = ClickHouseObservation::Replica(ClickHouseReplica {
                node: "n".into(),
                database: "d".into(),
                table: "events".into(),
                replica_name: "r".into(),
                is_readonly: 1,
                is_session_expired,
                queue_size,
                oldest_seconds: 0,
                absolute_delay,
                read_seconds: 10_000,
                readonly_start_seconds: lasts.map(|lasts| 10_000 - lasts),
            });
            point.incident().unwrap().declared().limit.is_reached_by(&point.incident_extent())
        };
        for is_session_expired in [0, 1] {
            assert!(!opens(Some(299), is_session_expired, (4, 900)));
            assert!(opens(Some(300), is_session_expired, (0, 0)));
            // An older server doesn't say for how long.
            assert!(!opens(None, is_session_expired, (0, 900)));
            assert!(!opens(None, is_session_expired, (4, 299)));
            assert!(opens(None, is_session_expired, (4, 300)));
        }
    }

    /// The server names a column that a pattern chose after the function that it applied.
    #[test]
    fn a_replica_says_since_when_it_takes_no_writes_if_its_server_knows() {
        let read = |time: serde_json::Value| {
            let mut row = serde_json::to_value(replica(0)).unwrap();
            row.as_object_mut().unwrap().extend(time.as_object().unwrap().clone());
            serde_json::from_value::<ClickHouseReplica>(row).unwrap()
        };
        let name = "toUnixTimestamp(readonly_start_time)";
        assert_eq!(read(serde_json::json!({ name: 1_700_000_000 })).readonly_start_seconds, Some(1_700_000_000));
        assert_eq!(read(serde_json::json!({ name: null })).readonly_start_seconds, None);
        assert_eq!(read(serde_json::json!({})).readonly_start_seconds, None, "an older server");
    }
}
