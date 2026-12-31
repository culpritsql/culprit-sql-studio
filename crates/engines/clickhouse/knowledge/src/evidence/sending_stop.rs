//! Who stopped a distributed table from sending its rows. The queue says that it's stopped, and only the log of queries has
//! the statement.
use super::*;

/// The newest statement about the sending of one table, if it stopped it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseSendingStop {
    pub node: String,
    /// The one of the table.
    pub database: String,
    pub table: String,
    /// The client chooses it. Absent if it's nothing that a report can show.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub query_id: Option<String>,
    pub started_us: i64,
    pub ended_us: i64,
    pub family: String,
    pub client: ActivityClient,
    pub sample: DefinitionPayload,
}

impl ClickHouseSendingStop {
    pub(super) fn is_valid(&self) -> bool {
        self.identity().is_valid()
            && valid_key(&self.table)
            && self.query_id.as_deref().is_none_or(valid_key)
            && self.started_us > 0
            && self.ended_us >= self.started_us
            && DateTime::<Utc>::from_timestamp_micros(self.ended_us).is_some()
            && self.family.parse::<u64>().is_ok()
            && self.client.is_valid()
            && self.sample.is_valid()
    }

    pub(super) fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-sending-stop-v1")
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("table", &self.table)
            .qualified("start", self.started_us.to_string())
            .qualified("end", self.ended_us.to_string())
    }

    pub(super) fn redact_statement(&mut self) {
        self.sample.redact_for_grammar(culprit_clickhouse_portable::PROFILE.grammar);
    }
}

impl ClickHouseObservation {
    /// The table whose rows somebody keeps from going out.
    pub(crate) fn stopped_table(&self) -> Option<&str> {
        match self {
            Self::DistributedQueue(row) if self.incident() == Some(ClickHouseIncident::DistributedSendBlocked) => {
                Some(&row.table)
            }
            _ => None,
        }
    }
}
