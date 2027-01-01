//! The statements that had the threads of a node, or made its new parts, in the minutes before a look at it. The log has
//! the runs that ended, and the list of processes those that still ran.
use super::*;
use culprit_model::message;

/// A trouble of a node is one of its last five minutes.
pub(crate) const NODE_WORK_MINUTES: u32 = 5;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseNodeWork {
    /// How long each of its threads was there, added up.
    pub threads_ms: u64,
    pub new_parts: u64,
}

/// What a trouble of the node names its statements for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeWorkKind {
    Threads,
    NewParts,
}

impl NodeWorkKind {
    pub(crate) fn of(self, work: &ClickHouseNodeWork) -> u64 {
        match self {
            Self::Threads => work.threads_ms,
            Self::NewParts => work.new_parts,
        }
    }

    /// What a statement had of all that there was.
    pub(crate) fn message(self, family: &str, share: f64) -> culprit_model::i18n::Message {
        let share = culprit_model::i18n::MessageValue::Percent(share);
        match self {
            Self::Threads => message!("provider.clickhouse.context_threads", family = family, share = share),
            Self::NewParts => message!("provider.clickhouse.context_new_parts", family = family, share = share),
        }
    }
}

impl ClickHouseObservation {
    /// `None` if this row shows no trouble that a statement is named for.
    pub(crate) fn asks_for_work(&self) -> Option<NodeWorkKind> {
        match self.incident()? {
            ClickHouseIncident::GlobalWorkerQueueDelay => Some(NodeWorkKind::Threads),
            ClickHouseIncident::GrowingMergeQueue => Some(NodeWorkKind::NewParts),
            _ => None,
        }
    }

    pub(crate) fn node_statement(&self) -> Option<&ClickHouseNodeStatement> {
        match self {
            Self::NodeStatement(row) | Self::RunningStatement(ClickHouseRunningStatement(row)) => Some(row),
            _ => None,
        }
    }
}
