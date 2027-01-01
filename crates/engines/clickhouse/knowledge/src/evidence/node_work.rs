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

/// All runs of one statement by one user. What a run did before these minutes doesn't count.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseNodeStatement {
    pub node: String,
    /// The one that it used. If it used several, the one that its session had chosen.
    pub database: String,
    pub family: String,
    /// Who sent the newest run.
    pub client: ActivityClient,
    pub from_us: i64,
    pub until_us: i64,
    pub runs: u64,
    pub work: ClickHouseNodeWork,
    /// What all statements of the same read did, also those that it doesn't show.
    pub of_all: ClickHouseNodeWork,
    pub sample: DefinitionPayload,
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

impl ClickHouseNodeStatement {
    pub(super) fn is_valid(&self) -> bool {
        self.family.parse::<u64>().is_ok()
            && self.client.is_valid()
            && self.sample.is_valid()
            && self.from_us > 0
            && self.until_us >= self.from_us
            && self.runs > 0
            && [NodeWorkKind::Threads, NodeWorkKind::NewParts]
                .iter()
                .all(|kind| kind.of(&self.work) <= kind.of(&self.of_all))
    }

    /// Its last run ended, or still ran, in the minutes before the capture or while it was taken.
    pub(crate) fn fits_capture(&self, observed_from: &str, observed_until: &str) -> bool {
        let at = |clock| culprit_model::parse_utc_instant(clock).ok();
        let (Some(from), Some(until)) = (at(observed_from), at(observed_until)) else { return false };
        let since = from - TimeDelta::minutes(i64::from(NODE_WORK_MINUTES));
        (since.timestamp_micros()..=until.timestamp_micros()).contains(&self.until_us)
    }

    pub(super) fn identity(&self, name: &str) -> NativeIdentity {
        let identity = NativeIdentity::new(name)
            .qualified("node", &self.node)
            .qualified("database", &self.database)
            .qualified("family", &self.family)
            .qualified("until", self.until_us.to_string());
        match &self.client.user {
            Some(user) => identity.qualified("user", &**user),
            None => identity,
        }
    }

    pub(super) fn redact_statement(&mut self) {
        self.sample.redact_for_grammar(culprit_clickhouse_portable::PROFILE.grammar);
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
            Self::NodeStatement(row) | Self::RunningStatement(row) => Some(row),
            _ => None,
        }
    }
}
