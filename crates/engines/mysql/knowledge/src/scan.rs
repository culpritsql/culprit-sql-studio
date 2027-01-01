//! Settled native input to a MySQL or MariaDB scan. The host binds the original to its saved envelope.
use culprit_model::catalog::IndexUsageScope;
use culprit_model::{
    DatabaseLocation, PostureSnapshot, Result, SnapshotBase, StateSourceCoverage,
    native_counters::NativeCounterSet,
    resources::{FileScope, OperationalCounter, OperationalCounterKind, Replica, SequenceCapacity},
    t,
};
use culprit_protocol::{CollectionBudget, CollectionTarget, ObservationReadContext};
use std::collections::BTreeSet;

pub(crate) mod counted;
pub mod pressure;
mod replica;
pub mod signals;
pub mod statement_outcomes;
pub use replica::error_label;
pub(crate) use replica::project_channel;

use crate::{
    galera::ClusterHealth, jobs::EventAcquisition, native_failures::error_log::MysqlErrorLogSnapshot,
    reads::FrozenRows, session_memory::SessionMemorySnapshot,
};

#[derive(Default)]
pub struct ScanOperations {
    pub redo_waits: Option<OperationalCounter>,
    pub allocators: Vec<SequenceCapacity>,
    pub cluster: Option<ClusterHealth>,
}

pub const REDO_WAIT_COUNT: &str = "Innodb_log_waits";

/// Preserve both the server scope and the stable subject used in finding identity.
pub fn redo_waits(count: f64, started_at: Option<String>) -> OperationalCounter {
    OperationalCounter {
        kind: OperationalCounterKind::RedoLogWaits,
        subject: "InnoDB redo buffer (whole server)".into(),
        scope: FileScope::Server,
        count,
        since: started_at,
        last_event_at: None,
        before: None,
    }
}

/// The scan observes channels with a client clock and carries no instance or reset proof.
pub struct ChannelRead {
    pub context: ObservationReadContext,
    pub source: StateSourceCoverage,
    pub channels: Vec<NativeCounterSet>,
}

impl ChannelRead {
    pub fn is_valid(&self) -> bool {
        matches!(self.context, ObservationReadContext::Collector { .. })
            && self.context.is_valid()
            && recorded_sets(&self.source, crate::replication_trends::CHANNEL_SOURCE, &self.channels)
    }

    pub fn replicas(&self) -> Vec<Replica> {
        self.channels.iter().filter_map(replica::project_channel).collect()
    }
}

/// The selected global status variables are a partial roster, even when the SHOW read completed.
pub struct ConnectionStatusRead {
    pub target: CollectionTarget,
    pub context: ObservationReadContext,
    pub source: StateSourceCoverage,
    pub counters: Vec<NativeCounterSet>,
}

impl ConnectionStatusRead {
    pub fn is_valid(&self) -> bool {
        self.target.is_valid()
            && self.target.database().is_some_and(|db| db.engine == crate::ID)
            && matches!(self.context, ObservationReadContext::Collector { .. })
            && self.context.is_valid()
            && !self.source.complete_scope
            && recorded_sets(&self.source, crate::operations::GLOBAL_STATUS, &self.counters)
    }
}

fn recorded_sets(source: &StateSourceCoverage, native: &str, points: &[NativeCounterSet]) -> bool {
    if source.source != native
        || !source.is_valid()
        || source.records > CollectionBudget::upper_limits().max_snapshot_rows
        || points.len() != source.records as usize
    {
        return false;
    }
    let mut keys = BTreeSet::new();
    points.iter().all(|point| {
        point.is_valid()
            && point.scope == culprit_model::MeasurementScope::Server
            && point.counters.iter().all(|counter| counter.native_object == native)
            && keys.insert(&point.identity.id)
    })
}

#[derive(Default)]
pub struct ScanOriginals {
    pub wait_categories: std::collections::BTreeMap<usize, String>,
    pub statement_work: statement_outcomes::StatementOutcomeRead,
    pub operations: ScanOperations,
    pub channels: Option<ChannelRead>,
    pub connections: Option<ConnectionStatusRead>,
    pub posture: PostureSnapshot,
    pub events: Option<EventAcquisition>,
    pub error_log: Option<MysqlErrorLogSnapshot>,
    pub session_memory: Option<SessionMemorySnapshot>,
    /// The rows that a check looks at as they are, in the order of the table.
    pub checked: Vec<FrozenRows>,
}

pub struct MysqlAcquisition {
    base: SnapshotBase,
    originals: ScanOriginals,
    shutdown: culprit_protocol::SourceShutdown,
}

impl MysqlAcquisition {
    /// Index counters describe the connected member, even when other members serve reads.
    pub const INDEX_USAGE_SCOPE: IndexUsageScope = IndexUsageScope::ConnectedMember;

    pub fn new(
        base: SnapshotBase,
        originals: ScanOriginals,
        shutdown: culprit_protocol::SourceShutdown,
    ) -> Result<Self> {
        let fields = base.fields();
        let identity = fields.identity.as_ref().ok_or_else(crate::invalid)?;
        if fields.server.engine != crate::ID
            || !matches!(&identity.location, DatabaseLocation::Server { .. } | DatabaseLocation::Socket { .. })
            || fields
                .scan_request
                .as_ref()
                .is_some_and(|request| request.population == culprit_model::resources::PopulationIntent::Explicit)
            || originals.statement_work.context().is_some_and(|context| context.target.database() != Some(identity))
            || !culprit_model::waits::WaitStat::labels_match(&fields.waits, &originals.wait_categories)
            || fields.pressure.is_none() && (originals.channels.is_some() || originals.connections.is_some())
            || originals.channels.as_ref().is_some_and(|read| !read.is_valid())
            || originals
                .connections
                .as_ref()
                .is_some_and(|read| !read.is_valid() || read.target.database() != Some(identity))
            || originals
                .events
                .as_ref()
                .is_some_and(|read| !read.is_valid() || read.context.target.database() != Some(identity))
            || originals.error_log.as_ref().is_some_and(|read| !read.is_valid())
            || originals.session_memory.as_ref().is_some_and(|read| !read.is_valid())
        {
            return Err(crate::invalid());
        }
        Ok(Self { base, originals, shutdown })
    }

    pub fn base(&self) -> &SnapshotBase {
        &self.base
    }

    pub fn into_parts(self) -> (SnapshotBase, ScanOriginals, culprit_protocol::SourceShutdown) {
        (self.base, self.originals, self.shutdown)
    }
}

/// The server's `message` on failing to read replica status, and the privilege that reading it needs on this product
/// and version.
pub fn needs_replica_privilege(message: &str, mariadb: bool, version: &str) -> String {
    let permission = if mariadb && culprit_model::version_at_least(version, [10, 5, 9]) {
        "REPLICA MONITOR"
    } else if mariadb && culprit_model::version_at_least(version, [10, 5, 2]) {
        "REPLICATION SLAVE ADMIN"
    } else {
        "REPLICATION CLIENT"
    };
    [message.to_string(), t!("provider.mysql.replica.needs_privilege", privilege = permission)].join(" ")
}
