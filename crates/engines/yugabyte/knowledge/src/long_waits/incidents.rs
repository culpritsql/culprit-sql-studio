//! Which long waits open an incident: one for each node with slow storage, and one for the rows that somebody holds.
use super::{LONG_WAITS_SOURCE, LongWait, WaitedFor, YsqlStorageOperation};
use crate::diagnostic_incident::{YugabyteDiagnosticIncident, YugabyteIncidentFamily};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
};
use culprit_model::{UtcInstant, message};
use culprit_protocol::{
    NativeRecordIdentity,
    blocking::SampledWait,
    collector_fleet::BLOCKED_AFTER_MS,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::{Asks, First, Opener},
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use ts_rs::TS;

const OPENED_BY: &[Opener] =
    &[Opener::Read("yugabyte.operational", First::Sorted("shown IN ('TableRead','TableWrite','StorageFlush'),"))];
/// The same time as for a lock that a poll sees.
const LIMIT: IncidentLimit = IncidentLimit::Lasts(Duration::from_millis(BLOCKED_AFTER_MS as u64));

/// The storage of a node is slow, and requests wait for it. Their sessions can be on any node.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = culprit_yugabyte_portable::ID)]
pub struct SlowStorage {
    pub node: String,
}

/// Requests of this node's sessions wait for rows that another transaction holds, and no poll has seen who that is.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = culprit_yugabyte_portable::ID)]
pub struct HeldRows {
    pub node: String,
}

impl DeclaredCase for SlowStorage {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Server,
        opened_by: OPENED_BY,
        asks: Asks::Reads(&["yugabyte.node-work"]),
        limit: LIMIT,
        responsible: crate::who::STORAGE_WAIT,
        names: &[],
        // The disk is still slow after YSQL has started again.
        over: IncidentRecovery::Listed(AfterRestart::GoesOn),
        // Its rows say how long it was, and `OwnIncidents::extent` reads them.
        shown_by: |case| crate::statements::node_member(&case.node).map(|_| Extent::default()),
        words: CaseWords {
            title: |case| message!("incident.ysql.storage.title", node = &case.node),
            next_step: |_| message!("incident.ysql.storage.next"),
            verify: |_| message!("incident.ysql.storage.verify"),
        },
    };
}

impl DeclaredCase for HeldRows {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Database,
        opened_by: OPENED_BY,
        asks: Asks::OwnReport,
        limit: LIMIT,
        responsible: culprit_check_kit::who::LOCK_HOLDER,
        names: &[],
        over: IncidentRecovery::Listed(AfterRestart::Over),
        shown_by: |case| crate::statements::node_member(&case.node).map(|_| Extent::default()),
        words: CaseWords {
            title: |case| message!("incident.ysql.row.title", node = &case.node),
            next_step: |_| message!("incident.ysql.row.next"),
            verify: |_| message!("incident.ysql.row.verify"),
        },
    };
}

impl IncidentCase for SlowStorage {
    type Incident = YugabyteDiagnosticIncident;

    fn family(&self) -> YugabyteIncidentFamily {
        YugabyteIncidentFamily::Operational
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        identity.is_operational_from(LONG_WAITS_SOURCE)
    }

    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        None
    }

    /// Each request that waits for this storage has a row of its own.
    fn group_namespace(&self) -> Option<&'static str> {
        Some("ysql-slow-storage-v1")
    }
}

impl IncidentCase for HeldRows {
    type Incident = YugabyteDiagnosticIncident;

    fn family(&self) -> YugabyteIncidentFamily {
        YugabyteIncidentFamily::Operational
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        identity.is_operational_from(LONG_WAITS_SOURCE)
    }

    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        None
    }

    fn group_namespace(&self) -> Option<&'static str> {
        Some("ysql-held-rows-v1")
    }
}

impl LongWait {
    /// The trouble that it is a part of. A wait without a reason joins the slow storage that others show at that time.
    /// Otherwise it opens nothing, because healthy work looks the same: a scan of a large table shows one read after the
    /// other, and a statement that calls a function or a trigger for each row shows one change of a row after the other.
    pub fn incident(&self) -> Option<YugabyteDiagnosticIncident> {
        if let WaitedFor::Row { .. } = self.waited_for {
            return Some(YugabyteDiagnosticIncident::YsqlLockWait(HeldRows { node: self.node.clone() }));
        }
        let node = self.slow_node()?.to_owned();
        Some(YugabyteDiagnosticIncident::YsqlStorageWait(SlowStorage { node }))
    }

    /// The node whose storage was slow at that time. It isn't always the one that tells of the wait.
    pub fn slow_node(&self) -> Option<&str> {
        match &self.waited_for {
            WaitedFor::Storage { node, .. } => Some(node),
            WaitedFor::Unknown { slow_node, .. } => slow_node.as_deref(),
            WaitedFor::Row { .. } => None,
        }
    }

    pub fn extent(&self) -> Extent {
        let (lasts, sampled) = match self.waited_for {
            WaitedFor::Storage { slow_ms, .. } => (Some(slow_ms), None),
            WaitedFor::Row { waited_ms } => (Some(waited_ms), self.sampled_wait()),
            // Its own time doesn't say how long the disk was slow.
            WaitedFor::Unknown { .. } => (None, None),
        };
        Extent { sampled: vec![sampled], ..Extent::lasting(lasts.map(Duration::from_millis)) }
    }

    /// What a poll can have seen of the same wait. A statement that changes a single row waits without a transaction, and the
    /// lock view counts it without a name.
    fn sampled_wait(&self) -> Option<SampledWait> {
        Some(SampledWait {
            session: self.process.map(|process| crate::activity::session_id(&self.node, process)),
            from: UtcInstant::parse(&self.first).ok()?,
            until: UtcInstant::parse(&self.last).ok()?,
            can_be_unnamed: self.operation == Some(YsqlStorageOperation::Write),
        })
    }
}
