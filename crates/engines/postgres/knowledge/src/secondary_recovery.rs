//! Native conflict evidence preserves exact counters, clocks and uncertainty during recovery.

use culprit_model::i18n::Message;

use culprit_model::{
    dialect::GrammarProfile,
    i18n::{MessageValue, ReportText},
    message,
    own_facts::ShareOwn,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum PostgresRecoveryConflictKind {
    Tablespace,
    Lock,
    Snapshot,
    BufferPin,
    Deadlock,
    LogicalSlot,
}
impl PostgresRecoveryConflictKind {
    pub const ALL: &'static [Self] =
        &[Self::Tablespace, Self::Lock, Self::Snapshot, Self::BufferPin, Self::Deadlock, Self::LogicalSlot];
    pub fn native_name(self) -> &'static str {
        match self {
            Self::Tablespace => "confl_tablespace",
            Self::Lock => "confl_lock",
            Self::Snapshot => "confl_snapshot",
            Self::BufferPin => "confl_bufferpin",
            Self::Deadlock => "confl_deadlock",
            Self::LogicalSlot => "confl_active_logicalslot",
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum RecoveryConflictDeltaGap {
    MissingPoints,
    UnorderedClocks,
    IncompatibleNativeIdentity,
    SnapshotModeUnknown,
    MissingCounter,
    UnknownReset,
    ResetChanged,
    CounterDecreased,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum RecoveryConflictChange {
    Observed {
        kind: PostgresRecoveryConflictKind,
        from: String,
        until: String,
        /// `None` if nobody ever reset the counter.
        reset_at: Option<String>,
        before: String,
        after: String,
        change: String,
    },
    Unavailable {
        kind: PostgresRecoveryConflictKind,
        reason: RecoveryConflictDeltaGap,
    },
}

/// Kinds, numbers and times.
impl ShareOwn for RecoveryConflictChange {
    fn share(&mut self, _: &GrammarProfile) {}
}

pub fn summary() -> ReportText {
    ReportText::from(message!("view.secondary_recovery.postgres.summary"))
}

pub fn investigation() -> ReportText {
    ReportText::from(message!("view.secondary_recovery.postgres.action"))
}

pub fn limitations(changes: &[RecoveryConflictChange]) -> Vec<ReportText> {
    let mut limitations = vec![ReportText::from(message!("view.secondary_recovery.postgres.limit"))];
    limitations.extend(changes.iter().map(|change| match change {
        RecoveryConflictChange::Observed { kind, from, until, reset_at, change, .. } => {
            let (name, count) = (kind.native_name(), MessageValue::Digits(change.clone()));
            let [from, until] = [from, until].map(|at| MessageValue::Timestamp(at.clone()));
            ReportText::from(match reset_at {
                Some(at) => message!(
                    "view.secondary_recovery.delta",
                    counter = name,
                    count = count,
                    from = from,
                    until = until,
                    reset = MessageValue::Timestamp(at.clone())
                ),
                None => message!(
                    "view.secondary_recovery.delta_never_reset",
                    counter = name,
                    count = count,
                    from = from,
                    until = until
                ),
            })
        }
        RecoveryConflictChange::Unavailable { kind, .. } => {
            ReportText::from(message!("view.secondary_recovery.delta_unavailable", counter = kind.native_name()))
        }
    }));
    limitations
}

impl<Row, Focus, Actor, Original, Conflicts, Replay>
    crate::facts::PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
where
    Original: culprit_protocol::secondary_recovery::RecoveryFocus,
    Conflicts: RecoveryConflicts,
    Replay: RecoveryReplay,
{
    pub fn secondary_recovery_context<Change: From<RecoveryConflictChange>>(
        &self,
        report: &mut culprit_protocol::secondary_recovery::ReadableSecondaryRecoveryReport<Change>,
    ) -> culprit_model::Result<culprit_model::identity::BlockingRequestState> {
        let Self::ReadableSecondaryRecovery(point) = self else {
            return Err(culprit_protocol::CollectionStop::InvalidPage.error());
        };
        report.readers = point.native_blocking_readers();
        let changes = PostgresRecoveryEndpoint::conflict_changes(point)?;
        if point.before.is_some() && point.after.is_some() {
            report.summary = summary();
            report.investigation = investigation();
            report.limitations.extend(limitations(&changes));
        }
        report.conflict_changes = changes.into_iter().map(Change::from).collect();
        Ok(point.request_end)
    }
}

impl PostgresRecoveryConflictKind {
    pub fn description(self) -> Message {
        match self {
            Self::Tablespace => message!("incident.pg_recovery.reason.tablespace"),
            Self::Lock => message!("incident.pg_recovery.reason.lock"),
            Self::Snapshot => message!("incident.pg_recovery.reason.snapshot"),
            Self::BufferPin => message!("incident.pg_recovery.reason.bufferpin"),
            Self::Deadlock => message!("incident.pg_recovery.reason.deadlock"),
            Self::LogicalSlot => message!("incident.pg_recovery.reason.logicalslot"),
        }
    }
}

mod locks;
pub use locks::{PostgresRelationLockMode, PostgresRelationLockTag};
mod point;
pub(crate) use point::MIN_RECOVERY_VERSION;
pub use point::{
    ConflictCounter, MAX_RECOVERY_PROCESSES, MAX_RECOVERY_RELATION_EDGES, PostgresRecoveryEndpoint,
    PostgresRecoveryProcess, PostgresRecoveryRelationEdge, RecoveryConflicts, RecoveryReplay, ReplayFacts,
};

fn oid(value: &str, positive: bool) -> bool {
    value.parse::<u32>().is_ok_and(|parsed| (!positive || parsed > 0) && parsed.to_string() == value)
}

/// Preserve the local native epoch without treating it as source authority.
pub fn postgres_activity_epoch(database_oid: &str, started_at: &str, version: u32) -> String {
    culprit_model::plan::digest(format!("{database_oid}|{started_at}|{version}|pg-activity-v1").as_bytes())
}

mod decode;
pub use decode::decode_process;

mod sql;
pub use sql::recovery_query;

mod delta;

impl RecoveryReplay for culprit_model::replication::NativeReplicationSample {
    fn facts(&self) -> Option<ReplayFacts<'_>> {
        self.is_valid().then_some(ReplayFacts {
            identity: &self.measurements.identity,
            properties: &self.measurements.properties,
            scope: self.measurements.scope,
        })
    }
}

/// Original endpoints before the host attaches the authenticated Activity receipt.
pub type RecoveryEndpoint = PostgresRecoveryEndpoint<
    culprit_model::native_counters::NativeCounterSet,
    culprit_model::replication::NativeReplicationSample,
>;
pub type RecoveryRead = culprit_protocol::secondary_recovery::SecondaryRecoveryPoint<
    culprit_protocol::request_work::NativeRequestOrigin,
    RecoveryEndpoint,
>;
