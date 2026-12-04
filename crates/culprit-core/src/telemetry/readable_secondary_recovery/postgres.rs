//! Native PostgreSQL standby cancellations and startup-process points; no ended SQL is reconstructed.
use super::*;
use crate::blocking::{
    MAX_FOCUSED_LOCK_SNAPSHOT_ROWS, MAX_NATIVE_RELATION_LOCK_MODES, PostgresRelationLockMode, PostgresRelationLockTag,
};
pub const MAX_RECOVERY_RELATION_EDGES: usize = 1;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PostgresRecoveryRelationEdge {
    pub resource: PostgresRelationLockTag,
    pub requested_mode: PostgresRelationLockMode,
    pub reader: NativeActivityIdentity,
    pub reader_single_backend: bool,
    pub granted_modes: Vec<PostgresRelationLockMode>,
}
impl PostgresRecoveryRelationEdge {
    fn is_valid(&self) -> bool {
        self.resource.is_valid()
            && self.reader.is_valid()
            && self.reader.id.parse::<i32>().is_ok_and(|id| id > 0 && id.to_string() == self.reader.id)
            && canonical_time(&self.reader.generation).is_ok()
            && bounded_name(self.requested_mode.native(), 128)
            && self.granted_modes.len() <= MAX_NATIVE_RELATION_LOCK_MODES
            && self.granted_modes.iter().all(|mode| bounded_name(mode.native(), 128))
            && self.granted_modes.iter().collect::<BTreeSet<_>>().len() == self.granted_modes.len()
    }
    pub fn blocks(&self, original: &ActivityRequestFocus, database_oid: &str) -> bool {
        self.is_valid()
            && self.reader_single_backend
            && self.reader == original.original.key.session
            && self.resource.database_oid == database_oid
            && !self.granted_modes.is_empty()
            && self
                .granted_modes
                .iter()
                .map(|mode| self.requested_mode.conflicts_with(mode))
                .collect::<Option<Vec<_>>>()
                .is_some_and(|conflicts| conflicts.into_iter().any(|conflict| conflict))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum PostgresRecoveryConflictKind {
    Tablespace,
    Lock,
    SnapshotDraft,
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
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PostgresRecoveryProcess {
    pub pid: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub started_at: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub database_oid: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub wait_type: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub wait_event: Option<String>,
    pub lock_snapshot_rows: u32,
    pub edges_limited: bool,
    pub relation_edges: Vec<PostgresRecoveryRelationEdge>,
}
impl PostgresRecoveryProcess {
    pub fn proves_relation_holder(
        &self,
        edge: &PostgresRecoveryRelationEdge,
        original: &ActivityRequestFocus,
        database_oid: &str,
    ) -> bool {
        self.is_valid()
            && self.started_at.is_some()
            && self.wait_type.as_deref() == Some("Lock")
            && self.lock_snapshot_rows <= MAX_FOCUSED_LOCK_SNAPSHOT_ROWS
            && !self.edges_limited
            && self.relation_edges.contains(edge)
            && edge.blocks(original, database_oid)
    }
    pub fn is_valid(&self) -> bool {
        self.pid.parse::<i32>().is_ok_and(|id| id > 0 && id.to_string() == self.pid)
            && self.started_at.as_deref().is_none_or(|at| canonical_time(at).is_ok())
            && self.database_oid.as_deref().is_none_or(|id| native_number(id, true))
            && self.lock_snapshot_rows <= MAX_FOCUSED_LOCK_SNAPSHOT_ROWS + 1
            && self.relation_edges.len() <= MAX_RECOVERY_RELATION_EDGES
            && self.relation_edges.iter().all(PostgresRecoveryRelationEdge::is_valid)
            && self
                .relation_edges
                .iter()
                .map(|edge| (&edge.resource, &edge.requested_mode))
                .collect::<BTreeSet<_>>()
                .len()
                == self.relation_edges.len()
            && [&self.wait_type, &self.wait_event].into_iter().flatten().all(|v| bounded_name(v, 128))
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PostgresRecoveryEndpoint {
    pub observed_at: String,
    pub database_oid: String,
    pub postmaster_started_at: String,
    pub stats_fetch_consistency: String,
    pub conflicts: NativeCounterSet,
    pub replay: Box<NativeReplicationSample>,
    pub processes: Vec<PostgresRecoveryProcess>,
    pub processes_limited: bool,
}
impl PostgresRecoveryEndpoint {
    pub fn native_epoch(&self) -> Option<String> {
        let started = self.conflicts.identity.qualifiers.get("postmaster_started_at")?;
        if canonical_time(&self.postmaster_started_at).ok().as_ref() != Some(started) {
            return None;
        }
        let version = self.replay.measurements.properties.get("server_version_num")?.parse::<u32>().ok()?;
        (version / 10000 == 18)
            .then(|| postgres_activity_epoch(&self.database_oid, &self.postmaster_started_at, version))
    }
    pub fn is_valid(&self) -> bool {
        self.native_epoch().is_some()
            && canonical_time(&self.observed_at).is_ok()
            && native_number(&self.database_oid, true)
            && bounded_name(&self.stats_fetch_consistency, 128)
            && self.conflicts.is_valid()
            && self.conflicts.scope == crate::MeasurementScope::Database
            && self.conflicts.identity.id == "pg_stat_database_conflicts"
            && self.conflicts.identity.qualifiers.get("dbid") == Some(&self.database_oid)
            && self.conflicts.counters.iter().all(|counter| {
                PostgresRecoveryConflictKind::ALL.iter().any(|kind| counter.native_name == kind.native_name())
                    && counter.nature == CounterNature::Cumulative
                    && counter.unit == CounterUnit::Count
                    && counter.scope == crate::MeasurementScope::Database
                    && matches!(counter.value, MeasurementValue::Integer(_))
            })
            && self.replay.is_valid()
            && self.replay.measurements.scope == crate::MeasurementScope::Server
            && self.replay.measurements.identity.id == "pg_recovery"
            && self.replay.measurements.properties.get("kind").map(String::as_str) == Some("standby")
            && self.replay.measurements.properties.get("read_standby").map(String::as_str) == Some("true")
            && self.replay.measurements.properties.get("read_database_oid") == Some(&self.database_oid)
            && self.processes.len() <= MAX_RECOVERY_PROCESSES
            && self.processes.iter().all(PostgresRecoveryProcess::is_valid)
            && self.processes.iter().map(|process| &process.pid).collect::<BTreeSet<_>>().len() == self.processes.len()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PostgresReadableSecondaryRecoveryPoint {
    pub context: NativeReadContext,
    pub focus: Box<ActivityRequestFocus>,
    pub observed_at: String,
    pub checked_until: String,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
    pub request_end: BlockingRequestState,
    #[serde(deserialize_with = "Option::deserialize")]
    pub before: Option<Box<PostgresRecoveryEndpoint>>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub after: Option<Box<PostgresRecoveryEndpoint>>,
}

impl PostgresReadableSecondaryRecoveryPoint {
    pub fn matches_answer(&self, answer: &ReadableSecondaryRecoveryAnswer) -> bool {
        answer.matches_point_fields(self.is_valid(), &self.context, &self.focus, self.key())
    }

    pub fn is_valid(&self) -> bool {
        let Some((bounds, observed)) = recovery_envelope_bounds(
            &self.context,
            &self.focus,
            &self.observed_at,
            &self.checked_until,
            self.binding,
            self.membership,
            self.request_end,
        ) else {
            return false;
        };
        self.context.target.engine() == crate::engine_ids::POSTGRES
            && (self.before.is_some() == self.after.is_some() && observed == self.before.is_some())
            && self.before.iter().chain(&self.after).all(|endpoint| {
                endpoint.is_valid()
                    && endpoint.native_epoch().as_deref() == self.context.partition.native_epoch()
                    && bounds.contains(&endpoint.observed_at)
                    && ObservationBounds::new(&self.observed_at, &endpoint.observed_at).is_some()
                    && ObservationBounds::new(&endpoint.observed_at, &self.checked_until).is_some()
            })
            && self.before.as_ref().zip(self.after.as_ref()).is_none_or(|(a, b)| {
                a.database_oid == b.database_oid && ObservationBounds::new(&a.observed_at, &b.observed_at).is_some()
            })
    }

    /// Native identity/edge witnesses at both endpoints; this does not claim uninterrupted ownership between them.
    pub fn native_blocking_readers(&self) -> Vec<RecoveryReaderEvidence> {
        if !self.is_valid() || self.request_end != BlockingRequestState::SameStatement {
            return vec![];
        }
        let (Some(before), Some(after)) = (&self.before, &self.after) else {
            return vec![];
        };
        if before.processes_limited || after.processes_limited {
            return vec![];
        }
        let readers = before
            .processes
            .iter()
            .filter_map(|first| {
                let last = after.processes.iter().find(|last| {
                    last.pid == first.pid && first.started_at.is_some() && first.started_at == last.started_at
                })?;
                let edge = first
                    .relation_edges
                    .iter()
                    .find(|edge| first.proves_relation_holder(edge, &self.focus, &before.database_oid))?;
                let last_edge = last.relation_edges.iter().find(|other| {
                    other.resource == edge.resource
                        && other.requested_mode == edge.requested_mode
                        && last.proves_relation_holder(other, &self.focus, &after.database_oid)
                })?;
                Some(RecoveryReaderEvidence {
                    session: last_edge.reader.clone(),
                    observed_from: before.observed_at.clone(),
                    observed_until: after.observed_at.clone(),
                    role: RecoveryReaderRole::GrantedRelationHolder,
                })
            })
            .collect();
        dedup_readers(readers)
    }

    pub fn key(&self) -> Result<String> {
        recovery_point_key(self.is_valid(), &self.context, &self.focus, &self.observed_at)
    }

    pub fn fits_source(&self, source: &CollectionDescription) -> bool {
        recovery_fits_source(self.is_valid(), &self.context, source)
    }

    pub fn into_source_read(self, focus: &SourceReadFocus) -> Result<(CollectionDescription, TelemetryRecord)> {
        let valid = self.is_valid();
        let context = self.context.clone();
        let point_focus = self.focus.clone();
        let key = self.key();
        into_recovery_source_read(
            valid,
            &context,
            &point_focus,
            focus,
            key,
            crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::ReadableSecondaryRecovery(Box::new(self))),
        )
    }

    pub(crate) fn redact_for_grammar(&mut self, grammar: &crate::dialect::GrammarProfile) {
        self.focus.original.redact_for_grammar(grammar);
    }
}
