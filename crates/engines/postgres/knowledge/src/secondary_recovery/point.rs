//! PostgreSQL recovery endpoints and the native witnesses they can establish.
use culprit_model::native_counters::{CounterNature, CounterUnit, MeasurementValue, NativeCounterSet};
use culprit_model::{
    MeasurementScope, NativeActivityIdentity, NativeIdentity, ObservationBounds, ResetMarker,
    identity::{BlockingRequestState, FocusedRequestBinding, FocusedRequestMembership},
    time::canonical_time,
};
use culprit_protocol::secondary_recovery::{
    RecoveryFocus, RecoveryReaderEvidence, RecoveryReaderRole, RecoverySelection, RecoveryWindow,
};
use culprit_protocol::{MAX_FOCUSED_LOCK_SNAPSHOT_ROWS, MAX_NATIVE_RELATION_LOCK_MODES, NativeReadContext};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ts_rs::TS;

use super::{
    PostgresRecoveryConflictKind, PostgresRelationLockMode, PostgresRelationLockTag, oid, postgres_activity_epoch,
};

pub const MAX_RECOVERY_PROCESSES: usize = 1;

fn bounded_name(value: &str, limit: usize) -> bool {
    !value.is_empty() && value.len() <= limit && !value.chars().any(char::is_control)
}

/// Material already validated by the host counter carrier.
pub trait RecoveryConflicts {
    fn identity(&self) -> Option<&NativeIdentity>;
    fn scope(&self) -> MeasurementScope;
    fn counters(&self) -> impl Iterator<Item = ConflictCounter<'_>>;
}

impl RecoveryConflicts for NativeCounterSet {
    fn identity(&self) -> Option<&NativeIdentity> {
        self.is_valid().then_some(&self.identity)
    }
    fn scope(&self) -> MeasurementScope {
        self.scope
    }
    fn counters(&self) -> impl Iterator<Item = ConflictCounter<'_>> {
        self.counters.iter().map(|counter| ConflictCounter {
            native_name: &counter.native_name,
            scope: counter.scope,
            cumulative_count: counter.nature == CounterNature::Cumulative && counter.unit == CounterUnit::Count,
            integer_value: match &counter.value {
                MeasurementValue::Integer(value) => Some(value),
                _ => None,
            },
            key: &counter.key,
            native_object: &counter.native_object,
            reset: &counter.reset,
        })
    }
}

pub struct ConflictCounter<'a> {
    pub native_name: &'a str,
    pub scope: MeasurementScope,
    pub cumulative_count: bool,
    pub integer_value: Option<&'a str>,
    pub key: &'a str,
    pub native_object: &'a str,
    pub reset: &'a ResetMarker,
}

pub trait RecoveryReplay {
    fn facts(&self) -> Option<ReplayFacts<'_>>;
}

pub struct ReplayFacts<'a> {
    pub identity: &'a NativeIdentity,
    pub properties: &'a BTreeMap<String, String>,
    pub scope: MeasurementScope,
}

pub const MAX_RECOVERY_RELATION_EDGES: usize = 1;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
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
    pub fn blocks(&self, original: &NativeActivityIdentity, database_oid: &str) -> bool {
        self.is_valid()
            && self.reader_single_backend
            && &self.reader == original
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

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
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
        original: &NativeActivityIdentity,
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
            && self.database_oid.as_deref().is_none_or(|id| oid(id, true))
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
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct PostgresRecoveryEndpoint<Conflicts, Replay> {
    pub observed_at: String,
    pub database_oid: String,
    pub postmaster_started_at: String,
    pub stats_fetch_consistency: String,
    pub conflicts: Conflicts,
    pub replay: Box<Replay>,
    pub processes: Vec<PostgresRecoveryProcess>,
    pub processes_limited: bool,
}
impl<Conflicts: RecoveryConflicts, Replay: RecoveryReplay> PostgresRecoveryEndpoint<Conflicts, Replay> {
    pub fn native_epoch(&self) -> Option<String> {
        let started = self.conflicts.identity()?.qualifiers.get("postmaster_started_at")?;
        if canonical_time(&self.postmaster_started_at).ok().as_ref() != Some(started) {
            return None;
        }
        let version = self.replay.facts()?.properties.get("server_version_num")?.parse::<u32>().ok()?;
        (version / 10000 == 18)
            .then(|| postgres_activity_epoch(&self.database_oid, &self.postmaster_started_at, version))
    }
    pub fn is_valid(&self) -> bool {
        let Some(identity) = self.conflicts.identity() else { return false };
        let Some(replay) = self.replay.facts() else { return false };
        self.native_epoch().is_some()
            && canonical_time(&self.observed_at).is_ok()
            && oid(&self.database_oid, true)
            && bounded_name(&self.stats_fetch_consistency, 128)
            && self.conflicts.scope() == MeasurementScope::Database
            && identity.id == "pg_stat_database_conflicts"
            && identity.qualifiers.get("dbid") == Some(&self.database_oid)
            && self.conflicts.counters().all(|counter| {
                PostgresRecoveryConflictKind::ALL.iter().any(|kind| counter.native_name == kind.native_name())
                    && counter.cumulative_count
                    && counter.scope == MeasurementScope::Database
                    && counter.integer_value.is_some()
            })
            && replay.scope == MeasurementScope::Server
            && replay.identity.id == "pg_recovery"
            && replay.properties.get("kind").map(String::as_str) == Some("standby")
            && replay.properties.get("read_standby").map(String::as_str) == Some("true")
            && replay.properties.get("read_database_oid") == Some(&self.database_oid)
            && self.processes.len() <= MAX_RECOVERY_PROCESSES
            && self.processes.iter().all(PostgresRecoveryProcess::is_valid)
            && self.processes.iter().map(|process| &process.pid).collect::<BTreeSet<_>>().len() == self.processes.len()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(
    deny_unknown_fields,
    bound(deserialize = "Focus: Deserialize<'de>, Conflicts: Deserialize<'de>, Replay: Deserialize<'de>")
)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct PostgresReadableSecondaryRecoveryPoint<Focus, Conflicts, Replay> {
    pub context: NativeReadContext,
    pub focus: Box<Focus>,
    pub observed_at: String,
    pub checked_until: String,
    pub binding: FocusedRequestBinding,
    pub membership: FocusedRequestMembership,
    pub request_end: BlockingRequestState,
    #[serde(deserialize_with = "Option::deserialize")]
    pub before: Option<Box<PostgresRecoveryEndpoint<Conflicts, Replay>>>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub after: Option<Box<PostgresRecoveryEndpoint<Conflicts, Replay>>>,
}

impl<Focus: RecoveryFocus, Conflicts: RecoveryConflicts, Replay: RecoveryReplay>
    PostgresReadableSecondaryRecoveryPoint<Focus, Conflicts, Replay>
{
    pub fn verified_window(&self) -> Option<RecoveryWindow<'_, Focus>> {
        let window = RecoverySelection {
            context: &self.context,
            focus: self.focus.as_ref(),
            observed_at: &self.observed_at,
            checked_until: &self.checked_until,
            binding: self.binding,
            membership: self.membership,
            request_end: self.request_end,
        }
        .bind()?;
        if self.context.target.engine() != crate::ID {
            return None;
        }
        let fits = |endpoint: &PostgresRecoveryEndpoint<Conflicts, Replay>| {
            endpoint.is_valid()
                && endpoint.native_epoch().as_deref() == self.context.partition.native_epoch()
                && window.bounds().contains(&endpoint.observed_at)
        };
        let valid = match (window.observed(), self.before.as_deref(), self.after.as_deref()) {
            (false, None, None) => true,
            (true, Some(before), Some(after)) => {
                fits(before)
                    && fits(after)
                    && before.database_oid == after.database_oid
                    && ObservationBounds::new(&before.observed_at, &after.observed_at).is_some()
            }
            _ => false,
        };
        valid.then_some(window)
    }

    pub fn is_valid(&self) -> bool {
        self.verified_window().is_some()
    }

    pub fn key(&self) -> culprit_model::Result<String> {
        self.verified_window().ok_or_else(|| culprit_protocol::CollectionStop::InvalidPage.error())?.key()
    }

    /// Native identity/edge witnesses at both endpoints; this does not claim uninterrupted ownership between them.
    pub fn native_blocking_readers(&self) -> Vec<RecoveryReaderEvidence> {
        let Some(window) = self.verified_window() else { return vec![] };
        if self.request_end != BlockingRequestState::SameStatement {
            return vec![];
        }
        let (Some(before), Some(after)) = (&self.before, &self.after) else {
            return vec![];
        };
        if before.processes_limited || after.processes_limited {
            return vec![];
        }
        let mut seen = BTreeSet::new();
        before
            .processes
            .iter()
            .filter_map(|first| {
                let last = after.processes.iter().find(|last| {
                    last.pid == first.pid && first.started_at.is_some() && first.started_at == last.started_at
                })?;
                let edge = first
                    .relation_edges
                    .iter()
                    .find(|edge| first.proves_relation_holder(edge, window.session(), &before.database_oid))?;
                let last_edge = last.relation_edges.iter().find(|other| {
                    other.resource == edge.resource
                        && other.requested_mode == edge.requested_mode
                        && last.proves_relation_holder(other, window.session(), &after.database_oid)
                })?;
                Some(RecoveryReaderEvidence {
                    role: RecoveryReaderRole::GrantedRelationHolder,
                    session: last_edge.reader.clone(),
                    observed_from: before.observed_at.clone(),
                    observed_until: after.observed_at.clone(),
                })
            })
            .filter(|reader| seen.insert((reader.session.id.clone(), reader.session.generation.clone())))
            .collect()
    }
}
