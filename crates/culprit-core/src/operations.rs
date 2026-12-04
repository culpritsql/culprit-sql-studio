//! Read-only operational evidence. Each counter keeps its own scope/reset, and a comparison is made only between
//! matching sources in scans of the same database. Missing measurements never become zero.
use crate::{FileKind, FileScope, Snapshot};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Native index-usage population, independent of the connected member's current role or uptime.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum IndexUsageScope {
    /// Every member serving reads throughout the recorded counter period contributed qualified usage counters.
    AllReadMembers,
    /// Qualified counters from the members in the current native inventory. Historical membership is unknown.
    ObservedMembers,
    /// Usage is local to the connected native member; other readers remain unobserved.
    ConnectedMember,
}

/// Rows retained in a native memory-failure buffer when it was read. A complete buffer read is not complete
/// historical coverage; even an empty observation cannot establish absence of failures.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct MemoryFailureSnapshot {
    pub source: String,
    pub observed_from: String,
    pub observed_until: String,
    /// Hosting scope, never the database selected to reach the source.
    pub scope: crate::MeasurementScope,
    /// None is unowned hosting context. It does not fall back to a database or elastic-pool identity.
    pub resource: Option<crate::telemetry::SharedResourceIdentity>,
    pub observations: Vec<crate::telemetry::MssqlOutOfMemoryObservation>,
}

/// Shared node measurements, separate from the selected database's pressure signals and workload period.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
pub struct NodeResources {
    pub source: crate::LocalizedText,
    pub observed_from: String,
    pub observed_until: String,
    pub nodes_expected: Option<usize>,
    pub partial: bool,
    pub notes: Vec<crate::LocalizedText>,
    pub nodes: Vec<NodeResource>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct NodeResource {
    pub node: String,
    pub available: bool,
    pub cpu_user_fraction: Option<f64>,
    pub cpu_system_fraction: Option<f64>,
    pub host_memory_total_bytes: Option<f64>,
    pub host_memory_available_bytes: Option<f64>,
    pub host_memory_free_bytes: Option<f64>,
    pub process_memory: Option<ProcessMemory>,
}

/// A process's tracked allocation; it is not necessarily RSS or the memory of SQL backend processes.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
pub struct ProcessMemory {
    pub name: crate::LocalizedText,
    pub tracked_bytes: Option<f64>,
    pub hard_limit: Option<MemoryLimit>,
    pub soft_limit: Option<MemoryLimit>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq)]
#[serde(tag = "kind", content = "bytes", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum MemoryLimit {
    Unlimited,
    Bytes(f64),
}

/// An evictable native buffer of unexpected terminations. It has no complete failure count or workload denominator.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
pub struct TerminationHistory {
    pub source: crate::LocalizedText,
    pub requested_start: String,
    pub requested_end: String,
    pub scope: crate::CounterScope,
    pub nodes: Vec<String>,
    pub visibility: crate::LocalizedText,
    pub partial: bool,
    pub notes: Vec<crate::LocalizedText>,
    pub events: Vec<QueryTermination>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct QueryTermination {
    pub query_id: Option<String>,
    pub node: Option<String>,
    pub started_at: Option<String>,
    pub ended_at: String,
    pub reason: TerminationReason,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum TerminationReason {
    TempFileLimit,
    Sigkill,
    Sigsegv,
    Other,
}

impl TerminationReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::TempFileLimit => "Temporary-file limit exceeded",
            Self::Sigkill => "Backend terminated by SIGKILL",
            Self::Sigsegv => "Backend terminated by SIGSEGV",
            Self::Other => "Other native termination",
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct LoggedFailure {
    pub query_id: String,
    /// Normalized SQL only, never the failed values or the application's error message.
    pub statement: String,
    pub code: String,
    pub count: f64,
    pub first_at: Option<String>,
    pub last_at: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct RequestEvidence {
    /// Counts describe the bounded set of request identifiers actually present in the log.
    pub requests: u32,
    pub repeated_requests: u32,
    pub most_calls: u32,
    pub sample_truncated: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct SpaceUsage {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub origin: Option<crate::telemetry::StoragePointRef>,
    pub parts: Vec<SpacePart>,
    pub name: String,
    pub kind: FileKind,
    pub scope: FileScope,
    pub total_bytes: f64,
    pub used_bytes: f64,
    pub growth_enabled: Option<bool>,
    pub limit_bytes: Option<f64>,
    pub reuse_wait: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct SpacePart {
    pub name: String,
    pub bytes: f64,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum OperationalCounterKind {
    ArchiveFailures,
    SubscriptionApplyErrors,
    SubscriptionSyncErrors,
    StandbyConflicts,
    RedoLogWaits,
    /// Cumulative failure events reported by a native statistics counter, not editable retained page-history rows.
    ChecksumFailures,
    ConnectionFailures,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct CounterReading {
    pub at: String,
    pub count: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub reference: Option<crate::ScanReference>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
/// Native cumulative event counters. Mutable retained populations use their own typed historical reads.
#[derive(crate::EngineOwners)]
pub struct OperationalCounter {
    pub kind: OperationalCounterKind,
    pub subject: String,
    pub scope: FileScope,
    pub count: f64,
    pub since: Option<String>,
    pub last_event_at: Option<String>,
    pub before: Option<CounterReading>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct FreezeAge {
    pub subject: String,
    pub age: f64,
    pub freeze_max_age: Option<f64>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct SequenceCapacity {
    pub name: String,
    pub table: Option<String>,
    /// Decimal strings preserve BIGINT precision right up to exhaustion.
    pub current: String,
    pub increment: String,
    pub minimum: String,
    pub maximum: String,
    pub cycles: bool,
    /// A sequence may report the end of a reserved cache rather than the last value returned to a caller.
    pub allocated: bool,
}

/// Step counts from a native allocation point to its effective bound. They do not predict a failure time.
pub enum LowSequenceHeadroom {
    FewSteps(u16),
    SmallFraction(u128),
}

impl LowSequenceHeadroom {
    pub(crate) const FEW_STEPS_LIMIT: u16 = 10_000;
}

impl SequenceCapacity {
    pub fn low_headroom(&self) -> Option<LowSequenceHeadroom> {
        let (remaining, span) = self.remaining()?;
        if span == 0 {
            return None;
        }
        // A small absolute count is actionable only in the final tenth of the range.
        if remaining <= u128::from(LowSequenceHeadroom::FEW_STEPS_LIMIT) && remaining <= span / 10 {
            Some(LowSequenceHeadroom::FewSteps(remaining as u16))
        } else if remaining <= span / 100 {
            Some(LowSequenceHeadroom::SmallFraction(remaining))
        } else {
            None
        }
    }

    pub fn remaining(&self) -> Option<(u128, u128)> {
        let (now, step, min, max) = (
            self.current.parse::<i128>().ok()?,
            self.increment.parse::<i128>().ok()?,
            self.minimum.parse::<i128>().ok()?,
            self.maximum.parse::<i128>().ok()?,
        );
        if self.cycles || step == 0 || min > max {
            return None;
        }
        let remaining = if step > 0 {
            if now > max { 0 } else { max.abs_diff(now) }
        } else if now < min {
            0
        } else {
            now.abs_diff(min)
        };
        Some((remaining / step.unsigned_abs(), max.abs_diff(min) / step.unsigned_abs()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal38_and_descending_steps_keep_their_exact_remaining_range() {
        let mut s = SequenceCapacity {
            name: "items.id".into(),
            table: None,
            current: "99999999999999999999999999999999999998".into(),
            increment: "1".into(),
            minimum: "-99999999999999999999999999999999999999".into(),
            maximum: "99999999999999999999999999999999999999".into(),
            cycles: false,
            allocated: true,
        };
        assert_eq!(s.remaining().unwrap().0, 1);
        s.current = "-99999999999999999999999999999999999997".into();
        s.increment = "-2".into();
        assert_eq!(s.remaining().unwrap().0, 1);
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct SqliteFileHealth {
    pub wal_bytes: Option<f64>,
    pub before: Option<CounterReading>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ClusterHealth {
    pub ready: Option<bool>,
    pub connected: Option<bool>,
    pub primary_component: Option<bool>,
    pub local_state: Option<String>,
    pub flow_control_paused: Option<f64>,
}

pub fn compare(previous: &Snapshot, current: &mut Snapshot) {
    let owner = current.server.engine.clone();
    compare_for_owner(previous, current, owner.clone());
}

pub fn compare_in(previous: &Snapshot, current: &mut Snapshot, engine: crate::ResolvedEngine) {
    compare_for_owner(previous, current, engine.id());
}

fn compare_for_owner(previous: &Snapshot, current: &mut Snapshot, id: crate::EngineId) {
    if !previous.same_database(current)
        || crate::format::epoch_seconds(&previous.taken_at)
            .zip(crate::format::epoch_seconds(&current.taken_at))
            .is_none_or(|(a, b)| a >= b)
    {
        return;
    }
    let reference = crate::ScanReference::of(previous);
    for counter in current.counters_mut() {
        counter.before = previous
            .counters()
            .find(|p| {
                p.kind == counter.kind
                    && p.subject == counter.subject
                    && p.scope == counter.scope
                    && p.since.is_some()
                    && p.since == counter.since
                    && counter.count >= p.count
            })
            .map(|p| CounterReading {
                at: previous.taken_at.clone(),
                count: p.count,
                reference: Some(reference.clone()),
            });
    }
    crate::engines::native_spec_for_id(&id).compare_engine_observations(previous, current);
}

#[cfg(all(test, feature = "telemetry"))]
mod sqlite_baseline_tests;
