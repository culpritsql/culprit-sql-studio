//! SQL Server index contention counters and their metadata-cache lifetime.
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Lock and latch waits on one index since its metadata was last loaded (SQL Server sys.dm_db_index_operational_stats).
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct IndexContention {
    /// The native compute member that owns these counters. A database, endpoint or a separate probe cannot
    /// establish this identity. Missing ownership preserves the point, but cannot establish a cross-scan delta.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub source_owner: Option<culprit_model::SharedResourceIdentity>,
    /// The native metadata-cache reset epoch. Server uptime does not establish this window.
    pub reset: culprit_model::ResetMarker,
    pub row_lock_waits: f64,
    pub row_lock_wait_ms: f64,
    pub page_lock_waits: f64,
    pub page_lock_wait_ms: f64,
    /// Waits for an in-memory page another session is changing (PAGELATCH): last-page inserts, hot pages.
    pub page_latch_waits: f64,
    pub page_latch_wait_ms: f64,
    /// Row or page locks escalated to a lock on the whole table.
    pub lock_escalations: f64,
    /// Escalations SQL Server tried, the ones that happened included: an attempt fails when another session holds a
    /// conflicting lock on the table, and the statement keeps its row locks.
    pub lock_escalation_attempts: f64,
    pub leaf_inserts: Option<f64>,
    /// The leading key has a native identity or direct sequence, sequential GUID or clock default.
    /// This is append-oriented evidence; explicit values and concurrent inserts need not be ordered.
    pub sequential_key: bool,
    /// SQL Server 2019+ OPTIMIZE_FOR_SEQUENTIAL_KEY; `None` when unavailable or unknown.
    pub optimize_for_sequential_key: Option<bool>,
}

impl IndexContention {
    pub fn lock_wait_ms(&self) -> f64 {
        self.row_lock_wait_ms + self.page_lock_wait_ms
    }

    pub fn lock_waits(&self) -> f64 {
        self.row_lock_waits + self.page_lock_waits
    }

    pub fn has_counter_owner(&self, engine: culprit_model::EngineId, observed_at: &str) -> bool {
        known_index_counter_owner(self.source_owner.as_ref(), &self.reset)
            && index_reset_at_or_before(&self.reset, observed_at)
            && self.source_owner.as_ref().is_some_and(|owner| owner.engine == engine)
    }

    pub fn same_counter_generation(&self, other: &Self) -> bool {
        same_index_counter_generation(
            self.source_owner.as_ref(),
            &self.reset,
            other.source_owner.as_ref(),
            &other.reset,
        )
    }

    pub fn valid_lock_counts(&self) -> bool {
        [self.row_lock_waits, self.row_lock_wait_ms, self.page_lock_waits, self.page_lock_wait_ms]
            .into_iter()
            .all(|count| valid_counter_delta(0.0, count))
            && self.lock_waits().is_finite()
            && self.lock_wait_ms().is_finite()
    }
}

/// A reset marker is useful for subtraction only alongside the member that owns that native counter population.
fn known_index_counter_owner(
    owner: Option<&culprit_model::SharedResourceIdentity>,
    reset: &culprit_model::ResetMarker,
) -> bool {
    let Some(owner) = owner else { return false };
    owner.is_valid()
        && matches!(owner.kind, culprit_model::SharedResourceKind::Instance | culprit_model::SharedResourceKind::Node)
        && match reset {
            culprit_model::ResetMarker::At(at) => at.len() <= 64 && chrono::DateTime::parse_from_rfc3339(at).is_ok(),
            culprit_model::ResetMarker::Generation(generation) => {
                !generation.trim().is_empty() && culprit_model::NativeIdentity::new(generation).is_valid()
            }
            culprit_model::ResetMarker::Unknown => false,
        }
}

pub fn same_index_counter_generation(
    before_owner: Option<&culprit_model::SharedResourceIdentity>,
    before_reset: &culprit_model::ResetMarker,
    after_owner: Option<&culprit_model::SharedResourceIdentity>,
    after_reset: &culprit_model::ResetMarker,
) -> bool {
    known_index_counter_owner(before_owner, before_reset)
        && known_index_counter_owner(after_owner, after_reset)
        && before_owner == after_owner
        && before_reset == after_reset
}

pub fn index_reset_at_or_before(reset: &culprit_model::ResetMarker, observed_at: &str) -> bool {
    let Some(observed_at) = culprit_model::format::epoch_seconds(observed_at) else { return false };
    match reset {
        culprit_model::ResetMarker::At(at) => {
            culprit_model::format::epoch_seconds(at).is_some_and(|at| at <= observed_at)
        }
        culprit_model::ResetMarker::Generation(_) => true,
        culprit_model::ResetMarker::Unknown => false,
    }
}

/// Timed row and page lock waits kept by one index.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct IndexLockCounts {
    pub source_owner: Option<culprit_model::SharedResourceIdentity>,
    pub reset: culprit_model::ResetMarker,
    pub waits: f64,
    pub wait_ms: f64,
}

/// One index's escalation counter and the native ownership and reset proof retained with its point.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct IndexEscalationCounts {
    pub source_owner: culprit_model::SharedResourceIdentity,
    pub reset: culprit_model::ResetMarker,
    pub count: f64,
}

pub fn valid_counter_delta(before: f64, after: f64) -> bool {
    before.is_finite() && before >= 0.0 && after.is_finite() && after >= before
}
