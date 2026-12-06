//! Decisions, verdicts and localized words over qualified read inputs.

pub mod config;
mod configuration;
mod partitions;
mod relations;
mod statements;

pub use configuration::{
    CheckpointPressure, DisabledSetting, EvictionDelta, Evictions, checkpoint_pressure, disabled_settings, evictions,
    inherits_expensive_autovacuum_scale, shared_buffers, wal_buffers,
};
pub use partitions::{
    BrinCandidate, DefaultPartition, ExpiringPartition, brin_candidate, default_partition, partition_tail,
};
pub use relations::{
    BacklogCause, Bloat, ColdUpdates, DeadRows, DisabledAutovacuum, FreezeRisk, VacuumClock, VacuumScale, bloat,
    cold_updates, dead_rows, disabled_autovacuum, json_columns, json_words, multixact_age, stale_table, vacuum_scale,
    xid_age,
};
pub use statements::{JitCase, JitChange, WorkerShortfall, jit_overhead, worker_shortfall};

use culprit_model::{
    Severity,
    finding::{Actionability, Confidence},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub severity: Severity,
    pub confidence: Confidence,
    pub actionability: Actionability,
}

impl Verdict {
    fn improve(severity: Severity, confidence: Confidence) -> Self {
        Self { severity, confidence, actionability: Actionability::OptionalImprovement }
    }

    fn observe(stopped: bool) -> Self {
        Self {
            severity: Severity::Low,
            confidence: Confidence::High,
            actionability: if stopped { Actionability::History } else { Actionability::Information },
        }
    }
}

pub struct Words {
    pub title: String,
    pub summary: String,
}
