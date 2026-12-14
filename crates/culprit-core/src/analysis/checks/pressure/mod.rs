//! Pressure checks: memory grants, compile load, worker and connection limits, open transactions that hold cleanup
//! back, results the application reads slowly, cloud tier limits, forced checkpoints and row-lock waits. Pure functions
//! of the snapshot's waits, pressure signals and resource samples.

pub(crate) use crate::Finding;
#[cfg(test)]
pub(crate) use crate::{Pressure, SnapshotDraft as Snapshot};
pub(crate) use culprit_model::finding::CheckInfo;
#[cfg(test)]
pub(crate) use culprit_model::finding::Confidence;
#[cfg(test)]
pub(crate) use culprit_model::waits::WaitClass;
pub(crate) use culprit_model::{engine_access::EngineAccess, t};
#[cfg(test)]
pub(crate) use culprit_model::{
    format,
    resources::{SignalStatus, SignalUnit},
};

pub(crate) mod health;
pub(crate) mod held_cleanup;
pub(crate) mod kit;
pub(crate) mod network_wait;
#[cfg(test)]
mod resource_accounting_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod words;
pub(crate) mod worker_pressure;

pub(crate) use crate::analysis::checks::mssql::compilation_policy::CompilationPolicyCheck;
pub(crate) use crate::analysis::checks::mssql::compile_pressure::CompilePressureCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::mssql::compile_pressure::compile_pressure;
pub(crate) use crate::analysis::checks::mssql::compile_queue::CompileQueueCheck;
pub(crate) use crate::analysis::checks::mssql::memory_grant::MemoryGrantCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::mssql::memory_grant::memory_grant;
pub(crate) use crate::analysis::checks::mssql::memory_queue::MemoryQueueCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::mssql::memory_queue::memory_queue;
pub(crate) use crate::analysis::checks::mssql::sync_stats_refresh::SyncStatsRefreshCheck;
pub(crate) use crate::analysis::checks::mssql::tier_limit::TierLimitCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::mssql::tier_limit::tier_limit;
pub(crate) use crate::analysis::checks::mysql::row_lock_waits::RowLockWaitsCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::mysql::row_lock_waits::row_lock_waits;
pub(crate) use crate::analysis::checks::postgres::checkpoint_pressure::CheckpointPressureCheck;
#[cfg(test)]
pub(crate) use crate::analysis::checks::postgres::checkpoint_pressure::checkpoint_pressure;
pub(crate) use held_cleanup::HeldCleanupCheck;
#[cfg(test)]
pub(crate) use held_cleanup::held_cleanup;
pub(crate) use network_wait::NetworkWaitCheck;
#[cfg(test)]
pub(crate) use network_wait::network_wait;
pub(crate) use worker_pressure::WorkerPressureCheck;
#[cfg(test)]
pub(crate) use worker_pressure::worker_pressure;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[super::BuiltinCheck] = &[
    &MemoryGrantCheck,
    &MemoryQueueCheck,
    &CompilePressureCheck,
    &CompileQueueCheck,
    &CompilationPolicyCheck,
    &SyncStatsRefreshCheck,
    &WorkerPressureCheck,
    &HeldCleanupCheck,
    &NetworkWaitCheck,
    &TierLimitCheck,
    &CheckpointPressureCheck,
    &RowLockWaitsCheck,
];

/// A minute of waiting an hour: below it, a share of waiting is a share of very little.
#[cfg(test)]
pub(crate) const MINUTE_MS: f64 = 60_000.0;

#[cfg(test)]
fn startup_wait(
    key: &'static str,
    milliseconds: f64,
    scope: culprit_model::MeasurementScope,
) -> culprit_model::resources::Signal {
    use culprit_model::resources::Signal;
    Signal {
        measurement_scope: Some(scope),
        ..Signal::new(key, key, milliseconds, SignalUnit::Milliseconds, culprit_model::SignalScope::SinceStartup)
    }
}

/// Normalize counters and their periods before checks; queue/cleanup grades then follow the final findings.
pub(crate) use health::{grade_findings, grade_on_evidence_in};

pub(crate) fn graded_declarations() -> [&'static culprit_check_kit::CheckDecl; 4] {
    [
        &culprit_checks::worker_pressure::DECLARATION,
        &culprit_checks::held_cleanup::DECLARATION,
        &culprit_mssql::memory_queue::DECLARATION,
        &culprit_mssql::pressure_checks::compilation_queue::DECLARATION,
    ]
}
