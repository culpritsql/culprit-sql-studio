//! Pressure checks: worker and connection limits, open transactions that hold cleanup back, results the application
//! reads slowly and row-lock waits. Pure functions of the snapshot's waits, pressure signals and
//! resource samples.

pub(crate) use crate::Finding;
#[cfg(test)]
pub(crate) use crate::{Pressure, SnapshotDraft as Snapshot};
pub(crate) use culprit_model::engine_access::EngineAccess;

#[cfg(test)]
pub(crate) use culprit_model::finding::Confidence;
#[cfg(test)]
pub(crate) use culprit_model::waits::WaitClass;
#[cfg(test)]
pub(crate) use culprit_model::{
    format,
    resources::{SignalStatus, SignalUnit},
};

pub(crate) mod health;
pub(crate) mod held_cleanup;
pub(crate) mod network_wait;
#[cfg(test)]
mod resource_accounting_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod words;
pub(crate) mod worker_pressure;

pub(crate) use held_cleanup::HeldCleanupCheck;
#[cfg(test)]
pub(crate) use held_cleanup::held_cleanup;
pub(crate) use network_wait::NetworkWaitCheck;
#[cfg(test)]
pub(crate) use network_wait::network_wait;
pub(crate) use worker_pressure::WorkerPressureCheck;
#[cfg(test)]
pub(crate) use worker_pressure::worker_pressure;

#[cfg(test)]
pub(crate) fn checkpoint_pressure(snapshot: &Snapshot) -> Vec<Finding> {
    super::test_own_run(&culprit_postgres_knowledge::checkpoint_pressure::DECLARATION, snapshot)
}

#[cfg(test)]
pub(crate) fn compile_pressure(snapshot: &Snapshot) -> Vec<Finding> {
    super::test_own_run(&culprit_mssql::pressure_checks::compile_pressure::DECLARATION, snapshot)
}

#[cfg(test)]
pub(crate) fn memory_grant(snapshot: &Snapshot) -> Vec<Finding> {
    super::test_own_run(&culprit_mssql::memory_grant::DECLARATION, snapshot)
}

#[cfg(test)]
pub(crate) fn memory_queue(snapshot: &Snapshot) -> Vec<Finding> {
    super::test_own_run(&culprit_mssql::memory_queue::DECLARATION, snapshot)
}

#[cfg(test)]
pub(crate) fn tier_limit(snapshot: &Snapshot) -> Vec<Finding> {
    crate::analysis::checks::test_own_run(&culprit_mssql::pressure_checks::tier_limit::DECLARATION, snapshot)
}

#[cfg(test)]
pub(crate) fn row_lock_waits(snapshot: &Snapshot) -> Vec<Finding> {
    super::test_own_run(&culprit_mysql_knowledge::checks::ROW_LOCK_WAITS, snapshot)
}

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
        ..Signal::new(key, key, milliseconds, SignalUnit::Milliseconds, culprit_model::SignalScope::Cumulative)
    }
}

/// The server started `hours` ago. SQL Server's readers give no time of the server, and each total brings its own start.
#[cfg(test)]
fn started(mut snapshot: Snapshot, hours: f64) -> Snapshot {
    use culprit_check_kit::test_support::counted_for;
    use culprit_model::{CounterStart, SignalScope, resources::Pressure};
    let mssql = snapshot.server.engine == culprit_portable_roster::engine_ids::MSSQL;
    let taken_at = snapshot.taken_at.clone();
    let Pressure { uptime_hours, signals, .. } = &mut snapshot.pressure.get_or_insert_default().base;
    *uptime_hours = (!mssql).then_some(hours);
    for signal in signals.iter_mut().filter(|signal| mssql && signal.scope != SignalScope::Now) {
        signal.scope = SignalScope::Cumulative;
        signal.counted_from = counted_for(hours, &taken_at, CounterStart::ServerStart);
    }
    snapshot
}

/// Normalize counters and their periods before checks; queue/cleanup grades then follow the final findings.
pub(crate) use health::{grade_findings, grade_on_evidence_in};

pub(crate) fn graded_declarations() -> Vec<&'static culprit_check_kit::CheckDecl> {
    super::builtins().map(|check| check.declaration()).filter(|decl| decl.graded_signal.is_some()).collect()
}
