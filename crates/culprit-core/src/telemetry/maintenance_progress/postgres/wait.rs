//! Native concurrent-index waiting phases establish the maintenance request as the waiter.
use super::*;

pub use culprit_postgres_knowledge::maintenance_progress::{PostgresIndexBuildWait, PostgresIndexWaitPhase};

impl PostgresMaintenanceProgressObservation {
    pub(crate) fn matches_waiter(&self, focus: &ActivityRequestFocus) -> bool {
        focus.target.engine() == crate::engine_ids::POSTGRES
            && self.actor == focus.original.key
            && self.statement.as_ref() == Some(&focus.statement_identity)
            && PostgresSessionContext::client_database_oid(&focus.original) == Some(&self.database_oid)
            && self.postgres_index_wait().is_some()
    }

    /// Classifies an original native point; it grants no lock-owner, duration or completion authority.
    pub fn postgres_index_wait(&self) -> Option<PostgresIndexBuildWait> {
        if !self.is_valid() {
            return None;
        }
        let PostgresMaintenanceWork::IndexBuild { progress } = &self.work else { return None };
        let phase = PostgresIndexWaitPhase::from_native(self.command, &self.phase)?;
        Some(PostgresIndexBuildWait {
            phase,
            unresolved_locker_pid: progress.current_locker_pid.as_ref().filter(|pid| pid.as_str() != "0").cloned(),
        })
    }
}
