//! Bind an admitted snapshot's settings cohort to its recorded database.
use crate::SnapshotDraft as Snapshot;

use culprit_postgres_knowledge::settings::cohort::{PostgresConfigurationAdvice, PostgresSettingsRead};

impl Snapshot {
    /// Only this provider's explicit cohort can qualify primary-maintenance settings. The display list,
    /// the probe's standby setting and the collector's read-only session are independent observations.
    pub fn postgres_configuration(&self) -> Option<PostgresConfigurationAdvice> {
        if self.server.engine != culprit_portable_roster::engine_ids::POSTGRES {
            return None;
        }
        Some(PostgresSettingsRead::advice(crate::facts::postgres::scan::settings(self), self.identity.as_ref()))
    }
}

#[cfg(test)]
mod tests;
