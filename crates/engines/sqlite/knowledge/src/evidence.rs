use culprit_model::EngineOwners;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::file::SqliteFileHealth;

/// Closed catalog of SQLite facts.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum SqliteFact {
    FileHealth(Box<SqliteFileHealth>),
}

impl SqliteFact {
    pub fn file_health(&self) -> &SqliteFileHealth {
        let Self::FileHealth(health) = self;
        health
    }

    pub fn file_health_mut(&mut self) -> &mut SqliteFileHealth {
        let Self::FileHealth(health) = self;
        health
    }

    pub fn singleton_envelope(&self) -> (&'static str, culprit_model::MeasurementScope) {
        (crate::reads::WAL_FILE, culprit_model::MeasurementScope::Database)
    }

    pub fn is_operational_health(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_file_health_fact_is_operational_health() {
        let fact = SqliteFact::FileHealth(Box::new(SqliteFileHealth { wal_bytes: Some(4096.0), before: None }));
        assert!(fact.is_operational_health());
    }
}
