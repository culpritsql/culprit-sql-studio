use culprit_model::EngineOwners;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{file::SqliteFileHealth, foreign_keys::BrokenForeignKeys};

/// Closed catalog of SQLite facts.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum SqliteFact {
    FileHealth(Box<SqliteFileHealth>),
    BrokenForeignKeys(Box<BrokenForeignKeys>),
}

impl SqliteFact {
    pub fn file_health(&self) -> Option<&SqliteFileHealth> {
        match self {
            Self::FileHealth(health) => Some(health),
            Self::BrokenForeignKeys(_) => None,
        }
    }

    /// The row IDs of a broken key can be values of the table. The other fact has only counts and sizes of the file.
    pub fn withhold_row_ids(&mut self) {
        if let Self::BrokenForeignKeys(broken) = self {
            broken.keys.iter_mut().for_each(|key| key.row_ids.clear());
        }
    }

    pub fn singleton_envelope(&self) -> (&'static str, culprit_model::MeasurementScope) {
        let source = match self {
            Self::FileHealth(_) => crate::reads::WAL_FILE,
            Self::BrokenForeignKeys(_) => crate::reads::FOREIGN_KEY_CHECK,
        };
        (source, culprit_model::MeasurementScope::Database)
    }

    pub fn is_operational_health(&self) -> bool {
        self.file_health().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foreign_keys::BrokenForeignKey;

    #[test]
    fn sqlite_file_health_fact_is_operational_health() {
        let fact = SqliteFact::FileHealth(Box::new(SqliteFileHealth { wal_bytes: Some(4096.0), before: None }));
        assert!(fact.is_operational_health());
        assert!(
            !SqliteFact::BrokenForeignKeys(Box::default()).is_operational_health(),
            "the rows say nothing of health"
        );
    }

    #[test]
    fn a_broken_key_keeps_its_count_and_not_its_row_ids() {
        let key = BrokenForeignKey {
            table: "orders".into(),
            columns: vec!["customer_id".into()],
            parent: "customers".into(),
            rows: 2,
            more: false,
            row_ids: vec!["7".into(), "8".into()],
        };
        let mut fact = SqliteFact::BrokenForeignKeys(Box::new(BrokenForeignKeys { keys: vec![key.clone()] }));
        fact.withhold_row_ids();
        let withheld = BrokenForeignKey { row_ids: vec![], ..key };
        assert_eq!(fact, SqliteFact::BrokenForeignKeys(Box::new(BrokenForeignKeys { keys: vec![withheld] })));
    }
}
