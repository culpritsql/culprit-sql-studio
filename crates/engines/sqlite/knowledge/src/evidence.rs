use culprit_model::{EngineOwners, MeasurementScope};
use culprit_protocol::{SamplePayload, declared_reads::RowsOfReads};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{file::SqliteFileHealth, foreign_keys::BrokenForeignKeys, reads::every_read};

macro_rules! declare_facts {
    (
        rest { $($rest:tt)* }
        shared { $($shared:tt)* }
        own { $($dataset:ident = $read:ty => $fact:ident($row:ty);)* }
    ) => {
        /// Closed catalog of SQLite facts. A scan has the first ones, and the others are rows of the table of reads.
        #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
        #[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
        #[derive(EngineOwners)]
        #[engine_owners(api = culprit_model, fixed = crate::ID)]
        pub enum SqliteFact {
            FileHealth(Box<SqliteFileHealth>),
            BrokenForeignKeys(Box<BrokenForeignKeys>),
            $($fact(Box<$row>),)*
        }
    };
}
every_read! { declare_facts }

impl SqliteFact {
    pub fn file_health(&self) -> Option<&SqliteFileHealth> {
        if let Self::FileHealth(health) = self { Some(health) } else { None }
    }

    pub fn broken_foreign_keys(&self) -> Option<&BrokenForeignKeys> {
        if let Self::BrokenForeignKeys(broken) = self { Some(broken) } else { None }
    }

    /// No row of a file opens an incident.
    pub fn incident_extent(&self) -> culprit_check_kit::incident_limit::Extent {
        culprit_check_kit::incident_limit::Extent::default()
    }

    /// The row IDs of a broken key can be values of the table. The other fact has only counts and sizes of the file.
    pub fn withhold_row_ids(&mut self) {
        if let Self::BrokenForeignKeys(broken) = self {
            broken.keys.iter_mut().for_each(|key| key.row_ids.clear());
        }
    }

    /// The one place that the fact has in a scan. `None` for a row of a read.
    pub fn singleton_envelope(&self) -> Option<(&'static str, MeasurementScope)> {
        let source = match self {
            Self::FileHealth(_) => crate::reads::WAL_FILE,
            Self::BrokenForeignKeys(_) => crate::reads::FOREIGN_KEY_CHECK,
            #[allow(unreachable_patterns, reason = "The table of reads can have no dataset of SQLite's own")]
            _ => return None,
        };
        Some((source, MeasurementScope::Database))
    }
}

impl SamplePayload for SqliteFact {
    fn sample_scope(&self) -> MeasurementScope {
        self.read_row().map_or(MeasurementScope::Database, |row| row.scope())
    }

    fn valid_sample_from(&self, source: &str) -> bool {
        self.is_read_from(source)
    }

    fn matches_sample_key(&self, key: &str) -> bool {
        self.is_read_as(key)
    }

    fn is_named_by_its_read(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foreign_keys::BrokenForeignKey;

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
