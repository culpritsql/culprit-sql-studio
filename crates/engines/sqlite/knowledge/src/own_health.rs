//! SQLite's part of the health of a database: the space that its WAL file occupies.

use crate::evidence::SqliteFact;
use culprit_check_kit::own_health::OwnHealth;
use culprit_model::{format, t};

impl OwnHealth for SqliteFact {
    fn health_text(&self) -> Option<String> {
        let allocated = match self.file_health()?.wal_bytes {
            Some(bytes) => t!("view.health.sqlite_wal", size = format::bytes(bytes)),
            None => t!("view.health.sqlite_wal_unknown"),
        };
        Some([allocated, t!("view.health.sqlite_wal_limit")].join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{file::SqliteFileHealth, foreign_keys::BrokenForeignKeys};

    #[test]
    fn the_wal_file_is_about_health_and_a_broken_key_is_not() {
        let said = |wal_bytes| {
            SqliteFact::FileHealth(Box::new(SqliteFileHealth { wal_bytes, before: None })).health_text().unwrap()
        };
        let limit = "Allocation does not measure uncheckpointed work.";
        assert_eq!(
            said(Some(4096.0)),
            format!("SQLite WAL allocation when scanned: {}. {limit}", format::bytes(4096.0))
        );
        assert_eq!(said(None), format!("SQLite WAL allocation when scanned: unknown. {limit}"));
        assert!(SqliteFact::BrokenForeignKeys(Box::<BrokenForeignKeys>::default()).health_text().is_none());
    }
}
