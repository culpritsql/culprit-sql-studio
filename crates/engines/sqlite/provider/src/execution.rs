//! Execute a selected file read under a single deadline and native row budget.
//! The evidence owner validates the separately bounded result before publication.

use crate::{
    file::FileIdentity,
    native::{self, CatalogReader},
    read::{FileAccounting, FileReader},
};
use culprit_model::{Counter, Result};
use culprit_protocol::CollectionBudget;
use culprit_sqlite_knowledge::{
    reads::FileDataset,
    selected::{SelectedRead, Selection},
};
use rusqlite::Connection;
use std::{path::Path, time::Duration};

const METADATA_TIMEOUT_MS: u32 = 250;

fn metadata_timeout_ms(caller: &CollectionBudget) -> u32 {
    METADATA_TIMEOUT_MS.min(caller.statement_timeout_ms).min(caller.total_timeout_ms)
}

pub(crate) struct FileExecution {
    read: SelectedRead,
    native_budget: CollectionBudget,
}

pub(crate) struct Captured {
    pub(crate) identity: FileIdentity,
    pub(crate) selection: Selection,
}

impl FileExecution {
    pub(crate) fn new(dataset: FileDataset, caller: &CollectionBudget) -> Result<Self> {
        caller.validate()?;
        let read = SelectedRead::new(dataset)?;
        let native_budget = CollectionBudget { statement_timeout_ms: metadata_timeout_ms(caller), ..caller.clone() };
        Ok(Self { read, native_budget })
    }

    pub(crate) fn query_limit(&self) -> u32 {
        self.native_budget.max_queries
    }

    pub(crate) async fn execute(self, reader: &FileReader, accounting: FileAccounting) -> Result<Captured> {
        let path = reader.path().to_path_buf();
        let identity = tokio::task::spawn_blocking(move || FileIdentity::read(&path))
            .await
            .map_err(|_| crate::task_stopped())??;
        let timeout = Duration::from_millis(self.native_budget.statement_timeout_ms.into());
        reader
            .with_accounting(timeout, accounting, move |conn, path, accounting| {
                self.capture(conn, path, identity, accounting)
            })
            .await
    }

    fn capture(
        self,
        conn: &mut Connection,
        path: &Path,
        identity: FileIdentity,
        accounting: FileAccounting,
    ) -> Result<Captured> {
        identity.bound_to(conn, path)?;
        let tx = accounting.statement("BEGIN DEFERRED", &Default::default(), || {
            conn.transaction().map_err(|error| crate::map_error(&error))
        })?;
        let result = (|| {
            let mut reader = CatalogReader::new(&tx, &self.native_budget, accounting.clone());
            let captured = self.read.capture(&mut reader, &identity.database, &self.native_budget, || {
                native::wal_bytes(path).map(Counter::new)
            })?;
            identity.bound_to(&tx, path)?;
            Ok::<_, culprit_model::Error>(captured)
        })();
        let rollback = accounting
            .cleanup("ROLLBACK", &Default::default(), || tx.rollback().map_err(|error| crate::map_error(&error)));
        let captured = result?;
        rollback?;
        Ok(Captured { identity, selection: captured })
    }
}

#[cfg(test)]
mod tests {
    use super::{FileDataset, FileExecution, metadata_timeout_ms};
    use culprit_protocol::CollectionBudget;
    use culprit_sqlite_knowledge::reads;

    #[test]
    fn native_metadata_reads_are_capped_by_the_file_policy_and_both_caller_deadlines() {
        let mut budget = CollectionBudget::upper_limits();
        assert_eq!(metadata_timeout_ms(&budget), 250);
        budget.statement_timeout_ms = 25;
        assert_eq!(metadata_timeout_ms(&budget), 25);
        budget.total_timeout_ms = 10;
        assert_eq!(metadata_timeout_ms(&budget), 10);
        assert!(FileExecution::new(FileDataset::Tables, &budget).is_err());
    }

    #[test]
    fn selected_capture_keeps_native_clock_rows_separate_from_the_publication_limit() {
        let budget = CollectionBudget::default();
        let selected = FileExecution::new(FileDataset::Operational, &budget).unwrap();
        let read = reads::selected_read(FileDataset::Operational).unwrap();
        assert_eq!(selected.read.source(), read.source);
        let publication = read.publication_budget(&selected.native_budget).unwrap();
        assert_eq!(publication.max_snapshot_rows, 1);
        assert_eq!(selected.native_budget.max_snapshot_rows, budget.max_snapshot_rows);
        assert_eq!(selected.native_budget.statement_timeout_ms, publication.statement_timeout_ms);
        assert_eq!(selected.native_budget.total_bytes, budget.total_bytes);
        assert!(FileExecution::new(FileDataset::Integrity, &budget).is_err());
    }

    #[test]
    fn one_execution_preserves_every_stricter_caller_limit_and_only_caps_its_deadline() {
        let caller = CollectionBudget {
            max_snapshot_rows: 17,
            page_rows: 7,
            max_queries: 23,
            statement_timeout_ms: 20,
            total_timeout_ms: 33,
            ..CollectionBudget::default()
        };
        let request = FileExecution::new(FileDataset::Settings, &caller).unwrap();
        assert_eq!(request.native_budget, caller);
        let publication =
            reads::selected_read(FileDataset::Settings).unwrap().publication_budget(&request.native_budget).unwrap();
        assert_eq!(publication, CollectionBudget { max_snapshot_rows: 6, page_rows: 6, ..caller.clone() });

        let wider = CollectionBudget { statement_timeout_ms: 500, total_timeout_ms: 750, ..caller };
        let wide = FileExecution::new(FileDataset::Tables, &wider).unwrap();
        assert_eq!(wide.native_budget, CollectionBudget { statement_timeout_ms: 250, ..wider });
    }
}
