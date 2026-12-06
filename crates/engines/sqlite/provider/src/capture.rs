//! A selected read owns its native file and transaction through rollback and connection close.
use crate::{
    file::FileIdentity,
    native::state::capture,
    read::{FileAccounting, FileReader},
};
use culprit_core::telemetry::ReadWorkMetrics;
use culprit_model::{DatabaseIdentity, Result};
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use culprit_sqlite_knowledge::{
    file::METADATA_TIMEOUT_MS,
    reads::{self, FileDataset},
    selected::Selection,
};
use std::{path::PathBuf, time::Duration};

pub struct CapturedSelection {
    pub database: DatabaseIdentity,
    pub source: &'static str,
    pub selection: Selection,
}

pub struct CaptureReader {
    reader: FileReader,
    path: PathBuf,
    read: &'static reads::Read,
    budget: CollectionBudget,
    accounting: FileAccounting,
    identity: Option<FileIdentity>,
}

impl CaptureReader {
    pub(crate) fn new(
        reader: FileReader,
        path: PathBuf,
        dataset: FileDataset,
        budget: &CollectionBudget,
    ) -> Result<Self> {
        budget.validate()?;
        let read = reads::selected_read(dataset).ok_or_else(|| CollectionStop::InvalidPage.error())?;
        Ok(Self {
            reader,
            path,
            read,
            budget: budget.clone(),
            accounting: FileAccounting::new(budget.max_queries),
            identity: None,
        })
    }

    pub async fn observe(&mut self) -> Result<CapturedSelection> {
        let path = self.path.clone();
        let identity = tokio::task::spawn_blocking(move || FileIdentity::read(&path))
            .await
            .map_err(|_| crate::task_stopped())??;
        let dataset = self.read.dataset;
        let budget = self.budget.clone();
        let captured = self
            .reader
            .with_accounting(metadata_timeout(&budget), self.accounting.clone(), move |conn, path, accounting| {
                capture(conn, path, identity, dataset, &budget, accounting)
            })
            .await?;
        let database = captured.identity.database.clone();
        self.identity = Some(captured.identity);
        Ok(CapturedSelection { database, source: self.read.source, selection: captured.selection })
    }

    pub fn file_unchanged(&self) -> bool {
        self.identity.as_ref().is_some_and(|identity| identity.unchanged(&self.path))
    }

    pub fn query_count(&self) -> u32 {
        self.accounting.snapshot().0
    }

    pub fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.accounting.snapshot().1
    }

    pub fn shutdown(&self) -> SourceShutdown {
        self.reader.shutdown()
    }
}

fn metadata_timeout(budget: &CollectionBudget) -> Duration {
    Duration::from_millis(METADATA_TIMEOUT_MS.min(budget.statement_timeout_ms).min(budget.total_timeout_ms).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_metadata_reads_are_capped_by_the_file_policy_and_both_caller_deadlines() {
        let mut budget = CollectionBudget::upper_limits();
        assert_eq!(metadata_timeout(&budget), Duration::from_millis(250));
        budget.statement_timeout_ms = 25;
        assert_eq!(metadata_timeout(&budget), Duration::from_millis(25));
        budget.total_timeout_ms = 10;
        assert_eq!(metadata_timeout(&budget), Duration::from_millis(10));
    }
}
