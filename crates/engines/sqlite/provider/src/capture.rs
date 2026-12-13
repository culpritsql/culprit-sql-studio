//! A selected read owns its native file and transaction through rollback and connection close.
use crate::{
    file::FileIdentity,
    native::state::capture,
    read::{FileAccounting, FileReader},
};
use culprit_model::{DatabaseIdentity, Result};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};
use culprit_sqlite_knowledge::{
    reads::FileDataset,
    selected::{SelectedRead, Selection},
};
use std::time::Duration;

pub struct CapturedSelection {
    pub database: DatabaseIdentity,
    pub source: &'static str,
    pub selection: Selection,
}

pub struct CaptureReader {
    reader: FileReader,
    phase: CapturePhase,
    accounting: FileAccounting,
}

enum CapturePhase {
    Ready(SelectedRead),
    Observed(FileIdentity),
    Finished,
}

impl CaptureReader {
    pub(crate) fn new(reader: FileReader, dataset: FileDataset, budget: &CollectionBudget) -> Result<Self> {
        let read = SelectedRead::new(dataset, budget)?;
        Ok(Self {
            reader,
            accounting: FileAccounting::new(read.budget().max_queries),
            phase: CapturePhase::Ready(read),
        })
    }

    pub async fn observe(&mut self) -> Result<CapturedSelection> {
        let CapturePhase::Ready(read) = std::mem::replace(&mut self.phase, CapturePhase::Finished) else {
            return Err(CollectionStop::InvalidPage.error());
        };
        let path = self.reader.path().to_path_buf();
        let identity = tokio::task::spawn_blocking(move || FileIdentity::read(&path))
            .await
            .map_err(|_| crate::task_stopped())??;
        let source = read.source();
        let timeout = Duration::from_millis(read.budget().statement_timeout_ms.into());
        let captured = self
            .reader
            .with_accounting(timeout, self.accounting.clone(), move |conn, path, accounting| {
                capture(conn, path, identity, read, accounting)
            })
            .await?;
        let database = captured.identity.database.clone();
        self.phase = CapturePhase::Observed(captured.identity);
        Ok(CapturedSelection { database, source, selection: captured.selection })
    }

    pub fn file_unchanged(&self) -> bool {
        matches!(&self.phase, CapturePhase::Observed(identity) if identity.unchanged(self.reader.path()))
    }

    pub fn query_count(&self) -> u32 {
        self.accounting.snapshot().0
    }

    pub fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.accounting.snapshot().1
    }

    pub fn shutdown(&self) -> SourceShutdown {
        self.reader.shutdown()
    }
}
