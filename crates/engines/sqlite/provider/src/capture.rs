//! A selected read owns its native file and transaction through rollback and connection close.
use crate::{
    file::FileIdentity,
    native::state::capture,
    read::{FileAccounting, FileReader},
};
use culprit_model::{Result, UtcInstant};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{CollectionBudget, CollectionStop, SnapshotRecheck, SnapshotScope, SourceShutdown};
use culprit_read::{NativePagedCapture, ReadBatch};
use culprit_sqlite_knowledge::{
    reads::FileDataset,
    selected::{SelectedHeader, SelectedRead, SelectedRow},
};
use std::time::Duration;

struct FileReceipt {
    identity: FileIdentity,
    until: UtcInstant,
    scope: SnapshotScope,
}

struct FileBatch {
    rows: Vec<SelectedRow>,
    receipt: FileReceipt,
}

pub struct CaptureReader {
    reader: FileReader,
    phase: CapturePhase,
    accounting: FileAccounting,
}

enum CapturePhase {
    Ready(SelectedRead),
    Observed(FileBatch),
    Reading(FileBatch),
    Drained(FileReceipt),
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

    fn take_phase(&mut self) -> CapturePhase {
        std::mem::replace(&mut self.phase, CapturePhase::Finished)
    }
}

#[async_trait::async_trait]
impl NativePagedCapture for CaptureReader {
    type Header = SelectedHeader;
    type Row = SelectedRow;
    type Settings = std::convert::Infallible;
    type Work = ClientReadMetrics;

    async fn describe(&mut self) -> Result<SelectedHeader> {
        let CapturePhase::Ready(read) = self.take_phase() else {
            return Err(CollectionStop::InvalidPage.error());
        };
        let path = self.reader.path().to_path_buf();
        let identity = tokio::task::spawn_blocking(move || FileIdentity::read(&path))
            .await
            .map_err(|_| crate::task_stopped())??;
        let timeout = Duration::from_millis(read.budget().statement_timeout_ms.into());
        let captured = self
            .reader
            .with_accounting(timeout, self.accounting.clone(), move |conn, path, accounting| {
                capture(conn, path, identity, read, accounting)
            })
            .await?;
        let selection = captured.selection;
        self.phase = CapturePhase::Observed(FileBatch {
            rows: selection.rows,
            receipt: FileReceipt { identity: captured.identity, until: selection.until, scope: selection.scope },
        });
        Ok(selection.header)
    }

    async fn begin(&mut self) -> Result<()> {
        let CapturePhase::Observed(batch) = self.take_phase() else {
            return Err(CollectionStop::InvalidPage.error());
        };
        self.phase = CapturePhase::Reading(batch);
        Ok(())
    }

    async fn next_batch(&mut self) -> Result<ReadBatch<SelectedRow>> {
        let CapturePhase::Reading(batch) = self.take_phase() else {
            return Err(CollectionStop::InvalidPage.error());
        };
        self.phase = CapturePhase::Drained(batch.receipt);
        Ok(ReadBatch { rows: batch.rows, complete: true })
    }

    async fn recheck(&mut self) -> Result<SnapshotRecheck<Self::Settings>> {
        let CapturePhase::Drained(receipt) = self.take_phase() else {
            return Err(CollectionStop::InvalidPage.error());
        };
        Ok(SnapshotRecheck {
            unchanged: receipt.identity.unchanged(self.reader.path()),
            observed_until: receipt.until.as_str().into(),
            scopes: vec![receipt.scope],
            execution: None,
            settings_context: None,
        })
    }

    fn query_count(&self) -> u32 {
        self.accounting.snapshot().0
    }

    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.accounting.snapshot().1
    }

    async fn close(&mut self) -> SourceShutdown {
        self.phase = CapturePhase::Finished;
        self.reader.shutdown()
    }
}
