//! A selected read owns its native file and transaction through rollback and connection close.
use crate::{
    execution::FileExecution,
    file::FileIdentity,
    read::{FileAccounting, FileReader},
};
use culprit_model::{Result, UtcInstant};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{CollectionBudget, CollectionStop, SnapshotRecheck, SnapshotScope, SourceShutdown};
use culprit_read::{NativePagedCapture, ReadBatch};
use culprit_sqlite_knowledge::{
    reads::Read,
    selected::{SelectedHeader, SelectedRow},
};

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
    Ready(FileExecution),
    Observed(FileBatch),
    Reading(FileBatch),
    Drained(FileReceipt),
    Finished,
}

impl CaptureReader {
    pub(crate) fn new(reader: FileReader, read: &'static Read, budget: &CollectionBudget) -> Result<Self> {
        let read = FileExecution::new(read, budget)?;
        Ok(Self { reader, accounting: FileAccounting::new(read.query_limit()), phase: CapturePhase::Ready(read) })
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
        let captured = read.execute(&self.reader, self.accounting.clone()).await?;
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

    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        Some(self.accounting.stopped_read())
    }

    async fn close(&mut self) -> SourceShutdown {
        self.phase = CapturePhase::Finished;
        self.reader.shutdown()
    }
}

#[cfg(test)]
mod tests;
