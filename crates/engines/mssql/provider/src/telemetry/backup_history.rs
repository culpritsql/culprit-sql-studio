//! Open and settle the bounded SQL Server backup-history read on its held native session.
use crate::{
    SourceReadMetrics,
    conn::Pool,
    read::{NativeRead, ReadSession},
};
use culprit_model::Result;
#[cfg(test)]
use culprit_mssql_knowledge::backup_history::MAX_ROWS;
use culprit_mssql_knowledge::backup_history::{
    BackupHistoryFrame,
    reads::{self, Capture},
};
use culprit_protocol::{CollectionBudget, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(requested, reads::bounded_budget(requested))
}
pub type BackupHistoryCapture =
    Box<dyn culprit_read::NativeFrozenCapture<Frame = BackupHistoryFrame, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<BackupHistoryCapture> {
    let budget = bounded_budget(budget);
    budget.validate()?;
    let io = ReadSession::collection(pool, budget.clone())?;
    Ok(Box::new(BackupHistoryReader::new(io, host, port, budget.max_snapshot_rows)))
}

struct BackupHistoryReader<R> {
    io: R,
    capture: Capture,
}
impl<R: NativeRead> BackupHistoryReader<R> {
    fn new(io: R, host: String, port: u16, limit: u32) -> Self {
        Self { io, capture: Capture::new(host, port, limit) }
    }
}

#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for BackupHistoryReader<R> {
    type Frame = BackupHistoryFrame;
    type Work = SourceReadMetrics;

    async fn observe(&mut self) -> Result<BackupHistoryFrame> {
        self.capture.observe(&mut self.io).await
    }
    async fn verify(&mut self) -> Result<bool> {
        self.capture.verify(&mut self.io).await
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

#[cfg(test)]
mod tests;
