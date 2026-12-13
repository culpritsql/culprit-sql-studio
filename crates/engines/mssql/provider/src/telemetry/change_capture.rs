//! Bind the CDC or change-feed read to its original native session and settle it there.
use crate::{
    conn::Pool,
    read::{NativeRead, ReadSession},
};
use culprit_model::Result;
use culprit_mssql_knowledge::operations::{
    change_capture::{ChangeCaptureFrame, MssqlChangeCaptureFamily},
    reads::change_capture::{self, Capture},
};
use culprit_protocol::{CollectionBudget, SourceShutdown};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    ReadSession::budget_including_setup(requested, change_capture::bounded_budget(requested))
}
pub type ChangeCapture = Box<dyn NativeFrozenCapture<Frame = ChangeCaptureFrame, Work = crate::SourceReadMetrics>>;
pub(crate) fn open(
    pool: Arc<Pool>,
    family: MssqlChangeCaptureFamily,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> Result<ChangeCapture> {
    let budget = bounded_budget(budget);
    let capture = Capture::new(family, budget.max_snapshot_rows, host, port);
    let io = ReadSession::collection(pool, budget)?;
    Ok(Box::new(ChangeCaptureReader { io, capture }))
}
struct ChangeCaptureReader<R: NativeRead> {
    io: R,
    capture: Capture,
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for ChangeCaptureReader<R> {
    type Frame = ChangeCaptureFrame;
    type Work = crate::SourceReadMetrics;
    async fn observe(&mut self) -> Result<ChangeCaptureFrame> {
        self.capture.observe(&mut self.io).await
    }
    async fn verify(&mut self) -> Result<bool> {
        self.capture.verify(&mut self.io).await
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<Self::Work> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
#[cfg(test)]
mod tests;
