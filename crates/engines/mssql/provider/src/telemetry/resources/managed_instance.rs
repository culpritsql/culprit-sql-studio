//! Dispatch bounded native batches and keep accounting and shutdown on the held session.
use super::*;
#[cfg(test)]
use crate::instance;
use crate::{read::NativeStreamRead, resources::managed_instance as native};
#[cfg(test)]
use culprit_model::ErrorCode;
use culprit_mssql_knowledge::resources::managed_instance::ManagedInstanceHistoryFrame;
#[cfg(test)]
use culprit_mssql_knowledge::resources::managed_instance::{bounded_budget, row_limit};
use culprit_mssql_knowledge::resources::reads::history::managed_instance::capture::Capture;
pub use culprit_mssql_knowledge::resources::reads::history::managed_instance::capture::ManagedInstanceSelection;
use culprit_read::NativeFrozenCapture;

pub type ManagedInstanceCapture =
    Box<dyn NativeFrozenCapture<Frame = ManagedInstanceHistoryFrame, Work = crate::SourceReadMetrics>>;
pub(crate) fn open(pool: Arc<Pool>, selection: ManagedInstanceSelection) -> Result<ManagedInstanceCapture> {
    let io = Session::collection(pool, selection.budget().clone())?;
    Ok(Box::new(Reader { io, capture: Capture::new(selection) }))
}
struct Reader<R: NativeStreamRead> {
    io: R,
    capture: Capture,
}

#[async_trait]
impl<R: NativeStreamRead> NativeFrozenCapture for Reader<R> {
    type Frame = ManagedInstanceHistoryFrame;
    type Work = crate::SourceReadMetrics;
    async fn observe(&mut self) -> Result<Self::Frame> {
        self.capture.observe(&mut self.io, native::read_rows).await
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
pub(super) mod tests;
