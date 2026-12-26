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
pub(crate) fn open(
    pool: Arc<Pool>,
    read: &CaptureRead,
    selection: ManagedInstanceSelection,
) -> Result<ManagedInstanceCapture> {
    let io = Session::collection(pool, selection.budget().clone())?.answering(read);
    Ok(Box::new(Reader { io, capture: Capture::new(selection), steps: Steps::default() }))
}
struct Reader<R: NativeStreamRead> {
    io: R,
    capture: Capture,
    steps: Steps,
}

#[async_trait]
impl<R: NativeStreamRead> NativeFrozenCapture for Reader<R> {
    type Frame = ManagedInstanceHistoryFrame;
    type Work = crate::SourceReadMetrics;
    async fn observe(&mut self) -> Result<Self::Frame> {
        let steps = &mut self.steps;
        steps.begin(ReadStep::Describe);
        let rows = async |io: &mut R, query| {
            steps.complete();
            steps.begin(ReadStep::Page);
            native::read_rows(io, query).await
        };
        let frame = self.capture.observe(&mut self.io, rows).await;
        self.steps.settled(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        self.steps.begin(ReadStep::Recheck);
        let unchanged = self.capture.verify(&mut self.io).await;
        self.steps.settled(unchanged)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<Self::Work> {
        self.io.source_metrics()
    }
    fn stopped_read(&self) -> Option<StoppedRead> {
        Some(self.steps.stopped_read(self.io.session_end()))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.steps.stop();
        self.io.close().await
    }
}
#[cfg(test)]
pub(super) mod tests;
