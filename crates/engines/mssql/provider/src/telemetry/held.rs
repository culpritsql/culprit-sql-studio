//! Dispatch through an owned activity transport and report work from the same session.
use crate::{
    SourceReadMetrics,
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    conn::Pool,
    read::{NativeRead, ReadSession, steps::Steps},
};
use culprit_model::{
    Result,
    error::{ReadStep, StoppedRead},
};
use culprit_mssql_knowledge::activity::reads::held::telemetry::{HeldCapture, HeldRequest};
use culprit_mssql_knowledge::capture_recipes::CaptureRead;
use culprit_protocol::{CollectionBudget, SourceShutdown};
use culprit_read::{NativeFrozenCapture, NativeProfileGuard};
use std::sync::Arc;

pub(super) fn open(
    pool: Arc<Pool>,
    requested: &CollectionBudget,
    budget: CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<ActivityReader<ReadSession>> {
    let budget = crate::capture_budgets::approved(profile.is_some(), requested, budget)?;
    let options = ReadOptions { budget, identity: IdentityDetail::Endpoint };
    match profile {
        Some(guard) => crate::activity::open_profiled_collection(pool, options, host, port, guard),
        None => crate::activity::open_collection(pool, options, host, port),
    }
}

pub type DeclaredCapture<D> = Box<dyn NativeFrozenCapture<Frame = <D as HeldRequest>::Frame, Work = SourceReadMetrics>>;

/// The row carries the budget, and the request carries everything else that differs between reads.
pub(crate) fn open_declared<D: HeldRequest + 'static>(
    pool: Arc<Pool>,
    read: &CaptureRead,
    request: D,
    requested: &CollectionBudget,
    host: String,
    port: u16,
    profile: Option<NativeProfileGuard>,
) -> Result<DeclaredCapture<D>> {
    let budget = crate::capture_budgets::bind(read.limit, requested);
    let reader = open(pool, requested, budget, host, port, profile)?;
    Ok(Box::new(Reader::new(reader, request)))
}

pub(crate) struct Reader<R, D: HeldRequest> {
    capture: HeldCapture<R, D>,
    steps: Steps,
}
impl<R: NativeRead, D: HeldRequest> Reader<R, D> {
    pub(crate) fn new(reader: ActivityReader<R>, request: D) -> Self {
        Self { capture: HeldCapture::new(reader, request), steps: Steps::default() }
    }
}
#[async_trait::async_trait]
impl<R: NativeRead, D: HeldRequest> NativeFrozenCapture for Reader<R, D> {
    type Frame = D::Frame;
    type Work = SourceReadMetrics;
    async fn observe(&mut self) -> Result<Self::Frame> {
        // One observation is one page: its rows, after a look at the load where a read needs one.
        self.steps.begin(ReadStep::Page);
        let frame = self.capture.observe().await;
        self.steps.settled(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        self.steps.begin(ReadStep::Recheck);
        let unchanged = self.capture.verify().await;
        self.steps.settled(unchanged)
    }
    fn query_count(&self) -> u32 {
        self.capture.session().queries()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.capture.session().source_metrics()
    }
    fn stopped_read(&self) -> Option<StoppedRead> {
        Some(self.steps.stopped_read(self.capture.session().session_end()))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.steps.stop();
        self.capture.close().await
    }
}

#[cfg(test)]
pub(super) mod tests;
