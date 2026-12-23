//! Dispatch through an owned activity transport and report work from the same session.
use crate::{
    SourceReadMetrics,
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    conn::Pool,
    read::{NativeRead, ReadSession, invalid_data},
};
use culprit_model::Result;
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
    if profile.is_some() && budget != *requested {
        return Err(invalid_data());
    }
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

pub(super) struct Reader<R, D: HeldRequest>(HeldCapture<R, D>);
impl<R: NativeRead, D: HeldRequest> Reader<R, D> {
    pub(super) fn new(reader: ActivityReader<R>, request: D) -> Self {
        Self(HeldCapture::new(reader, request))
    }
}
#[async_trait::async_trait]
impl<R: NativeRead, D: HeldRequest> NativeFrozenCapture for Reader<R, D> {
    type Frame = D::Frame;
    type Work = SourceReadMetrics;
    async fn observe(&mut self) -> Result<Self::Frame> {
        self.0.observe().await
    }
    async fn verify(&mut self) -> Result<bool> {
        self.0.verify().await
    }
    fn query_count(&self) -> u32 {
        self.0.session().queries()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.0.session().source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.0.close().await
    }
}

#[cfg(test)]
mod tests;
