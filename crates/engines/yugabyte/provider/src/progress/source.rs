//! The selected actor and the read session remain owned until focused capture settles.
use culprit_model::Result;
use culprit_pgwire_host::{Connector, NativeRead, NoticeRead, ReadSession};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{
    CollectionBudget, SourceShutdown,
    request_work::{FocusedRequestRead, NativeRequestOrigin},
};
use culprit_read::NativeFrozenCapture;
use culprit_yugabyte_knowledge::maintenance_progress::YsqlMaintenanceProgressObservation;
use culprit_yugabyte_knowledge::reads::{
    Listed as _,
    progress::{MaintenanceProgress, capture},
};

pub struct ProgressReader<R = ReadSession> {
    io: R,
    host: String,
    port: u16,
    focus: NativeRequestOrigin,
    budget: CollectionBudget,
    observed: bool,
}
impl ProgressReader {
    pub(crate) fn new(connector: Connector, focus: NativeRequestOrigin, requested: &CollectionBudget) -> Self {
        let budget = MaintenanceProgress::DECLARED.bounded(requested);
        Self {
            host: connector.host.clone(),
            port: connector.port,
            io: ReadSession::new(connector, budget.clone()),
            focus,
            budget,
            observed: false,
        }
    }
}
#[async_trait::async_trait]
impl<R: NativeRead + NoticeRead> NativeFrozenCapture for ProgressReader<R> {
    type Frame = FocusedRequestRead<YsqlMaintenanceProgressObservation>;
    type Work = ClientReadMetrics;
    async fn observe(&mut self) -> Result<Self::Frame> {
        let frame = capture(&mut self.io, &self.host, self.port, self.focus.as_origin(), &self.budget).await?;
        self.observed = true;
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        Ok(self.observed)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<Self::Work> {
        self.io.metrics()
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        self.io.stopped_read()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
#[cfg(feature = "native-test-support")]
impl<R> ProgressReader<R> {
    pub fn from_test_session(
        io: R,
        host: String,
        port: u16,
        focus: NativeRequestOrigin,
        budget: CollectionBudget,
    ) -> Self {
        Self { io, host, port, focus, budget, observed: false }
    }
}
