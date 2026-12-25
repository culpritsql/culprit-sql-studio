//! The driver owns the YSQL session used for one bounded activity frame.
use culprit_model::Result;
use culprit_pgwire_host::{Connector, NativeRead, ReadSession};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{CollectionBudget, SourceShutdown, activity::ActivityFrame, text_query::MeteredQuery as _};
use culprit_read::NativeFrozenCapture;
use culprit_yugabyte_knowledge::{
    family::activity_point::BackendPoint,
    reads::{activity::capture, recipes::Route},
};

pub struct ActivityReader {
    io: ReadSession,
    host: String,
    port: u16,
    budget: CollectionBudget,
    observed: bool,
}
impl ActivityReader {
    pub(crate) fn new(connector: Connector, budget: &CollectionBudget) -> Self {
        let budget = budget.intersection(&Route::Activity.declared().limit);
        Self {
            host: connector.host.clone(),
            port: connector.port,
            io: ReadSession::new(connector, budget.clone()),
            budget,
            observed: false,
        }
    }
}
#[async_trait::async_trait]
impl NativeFrozenCapture for ActivityReader {
    type Frame = ActivityFrame<BackendPoint>;
    type Work = ClientReadMetrics;
    async fn observe(&mut self) -> Result<Self::Frame> {
        let frame = capture(&mut self.io, &self.host, self.port, &self.budget).await?;
        self.observed = true;
        Ok(frame)
    }
    async fn verify(&mut self) -> Result<bool> {
        Ok(self.observed)
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        self.io.metrics()
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        self.io.stopped_read()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}
