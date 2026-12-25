//! The transport owns one bounded row stream through final verification and close.
use culprit_model::Result;
use culprit_pgwire_host::{Connector, NativeRead, ReadSession};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{CollectionBudget, SnapshotRecheck, SourceShutdown, text_query::MeteredQuery as _};
use culprit_read::{NativePagedCapture, ReadBatch};
use culprit_yugabyte_knowledge::{
    paged_capture::{PageHeader, PageRead, PageRow},
    reads::paged::PageCapture,
};
use std::convert::Infallible;

pub struct PageReader {
    io: ReadSession,
    capture: PageCapture,
}

impl PageReader {
    pub(crate) fn new(connector: Connector, recipe: PageRead, budget: &CollectionBudget) -> Self {
        let capture =
            PageCapture::new(connector.host.clone(), connector.port, connector.owner(), recipe, budget.clone());
        Self { io: ReadSession::new(connector, budget.clone()), capture }
    }
}
#[async_trait::async_trait]
impl NativePagedCapture for PageReader {
    type Header = PageHeader;
    type Settings = Infallible;
    type Work = ClientReadMetrics;
    type Row = PageRow;
    async fn describe(&mut self) -> Result<PageHeader> {
        self.capture.describe(&mut self.io).await
    }
    async fn begin(&mut self) -> Result<()> {
        let request = self.capture.request()?;
        match request.parameter {
            Some(values) => self.io.begin_array_stream(&request.sql, values, request.limit).await,
            None => self.io.begin_stream(&request.sql, request.limit).await,
        }
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<PageRow>> {
        let batch = self.io.next_batch().await?;
        Ok(ReadBatch { rows: self.capture.decode(&batch.rows, batch.complete)?, complete: batch.complete })
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Infallible>> {
        self.capture.recheck(&mut self.io).await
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
