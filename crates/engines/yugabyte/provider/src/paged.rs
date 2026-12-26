//! The transport owns one bounded row stream through final verification and close.
use crate::approval::ReadApproval;
use culprit_model::Result;
use culprit_pgwire_host::{Connector, NativeRead, ReadSession};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{
    CollectionBudget, SnapshotRecheck, SourceShutdown, query_definitions::seen::SeenStatements,
    text_query::MeteredQuery as _,
};
use culprit_read::{LastRead, NativePagedCapture, ReadBatch};
use culprit_yugabyte_knowledge::{
    paged_capture::{PageHeader, PageRead, PageRow},
    reads::paged::{EarlierStatements, PageCapture},
};
use std::{convert::Infallible, sync::Arc};

pub struct PageReader {
    io: ReadSession,
    capture: PageCapture,
    approval: ReadApproval,
    last: LastStatements,
    /// What the polls have learned. None outside of the collector.
    seen: Option<Arc<dyn SeenStatements>>,
}

/// The last complete read of the statement counters. Without one a read lists every statement.
pub type LastStatements = LastRead<EarlierStatements>;

impl PageReader {
    pub(crate) fn new(
        connector: Connector,
        recipe: PageRead,
        budget: &CollectionBudget,
        approval: ReadApproval,
        last: LastStatements,
        seen: Option<Arc<dyn SeenStatements>>,
    ) -> Self {
        let capture =
            PageCapture::new(connector.host.clone(), connector.port, connector.owner(), recipe, budget.clone())
                .after(last.get());
        Self { io: approval.session(connector, budget.clone()), capture, approval, last, seen }
    }
}
#[async_trait::async_trait]
impl NativePagedCapture for PageReader {
    type Header = PageHeader;
    type Settings = Infallible;
    type Work = ClientReadMetrics;
    type Row = PageRow;
    async fn describe(&mut self) -> Result<PageHeader> {
        self.capture.describe(&mut self.io, self.approval.rules()).await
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
        let mut rows = self.capture.decode(&batch.rows, batch.complete)?;
        if batch.complete
            && let Some(seen) = &self.seen
        {
            rows.extend(self.capture.known_statements(seen.as_ref()).await);
        }
        Ok(ReadBatch { rows, complete: batch.complete })
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Infallible>> {
        let result = self.capture.recheck(&mut self.io, self.approval.rules()).await?;
        // Until a read is complete, the next one compares itself with the one before.
        if let Some(read) = self.capture.remembered() {
            self.last.set(read);
        }
        Ok(result)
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
