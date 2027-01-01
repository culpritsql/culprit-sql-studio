//! The transport owns one bounded row stream through final verification and close.
use crate::approval::ReadApproval;
use culprit_model::{Result, StateSourceCoverage};
use culprit_pgwire_host::{Connector, NativeRead, ReadSession};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{
    CollectionBudget, CollectionStop, SnapshotRecheck, SnapshotRecord, SourceShutdown,
    query_definitions::seen::SeenStatements,
    text_query::{MeteredQuery as _, NoticeRead, Row},
};
use culprit_read::{LastRead, NativePagedCapture, ReadBatch, read_whole};
use culprit_yugabyte_knowledge::{
    paged_capture::{PageHeader, PageRead, PageRow},
    reads::{
        OwnRow,
        approval::Approval,
        paged::{EarlierStatements, PageCapture},
    },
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

/// A list in the session of a scan, which belongs to the scan. Somebody asked for it, so it needs no approval.
struct ScannedList<'a, Session> {
    session: &'a mut Session,
    capture: PageCapture,
    answer: Vec<Row>,
}

/// Every row of a list that only YugabyteDB has, with the limits of a capture, and how the list ended.
pub(crate) async fn read_list(
    connector: &Connector,
    session: &mut impl NoticeRead,
    list: PageRead,
) -> Result<(Vec<OwnRow>, StateSourceCoverage)> {
    let budget = list.budget();
    let capture = PageCapture::new(connector.host.clone(), connector.port, connector.owner(), list, budget.clone());
    let mut list = ScannedList { session, capture, answer: Vec::new() };
    let record = |header: &PageHeader, row| match row {
        PageRow::Own(row) => {
            Ok(SnapshotRecord { source: header.native_source().into(), record: header.own(row)?, complete_scope: true })
        }
        _ => Err(CollectionStop::InvalidPage.error()),
    };
    let mut read = read_whole(&mut list, &budget, |header| header.snapshot(|dataset| dataset), record).await?;
    let ended = read.sources.pop().ok_or_else(|| CollectionStop::InvalidPage.error())?;
    Ok((read.rows, ended))
}

#[async_trait::async_trait]
impl<Session: NoticeRead> NativePagedCapture for ScannedList<'_, Session> {
    type Header = PageHeader;
    type Settings = Infallible;
    type Work = ClientReadMetrics;
    type Row = PageRow;
    async fn describe(&mut self) -> Result<PageHeader> {
        self.capture.describe(self.session, Approval::default()).await
    }
    async fn begin(&mut self) -> Result<()> {
        let request = self.capture.request()?;
        self.answer = match request.parameter {
            Some(values) => self.session.query_array_rows(&request.sql, values, request.limit).await?,
            None => self.session.query(&request.sql, request.limit).await?,
        };
        Ok(())
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<PageRow>> {
        let rows = self.capture.decode(&std::mem::take(&mut self.answer), true)?;
        Ok(ReadBatch { rows, complete: true })
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Infallible>> {
        self.capture.recheck(self.session, Approval::default()).await
    }
    /// The scan keeps the account of its session, and it ends it.
    fn query_count(&self) -> u32 {
        0
    }
    fn read_metrics(&self) -> Option<ClientReadMetrics> {
        None
    }
    fn stopped_read(&self) -> Option<culprit_model::error::StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown {
        SourceShutdown::Unconfirmed
    }
}
