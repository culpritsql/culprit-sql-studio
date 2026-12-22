//! Query Store transport lifecycle and accounting for one held history read.
use crate::{
    conn::Pool,
    read::{NativeRead, ReadSession},
};
use culprit_model::Result;
pub use culprit_mssql_knowledge::query_store::reads::history::HistorySelection;
use culprit_mssql_knowledge::query_store::{
    history::{HistoryMetadata, HistoryPage, HistoryRecheck, HistoryRow},
    reads::history::HistoryRead,
};
use culprit_protocol::{SourceShutdown, TelemetryStream};
use culprit_read::{NativeHistoryCapture, NativeProfileGuard};
use std::sync::Arc;
pub(crate) fn open(
    pool: Arc<Pool>,
    request: HistorySelection,
    profile: Option<NativeProfileGuard>,
    host: String,
    port: u16,
) -> Result<HistoryReader<ReadSession>> {
    let session = ReadSession::collection_with_profile(pool, request.budget().clone(), profile)?;
    Ok(HistoryReader::with_io(session, request, host, port))
}

pub(crate) struct HistoryReader<R> {
    pub(super) read: HistoryRead<R>,
}
impl<R: NativeRead> HistoryReader<R> {
    pub(super) fn with_io(session: R, request: HistorySelection, host: String, port: u16) -> Self {
        Self { read: HistoryRead::new(session, request, host, port) }
    }
}

#[async_trait::async_trait]
impl<R: NativeRead> NativeHistoryCapture for HistoryReader<R> {
    type Header = HistoryMetadata;
    type Row = HistoryRow;
    type Completion = HistoryRecheck;
    type Work = crate::SourceReadMetrics;

    async fn observe(&mut self) -> Result<HistoryMetadata> {
        self.read.observe().await
    }
    async fn read_page(&mut self, stream: TelemetryStream, cursor: Option<&str>) -> Result<HistoryPage> {
        self.read.read_page(stream, cursor).await
    }
    async fn recheck(&mut self) -> Result<HistoryRecheck> {
        self.read.recheck().await
    }
    fn query_count(&self) -> u32 {
        self.read.session().queries()
    }
    fn read_metrics(&self) -> Option<crate::SourceReadMetrics> {
        self.read.session().source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.read.close().await
    }
}
