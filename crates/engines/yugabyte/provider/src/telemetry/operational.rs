//! The transport holds one session through the final operational metadata observation.
use crate::approval::ReadApproval;
use culprit_model::{Result, UtcInstant};
use culprit_pgwire_host::{Connector, NativeRead, ReadSession};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{
    CollectionBudget, SnapshotRecheck, SnapshotRecord, SourceShutdown, text_query::MeteredQuery as _,
};
use culprit_read::{LastRead, NativePagedCapture, ReadBatch};
use culprit_yugabyte_knowledge::{
    operational::{OperationalHeader, OperationalRow},
    reads::operational::OperationalCapture,
};
use std::{convert::Infallible, sync::Arc};

/// When the other nodes last didn't say why a request waited. Shared by all reads of one provider.
pub(crate) type LastSilence = LastRead<Option<UtcInstant>>;

pub struct OperationalReader {
    io: ReadSession,
    capture: OperationalCapture,
    approval: ReadApproval,
    last: LastSilence,
}
impl OperationalReader {
    pub(crate) fn new(
        connector: Connector,
        budget: &CollectionBudget,
        approval: ReadApproval,
        last: LastSilence,
    ) -> Self {
        let capture = OperationalCapture::new(connector.host.clone(), connector.port, budget.clone())
            .after(last.get().and_then(|silent_since| (*silent_since).clone()));
        Self { io: approval.session(connector, budget.clone()), capture, approval, last }
    }
}
#[async_trait::async_trait]
impl NativePagedCapture for OperationalReader {
    type Header = OperationalHeader;
    type Row = SnapshotRecord<OperationalRow>;
    type Settings = Infallible;
    type Work = ClientReadMetrics;
    async fn describe(&mut self) -> Result<OperationalHeader> {
        self.capture.describe(&mut self.io, self.approval.rules()).await
    }
    async fn begin(&mut self) -> Result<()> {
        self.capture.begin(&mut self.io).await?;
        self.last.set(Arc::new(self.capture.silent_since().cloned()));
        Ok(())
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<Self::Row>> {
        Ok(ReadBatch { rows: self.capture.take_rows()?, complete: true })
    }
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Infallible>> {
        self.capture.recheck(&mut self.io, self.approval.rules()).await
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
