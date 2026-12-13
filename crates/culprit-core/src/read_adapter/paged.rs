//! Bind a page's original rows to the same header under which its native stream was opened.

use super::{SnapshotReader, SnapshotRecheck, SnapshotRecord, invalid_source};
use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_protocol::SourceShutdown;
use culprit_read::{NativePagedCapture, ReadBatch};

pub trait PageBinding<R: NativePagedCapture>: Send {
    fn supports_source_read(&self, _question: SourceReadQuestion) -> bool {
        false
    }
    fn description(&self, header: &R::Header) -> Result<CollectionDescription>;
    fn record(&self, row: &R::Row, header: &R::Header, description: &CollectionDescription) -> Result<SnapshotRecord>;
    fn settings(&self, settings: R::Settings) -> Result<NativeSettingsContext>;
    fn work(&self, work: R::Work) -> ReadWorkMetrics;
}

pub struct BoundPagedReader<R: NativePagedCapture, B> {
    native: R,
    binding: B,
    header: Option<R::Header>,
}
impl<R: NativePagedCapture, B: PageBinding<R>> BoundPagedReader<R, B> {
    pub fn new(native: R, binding: B) -> Self {
        Self { native, binding, header: None }
    }

    pub fn native(&self) -> &R {
        &self.native
    }
}
#[async_trait::async_trait]
impl<R: NativePagedCapture, B: PageBinding<R>> SnapshotReader for BoundPagedReader<R, B> {
    type Row = R::Row;
    fn supports_source_read(&self, question: SourceReadQuestion) -> bool {
        self.binding.supports_source_read(question)
    }
    fn check_lifetime(&self) -> Result<()> {
        self.native.check_lifetime()
    }
    async fn describe(&mut self, _: &CollectionRequest) -> Result<CollectionDescription> {
        let header = self.native.describe().await?;
        let description = self.binding.description(&header)?;
        self.header = Some(header);
        Ok(description)
    }
    async fn begin(&mut self, _: &CollectionRequest) -> Result<()> {
        self.native.begin().await
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<Self::Row>> {
        self.native.next_batch().await
    }
    fn decode(&self, row: &Self::Row, description: &CollectionDescription) -> Result<SnapshotRecord> {
        self.binding.record(row, self.header.as_ref().ok_or_else(invalid_source)?, description)
    }
    async fn recheck(&mut self, _: &CollectionDescription) -> Result<SnapshotRecheck> {
        let done = self.native.recheck().await?;
        Ok(SnapshotRecheck {
            unchanged: done.unchanged,
            observed_until: done.observed_until,
            execution: done.execution,
            settings_context: done.settings_context.map(|settings| self.binding.settings(settings)).transpose()?,
            scopes: done.scopes,
        })
    }
    fn query_count(&self) -> u32 {
        self.native.query_count()
    }
    fn read_metrics(&self) -> Option<ReadWorkMetrics> {
        self.native.read_metrics().map(|work| self.binding.work(work))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.native.close().await
    }
}
