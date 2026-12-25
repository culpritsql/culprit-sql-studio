//! A streaming native capture keeps its session until the host drains, rechecks and closes it.
use crate::ReadBatch;
use culprit_model::{Result, error::StoppedRead};
use culprit_protocol::SnapshotRecheck;
use culprit_protocol::SourceShutdown;

#[async_trait::async_trait]
pub trait NativePagedCapture: Send {
    type Header: Send + Sync;
    type Row: Send;
    type Settings: Send;
    type Work: Send;

    async fn describe(&mut self) -> Result<Self::Header>;
    async fn begin(&mut self) -> Result<()>;
    async fn next_batch(&mut self) -> Result<ReadBatch<Self::Row>>;
    async fn recheck(&mut self) -> Result<SnapshotRecheck<Self::Settings>>;
    fn check_lifetime(&self) -> Result<()> {
        Ok(())
    }
    fn query_count(&self) -> u32;
    fn read_metrics(&self) -> Option<Self::Work>;
    /// Where a read that ended early was, asked after `close`. None when the provider doesn't say.
    fn stopped_read(&self) -> Option<StoppedRead> {
        None
    }
    async fn close(&mut self) -> SourceShutdown;
}

#[async_trait::async_trait]
impl<T: NativePagedCapture + ?Sized> NativePagedCapture for Box<T> {
    type Header = T::Header;
    type Row = T::Row;
    type Settings = T::Settings;
    type Work = T::Work;

    async fn describe(&mut self) -> Result<Self::Header> {
        (**self).describe().await
    }

    async fn begin(&mut self) -> Result<()> {
        (**self).begin().await
    }

    async fn next_batch(&mut self) -> Result<ReadBatch<Self::Row>> {
        (**self).next_batch().await
    }

    async fn recheck(&mut self) -> Result<SnapshotRecheck<Self::Settings>> {
        (**self).recheck().await
    }

    fn check_lifetime(&self) -> Result<()> {
        (**self).check_lifetime()
    }

    fn query_count(&self) -> u32 {
        (**self).query_count()
    }

    fn read_metrics(&self) -> Option<Self::Work> {
        (**self).read_metrics()
    }

    fn stopped_read(&self) -> Option<StoppedRead> {
        (**self).stopped_read()
    }

    async fn close(&mut self) -> SourceShutdown {
        (**self).close().await
    }
}
