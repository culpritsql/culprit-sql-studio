//! The existing owned native reader exposes streaming to the shared snapshot pager; no extra connection owner.
use crate::read::{NativeRead, ReadSession};
use culprit_model::Result;
use culprit_protocol::text_query::{ArrayParameter, Row};
use culprit_read::ReadBatch;
use std::time::Duration;

#[async_trait::async_trait]
pub trait SnapshotIo: NativeRead {
    /// How much of its time the read has used.
    fn elapsed(&self) -> Duration;
    async fn begin_stream(&mut self, sql: &str, row_limit: usize, parameter: Option<ArrayParameter>) -> Result<()>;
    async fn next_batch(&mut self) -> Result<ReadBatch<Row>>;
}
#[async_trait::async_trait]
impl SnapshotIo for ReadSession {
    fn elapsed(&self) -> Duration {
        ReadSession::elapsed(self)
    }
    async fn begin_stream(&mut self, sql: &str, row_limit: usize, parameter: Option<ArrayParameter>) -> Result<()> {
        match parameter {
            Some(values) => self.begin_array_stream(sql, values, row_limit).await,
            None => ReadSession::begin_stream(self, sql, row_limit).await,
        }
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<Row>> {
        ReadSession::next_batch(self).await
    }
}
