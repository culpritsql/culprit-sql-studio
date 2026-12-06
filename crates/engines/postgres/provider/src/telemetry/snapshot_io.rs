//! The existing owned native reader exposes streaming to the shared snapshot pager; no extra connection owner.
use crate::{
    read::{NativeRead, ReadSession},
    rows::Row,
};
use culprit_model::Result;
use culprit_read::ReadBatch;

#[async_trait::async_trait]
pub trait SnapshotIo: NativeRead {
    async fn begin_stream(
        &mut self,
        sql: &str,
        row_limit: usize,
        parameter: Option<culprit_pgwire_host::ArrayParameter>,
    ) -> Result<()>;
    async fn next_batch(&mut self) -> Result<ReadBatch<Row>>;
}
#[async_trait::async_trait]
impl SnapshotIo for ReadSession {
    async fn begin_stream(
        &mut self,
        sql: &str,
        row_limit: usize,
        parameter: Option<culprit_pgwire_host::ArrayParameter>,
    ) -> Result<()> {
        match parameter {
            Some(values) => self.begin_array_stream(sql, values, row_limit).await,
            None => ReadSession::begin_stream(self, sql, row_limit).await,
        }
    }
    async fn next_batch(&mut self) -> Result<ReadBatch<Row>> {
        ReadSession::next_batch(self).await
    }
}
