//! SQL Server row accounting over the shared bounded delivery channel.
use super::{ReadError, ReadResult};
use crate::value::Rec;
use culprit_driver_stream::{RetentionControl, RowOutput};
use culprit_protocol::CollectionStop;
use tokio::sync::mpsc;
pub(crate) type ReadBatch = culprit_read::ReadBatch<Rec>;
pub(super) struct Output(RowOutput<Rec>);
impl Output {
    pub fn buffered() -> Self {
        Self(RowOutput::buffered())
    }
    pub fn streaming(max_rows: usize, max_bytes: usize) -> (Self, mpsc::Receiver<ReadBatch>) {
        let (output, receiver) = RowOutput::streaming(max_rows, max_bytes);
        (Self(output), receiver)
    }
    pub async fn push(&mut self, row: Rec, bytes: usize) -> ReadResult<()> {
        self.0.push(row, bytes).await.map_err(|error| ReadError::Stopped(CollectionStop::from_error(&error)))
    }
    pub fn discarding(&self) -> bool {
        self.0.discarding()
    }
    pub fn retention_control(&self) -> RetentionControl {
        self.0.retention_control()
    }
    pub async fn finish(self) -> Vec<Rec> {
        self.0.finish().await
    }
}
