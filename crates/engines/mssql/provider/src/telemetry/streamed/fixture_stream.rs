//! Scripted native batch reader shared by logical read and paid-phase fixtures.
use super::*;
use crate::read::ReadBatch;
use crate::{
    read::ReadResult,
    resources::test_support::{FakeRead, latest_row, replace},
    value::{Rec, Val},
};
use std::collections::VecDeque;

pub(super) struct StreamingRead {
    pub(super) native: FakeRead,
    pub(super) batches: VecDeque<ReadResult<ReadBatch>>,
    pub(super) starts: u32,
    pub(super) pause_batches: bool,
}
#[async_trait::async_trait]
impl NativeRead for StreamingRead {
    fn engine(&self) -> culprit_model::ResolvedEngine {
        self.native.engine()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<Vec<Rec>> {
        self.native.query(sql, parameters, limit).await
    }
    fn queries(&self) -> u32 {
        self.native.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        self.native.connection_generation()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.native.close().await
    }
}
#[async_trait::async_trait]
impl NativeStreamRead for StreamingRead {
    async fn begin_stream(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<()> {
        self.starts += 1;
        self.native.record_call(sql, parameters, limit);
        Ok(())
    }
    async fn next_batch(&mut self) -> ReadResult<ReadBatch> {
        if self.pause_batches {
            std::future::pending::<()>().await;
        }
        self.batches.pop_front().expect("unexpected native batch")
    }
}
pub(super) fn clock(at: &str) -> Rec {
    Rec::of(&[("observed_at", Val::Text(at.into())), ("metadata_visibility", Val::Int(1))])
}
pub(super) fn pressure() -> Rec {
    replace(
        &latest_row("2020-01-01T06:01:30Z"),
        &[
            ("avg_instance_cpu_percent", Val::Float(10.0)),
            ("max_worker_percent", Val::Float(10.0)),
            ("avg_data_io_percent", Val::Float(10.0)),
            ("avg_log_write_percent", Val::Float(10.0)),
        ],
    )
}
pub(super) fn batch(row: Rec, complete: bool) -> ReadResult<ReadBatch> {
    Ok(ReadBatch { rows: vec![row], complete })
}
