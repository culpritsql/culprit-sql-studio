//! The scripted session for a test that hands its reader away: what was sent and what happens next go through a shared
//! trace.
use super::{Call, FakeRead};
use crate::{
    row::NativeRow,
    session::{ReadResult, SqlServerSession},
    sql_parameter::SqlParameter,
};
use culprit_protocol::{SourceShutdown, text_query::ReadBinding};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
};

#[derive(Default)]
pub struct ReadTrace {
    streams: AtomicU32,
    position: AtomicU32,
    pub retire_after: AtomicU32,
    pub pause_at: AtomicUsize,
    pub unconfirmed: AtomicBool,
    pub retired: std::sync::atomic::AtomicBool,
    pub calls: std::sync::Mutex<Vec<Call>>,
    pub closed: std::sync::atomic::AtomicU32,
}
impl ReadTrace {
    pub fn record(&self, sql: &str, parameters: &[SqlParameter], limit: usize) {
        self.calls.lock().unwrap().push(Call { sql: sql.to_owned(), parameters: parameters.to_vec(), limit });
    }
    /// Before `read` answers this statement.
    pub fn asks(&self, read: &mut FakeRead, sql: &str, parameters: &[SqlParameter], limit: usize) {
        self.record(sql, parameters, limit);
        let pause = self.pause_at.load(Ordering::SeqCst);
        if pause > 0 {
            read.pause_at = Some(pause);
        }
        self.position.store(read.position() + 1, Ordering::SeqCst);
    }
    /// `read` has answered.
    pub fn answered(&self, read: &FakeRead) {
        self.position.store(read.position(), Ordering::SeqCst);
    }
    pub fn begin_stream(&self, sql: &str, parameters: &[SqlParameter], limit: usize) {
        self.streams.fetch_add(1, Ordering::SeqCst);
        self.record(sql, parameters, limit);
    }
    pub fn stream_count(&self) -> u32 {
        self.streams.load(Ordering::SeqCst)
    }
    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
    /// As [`FakeRead::position`]. A statement that still waits for its answer counts too.
    pub fn position(&self) -> u32 {
        self.position.load(Ordering::SeqCst)
    }
    pub fn close_count(&self) -> u32 {
        self.closed.load(Ordering::SeqCst)
    }
    /// As [`FakeRead::change_generation_at`].
    pub fn change_generation_at(&self, position: u32) {
        assert!(position > 0);
        self.retire_after.store(position, Ordering::SeqCst);
    }
    /// As [`FakeRead::pause_on_query`].
    pub fn pause_on_query(&self, position: usize) {
        assert!(position > 0);
        self.pause_at.store(position, Ordering::SeqCst);
    }
    pub fn unconfirmed_shutdown(&self) {
        self.unconfirmed.store(true, Ordering::SeqCst);
    }
}
pub struct TracedRead {
    inner: FakeRead,
    trace: std::sync::Arc<ReadTrace>,
}
#[async_trait::async_trait]
impl SqlServerSession for TracedRead {
    fn read_binding(&self) -> Option<&dyn ReadBinding> {
        self.inner.read_binding()
    }
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        self.inner.declared_use()
    }
    fn when_busy(&self) -> culprit_protocol::recipes::WhenBusy {
        self.inner.when_busy()
    }
    fn engine(&self) -> culprit_model::Engine {
        self.inner.engine()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<SqlParameter>, limit: usize) -> ReadResult<Vec<NativeRow>> {
        self.trace.asks(&mut self.inner, sql, &parameters, limit);
        let answer = self.inner.query(sql, parameters, limit).await;
        self.trace.answered(&self.inner);
        answer
    }
    async fn query_results(
        &mut self,
        sql: &str,
        parameters: Vec<SqlParameter>,
        row_limits: &[usize],
    ) -> ReadResult<Vec<Vec<NativeRow>>> {
        self.trace.asks(&mut self.inner, sql, &parameters, row_limits.iter().sum());
        let answer = self.inner.query_results(sql, parameters, row_limits).await;
        self.trace.answered(&self.inner);
        answer
    }
    fn queries(&self) -> u32 {
        self.inner.queries()
    }
    fn now(&self) -> std::time::Instant {
        self.inner.now()
    }
    fn connection_generation(&self) -> Option<u64> {
        let at = self.trace.retire_after.load(Ordering::SeqCst);
        let retired = self.trace.retired.load(Ordering::SeqCst) || (at > 0 && self.inner.position() >= at);
        self.inner.connection_generation().map(|generation| generation + u64::from(retired))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.trace.closed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.trace.unconfirmed.load(Ordering::SeqCst) {
            self.inner.shutdown = SourceShutdown::Unconfirmed;
        }
        self.inner.close().await
    }
}

impl FakeRead {
    pub fn traced(self) -> (TracedRead, Arc<ReadTrace>) {
        let trace = Arc::new(ReadTrace::default());
        (TracedRead { inner: self, trace: trace.clone() }, trace)
    }
}
