use super::{Call, FakeRead};
use crate::{
    read::{NativeRead, Parameter, ReadResult},
    value::Rec,
};
use culprit_mssql_knowledge::session::SqlServerSession;
use culprit_protocol::SourceShutdown;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
};

#[derive(Default)]
pub struct ReadTrace {
    #[cfg(feature = "native-test-support")]
    streams: AtomicU32,
    pub(crate) retire_after: AtomicU32,
    pub(crate) pause_at: AtomicUsize,
    pub(crate) unconfirmed: AtomicBool,
    pub(crate) retired: std::sync::atomic::AtomicBool,
    pub(crate) calls: std::sync::Mutex<Vec<Call>>,
    pub(crate) closed: std::sync::atomic::AtomicU32,
}
impl ReadTrace {
    pub(crate) fn record(&self, sql: &str, parameters: &[Parameter], limit: usize) {
        self.calls.lock().unwrap().push(Call { sql: sql.to_owned(), parameters: parameters.to_vec(), limit });
    }
    #[cfg(all(feature = "native-test-support", debug_assertions))]
    pub(crate) fn begin_stream(&self, sql: &str, parameters: &[Parameter], limit: usize) {
        self.streams.fetch_add(1, Ordering::SeqCst);
        self.record(sql, parameters, limit);
    }
    #[cfg(feature = "native-test-support")]
    pub fn stream_count(&self) -> u32 {
        self.streams.load(Ordering::SeqCst)
    }
    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
    pub fn close_count(&self) -> u32 {
        self.closed.load(Ordering::SeqCst)
    }
    pub fn change_generation_at(&self, query: u32) {
        assert!(query > 0);
        self.retire_after.store(query, Ordering::SeqCst);
    }
    pub fn pause_on_query(&self, query: usize) {
        assert!(query > 0);
        self.pause_at.store(query, Ordering::SeqCst);
    }
    pub fn unconfirmed_shutdown(&self) {
        self.unconfirmed.store(true, Ordering::SeqCst);
    }
}
pub(crate) struct TracedRead {
    inner: FakeRead,
    trace: std::sync::Arc<ReadTrace>,
}
#[async_trait::async_trait]
impl SqlServerSession for TracedRead {
    fn engine(&self) -> culprit_model::ResolvedEngine {
        self.inner.engine()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<Vec<Rec>> {
        self.trace.record(sql, &parameters, limit);
        let pause = self.trace.pause_at.load(Ordering::SeqCst);
        if pause > 0 {
            self.inner.pause_at = Some(pause);
        }
        self.inner.query(sql, parameters, limit).await
    }
    fn queries(&self) -> u32 {
        self.inner.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        let at = self.trace.retire_after.load(Ordering::SeqCst);
        let retired = self.trace.retired.load(Ordering::SeqCst) || (at > 0 && self.queries() >= at);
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

impl NativeRead for TracedRead {}
impl FakeRead {
    pub(crate) fn traced(self) -> (TracedRead, Arc<ReadTrace>) {
        let trace = Arc::new(ReadTrace::default());
        (TracedRead { inner: self, trace: trace.clone() }, trace)
    }
}
