use super::FakeRead;
use crate::{
    read::{NativeRead, Parameter, ReadResult},
    value::Rec,
};
use culprit_protocol::SourceShutdown;
use std::sync::Arc;

#[derive(Default)]
pub(crate) struct ReadTrace {
    pub(crate) retired: std::sync::atomic::AtomicBool,
    pub(crate) sql: std::sync::Mutex<Vec<String>>,
    pub(crate) closed: std::sync::atomic::AtomicU32,
}
pub(crate) struct TracedRead {
    inner: FakeRead,
    trace: std::sync::Arc<ReadTrace>,
}
#[async_trait::async_trait]
impl NativeRead for TracedRead {
    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<Vec<Rec>> {
        self.trace.sql.lock().unwrap().push(sql.to_owned());
        self.inner.query(sql, parameters, limit).await
    }
    fn queries(&self) -> u32 {
        self.inner.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        self.inner
            .connection_generation()
            .map(|generation| generation + u64::from(self.trace.retired.load(std::sync::atomic::Ordering::SeqCst)))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.trace.closed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.close().await
    }
}
impl FakeRead {
    pub(crate) fn traced(self) -> (TracedRead, Arc<ReadTrace>) {
        let trace = Arc::new(ReadTrace::default());
        (TracedRead { inner: self, trace: trace.clone() }, trace)
    }
}
