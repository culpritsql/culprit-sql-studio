use super::fixture::{guard, layout, profile, request};
use super::*;
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;
use culprit_protocol::SourceShutdown;

struct Reconnected {
    inner: FakeRead,
    generation: u64,
    change_at: usize,
}
#[async_trait::async_trait]
impl SqlServerSession for Reconnected {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
    fn engine(&self) -> culprit_model::Engine {
        crate::test_support::engine()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<SqlParameter>, limit: usize) -> ReadResult<Vec<NativeRow>> {
        let result = self.inner.query(sql, parameters, limit).await;
        if self.inner.calls.len() == self.change_at {
            self.generation += 1;
        }
        result
    }
    fn queries(&self) -> u32 {
        self.inner.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        Some(self.generation)
    }
    async fn close(&mut self) -> SourceShutdown {
        self.inner.close().await
    }
}

#[tokio::test]
async fn a_replaced_native_reader_is_not_a_request_or_compute_generation() {
    for change_at in [0, 2, 3] {
        let inner =
            FakeRead::new(vec![Ok(vec![layout(true, true)]), Ok(vec![request()]), Ok(vec![profile(0), guard(&[])])]);
        let mut reader = Reconnected { inner, generation: 1, change_at };
        let result = read(&mut reader, 42).await;
        if change_at == 0 {
            let progress = present("42", result.unwrap()).unwrap();
            assert!(progress.plan.is_some());
        } else {
            assert_eq!(CollectionStop::from_error(&result.err().unwrap()), CollectionStop::SourceChanged);
            assert_eq!(reader.inner.calls.len(), change_at);
        }
    }
}
