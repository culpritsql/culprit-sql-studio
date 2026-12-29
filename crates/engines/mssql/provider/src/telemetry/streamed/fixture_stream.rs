//! Scripted native batch reader shared by logical read and paid-phase fixtures.
use super::*;
use crate::read::ReadBatch;
use crate::read::ReadResult;
use crate::resources::test_support::{FakeRead, replace};
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::resources::reads::history::fixture::latest_row;
use culprit_mssql_knowledge::session::SqlServerSession;
use std::collections::VecDeque;

pub(super) struct StreamingRead {
    pub(super) native: FakeRead,
    pub(super) batches: VecDeque<ReadResult<ReadBatch>>,
    pub(super) starts: u32,
    pub(super) pause_batches: bool,
}
#[async_trait::async_trait]
impl SqlServerSession for StreamingRead {
    fn read_binding(&self) -> Option<&dyn culprit_protocol::text_query::ReadBinding> {
        self.native.read_binding()
    }

    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        self.native.declared_use()
    }
    fn engine(&self) -> culprit_model::Engine {
        self.native.engine()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<Vec<Rec>> {
        self.native.query(sql, parameters, limit).await
    }
    async fn query_results(
        &mut self,
        sql: &str,
        parameters: Vec<Parameter>,
        limits: &[usize],
    ) -> ReadResult<Vec<Vec<Rec>>> {
        self.native.query_results(sql, parameters, limits).await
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

impl NativeRead for StreamingRead {}
#[async_trait::async_trait]
impl NativeStreamRead for StreamingRead {
    async fn begin_stream(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<()> {
        self.native.admit_dispatch()?;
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
#[cfg(test)]
pub(super) fn identity() -> Rec {
    Rec::of(&[
        ("database_name", Val::Text("sample".into())),
        ("incarnation", Val::Text("logical-guid".into())),
        ("physical_incarnation", Val::Text("physical-guid".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
    ])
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

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(super) mod observed {
    use super::*;
    use culprit_mssql_knowledge::session::scripted::traced::ReadTrace;
    use std::sync::atomic::Ordering;

    pub(in crate::telemetry::streamed) struct ObservedStream {
        pub(in crate::telemetry::streamed) io: StreamingRead,
        pub(in crate::telemetry::streamed) trace: Arc<ReadTrace>,
    }
    #[async_trait::async_trait]
    impl SqlServerSession for ObservedStream {
        fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
            self.io.declared_use()
        }
        fn engine(&self) -> culprit_model::Engine {
            self.io.engine()
        }
        async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<Vec<Rec>> {
            self.io.native.admit_dispatch()?;
            self.trace.asks(&mut self.io.native, sql, &parameters, limit);
            let answer = self.io.query(sql, parameters, limit).await;
            self.trace.answered(&self.io.native);
            answer
        }
        async fn query_results(
            &mut self,
            sql: &str,
            parameters: Vec<Parameter>,
            limits: &[usize],
        ) -> ReadResult<Vec<Vec<Rec>>> {
            self.io.native.admit_dispatch()?;
            self.trace.asks(&mut self.io.native, sql, &parameters, limits.iter().sum());
            let answer = self.io.query_results(sql, parameters, limits).await;
            self.trace.answered(&self.io.native);
            answer
        }
        fn queries(&self) -> u32 {
            self.io.queries()
        }
        fn connection_generation(&self) -> Option<u64> {
            let at = self.trace.retire_after.load(Ordering::SeqCst);
            let retired = self.trace.retired.load(Ordering::SeqCst) || (at > 0 && self.io.native.position() >= at);
            self.io.connection_generation().map(|generation| generation + u64::from(retired))
        }
        async fn close(&mut self) -> SourceShutdown {
            self.trace.closed.fetch_add(1, Ordering::SeqCst);
            if self.trace.unconfirmed.load(Ordering::SeqCst) {
                self.io.native.shutdown = SourceShutdown::Unconfirmed;
            }
            self.io.close().await
        }
    }

    impl NativeRead for ObservedStream {}
    #[async_trait::async_trait]
    impl NativeStreamRead for ObservedStream {
        async fn begin_stream(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<()> {
            self.io.native.admit_dispatch()?;
            self.trace.begin_stream(sql, &parameters, limit);
            self.io.begin_stream(sql, parameters, limit).await?;
            self.trace.answered(&self.io.native);
            let pause = self.trace.pause_at.load(Ordering::SeqCst);
            if pause > 0 && pause == self.io.native.position() as usize {
                std::future::pending::<()>().await;
            }
            Ok(())
        }
        async fn next_batch(&mut self) -> ReadResult<ReadBatch> {
            self.io.next_batch().await
        }
    }
}

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub mod script;
