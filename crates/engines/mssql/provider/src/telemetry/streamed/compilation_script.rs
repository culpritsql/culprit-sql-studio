//! Native Query Store rows and stream controls for host binding tests.
use super::{compilation_fixture as original, fixture_stream::observed::ObservedStream, *};
use crate::value::Rec;
use culprit_mssql_knowledge::{
    activity::MssqlActivityPoint,
    row::{NativeRow, Val},
    session::scripted::{FakeRead, traced::ReadTrace},
};
use culprit_protocol::NativeReadContext;

pub const FIRST: &str = original::FIRST;
pub const LAST: &str = original::LAST;

pub fn authority(at: &str) -> NativeRow {
    original::authority(at)
}
pub fn row() -> NativeRow {
    culprit_mssql_knowledge::query_store::reads::fixture::compilation_row()
}
pub fn original_waiter() -> (NativeReadContext, MssqlActivityPoint) {
    (
        crate::local_source::scripted_azure_context(
            &culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(5),
        )
        .unwrap(),
        crate::activity::fixture_metadata::compiler_waiter(),
    )
}
pub fn selected_sql() -> String {
    crate::query_store::costs::compilation_sql()
}
pub fn heaviest_sql() -> String {
    crate::query_store::costs::heaviest_compilations_sql()
}
pub fn snapshot_sql() -> String {
    crate::query_store::costs::compilation_snapshot_sql()
}

pub struct Script {
    pub before: NativeRow,
    pub after: NativeRow,
    pub batches: Vec<std::result::Result<culprit_read::ReadBatch<NativeRow>, ReadError>>,
    pub shutdown: SourceShutdown,
    pub initial_stop: Option<CollectionStop>,
    /// The state that Query Store reports after the read.
    pub query_store: &'static str,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            before: authority(FIRST),
            after: authority(LAST),
            shutdown: SourceShutdown::Quiescent,
            initial_stop: None,
            query_store: "READ_WRITE",
            batches: vec![Ok(culprit_read::ReadBatch { rows: vec![row()], complete: true })],
        }
    }
}

impl Script {
    /// The same answers for a question that goes through the whole provider.
    pub fn stream(self) -> super::fixture_stream::script::StreamScript {
        super::fixture_stream::script::StreamScript {
            replies: original::answers(self.before, self.after, true, self.query_store),
            batches: self.batches,
            ..Default::default()
        }
    }

    pub fn capture(self, budget: &CollectionBudget, focus: Option<LogicalFocus>) -> (LogicalCapture, Arc<ReadTrace>) {
        let before = self.before;
        let after = self.after;
        let mut io = original::with_authority(before, after, self.shutdown, focus.is_some(), self.query_store);
        if let Some(stop) = self.initial_stop {
            io.native =
                FakeRead::new(vec![Ok(vec![Rec::of(&[("edition", Val::Int(5))])]), Err(ReadError::Stopped(stop))]);
        }
        io.native.shutdown = self.shutdown;
        io.batches = self.batches.into();
        let trace = Arc::new(ReadTrace::default());
        let source = LogicalReader::new(
            ObservedStream { io, trace: trace.clone() },
            LogicalRead::QueryCompilation,
            budget,
            focus,
            "fixture.invalid".into(),
            1433,
            SnapshotPurpose::Dataset,
        );
        (Box::new(source), trace)
    }
}
