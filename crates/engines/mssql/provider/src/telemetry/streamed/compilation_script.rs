//! Native Query Store rows and stream controls for host binding tests.
use super::{compilation_fixture as original, fixture_stream::observed::ObservedStream, *};
use crate::{
    read::scripted_input::{FakeRead, traced::ReadTrace},
    value::Rec,
};
use culprit_mssql_knowledge::{
    activity::MssqlActivityPoint,
    row::{NativeRow, Val},
};
use culprit_protocol::NativeReadContext;

pub const FIRST: &str = original::FIRST;
pub const LAST: &str = original::LAST;

pub fn authority(at: &str) -> NativeRow {
    original::authority(at).into_native()
}
pub fn row() -> NativeRow {
    crate::test_support::archive_rows::compilation_row().into_native()
}
pub fn original_waiter() -> (NativeReadContext, MssqlActivityPoint) {
    (
        crate::local_source::scripted_azure_context(&crate::activity::database_context::fixture::row(5)).unwrap(),
        crate::activity::fixture_metadata::compiler_waiter(),
    )
}
pub fn selected_sql() -> String {
    crate::query_store::costs::compilation_sql()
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
}

impl Default for Script {
    fn default() -> Self {
        Self {
            before: authority(FIRST),
            after: authority(LAST),
            shutdown: SourceShutdown::Quiescent,
            initial_stop: None,
            batches: vec![Ok(culprit_read::ReadBatch { rows: vec![row()], complete: true })],
        }
    }
}

impl Script {
    pub fn capture(self, budget: &CollectionBudget, focus: Option<LogicalFocus>) -> (LogicalCapture, Arc<ReadTrace>) {
        let before = Rec::from_native(self.before);
        let after = Rec::from_native(self.after);
        let mut io = original::with_authority(before, after, self.shutdown, focus.is_some());
        if let Some(stop) = self.initial_stop {
            io.native =
                FakeRead::new(vec![Ok(vec![Rec::of(&[("edition", Val::Int(5))])]), Err(ReadError::Stopped(stop))]);
        }
        io.native.shutdown = self.shutdown;
        io.batches = self
            .batches
            .into_iter()
            .map(|batch| {
                batch.map(|batch| culprit_read::ReadBatch {
                    rows: batch.rows.into_iter().map(Rec::from_native).collect(),
                    complete: batch.complete,
                })
            })
            .collect();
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
