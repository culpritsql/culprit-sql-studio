//! Scripted Query Store observations and native read accounting for the collector's measurement proof.
use super::{fixture_stream::*, *};
use crate::read::ReadBatch;
use crate::{
    read::{
        ReadResult,
        session_work::{Observation, SessionWork},
    },
    resources::test_support::{FakeRead, replace},
    value::{Rec, Val},
};
use culprit_mssql_knowledge::session::SqlServerSession;

pub(super) const FIRST: &str = "2020-01-01T08:01:00Z";
pub(super) const LAST: &str = "2020-01-01T08:01:01Z";

pub(super) fn authority(at: &str) -> Rec {
    replace(
        &culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(5),
        &[("observed_at", Val::Text(at.into()))],
    )
}
pub(super) fn native(before: Rec, after: Rec, shutdown: SourceShutdown) -> StreamingRead {
    with_authority(before, after, shutdown, true, "READ_WRITE")
}
fn recorded_state(state: &str) -> Rec {
    Rec::of(&[("actual_state_desc", Val::Text(state.into()))])
}
/// `recording` is what Query Store says of itself after the read.
pub(super) fn answers(before: Rec, after: Rec, selected: bool, recording: &str) -> Vec<ReadResult<Vec<Rec>>> {
    let (first_proof, last_proof) = if selected { (clock(LAST), after) } else { (after, clock(LAST)) };
    vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![before]),
        Ok(vec![clock(FIRST)]),
        Ok(vec![pressure()]),
        Ok(vec![pressure()]),
        Ok(vec![recorded_state(recording)]),
        Ok(vec![first_proof]),
        Ok(vec![last_proof]),
    ]
}
pub(super) fn with_authority(
    before: Rec,
    after: Rec,
    shutdown: SourceShutdown,
    selected: bool,
    recording: &str,
) -> StreamingRead {
    let mut native = FakeRead::new(answers(before, after, selected, recording));
    native.shutdown = shutdown;
    StreamingRead {
        native,
        batches: vec![batch(culprit_mssql_knowledge::query_store::reads::fixture::compilation_row(), true)].into(),
        starts: 0,
        pause_batches: false,
    }
}
pub(super) struct RecordedStream {
    pub(super) native: StreamingRead,
    pub(super) work: SessionWork,
}
#[async_trait::async_trait]
impl SqlServerSession for RecordedStream {
    fn observe_session_work(&mut self, observation: Observation) {
        self.work.observe(observation);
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
    fn queries(&self) -> u32 {
        self.native.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        Some(1)
    }
    async fn close(&mut self) -> SourceShutdown {
        let shutdown = self.native.close().await;
        self.work.close(shutdown, 1);
        shutdown
    }
}

impl NativeRead for RecordedStream {
    fn source_metrics(&self) -> Option<crate::SourceReadMetrics> {
        Some(crate::SourceReadMetrics::unqualified(
            culprit_protocol::read_metrics::ClientReadMetrics {
                connection_work: None,
                active_tasks: 0,
                untracked_tasks: 0,
                measured_loads: Default::default(),
                templates: vec![],
            },
            self.work.snapshot(),
        ))
    }
}
#[async_trait::async_trait]
impl NativeStreamRead for RecordedStream {
    async fn begin_stream(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<()> {
        self.native.begin_stream(sql, parameters, limit).await
    }
    async fn next_batch(&mut self) -> ReadResult<ReadBatch> {
        self.native.next_batch().await
    }
}
pub(super) fn measured_authority(at: &str, cpu: i64) -> Rec {
    let original = authority(at);
    let mut fields = original.columns().map(|(key, value)| (key, value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("collector_session_id", Val::Int(71)),
        ("collector_login_without_offset", Val::Text("2020-01-01T05:30:00.003".into())),
        ("collector_cpu_ms", Val::Int(cpu)),
        ("collector_reads", Val::Int(9_007_199_254_740_993)),
        ("collector_logical_reads", Val::Int(200 + cpu)),
        ("collector_dirty_marks", Val::Int(3)),
        ("collector_memory_pages", Val::Int(32)),
    ]);
    Rec::of(&fields)
}

#[cfg(feature = "native-test-support")]
#[derive(Clone, Copy)]
pub enum CompilationCostFixture {
    SelfCounters,
    MissingSelfCounters,
    IndependentObserver,
    ChangedOriginalSession,
}

#[cfg(feature = "native-test-support")]
pub fn compilation_cost_fixture(kind: CompilationCostFixture, budget: &CollectionBudget) -> LogicalCapture {
    use CompilationCostFixture::*;
    match kind {
        SelfCounters | MissingSelfCounters => {
            let (before, after) = match kind {
                SelfCounters => (measured_authority(FIRST, 10), measured_authority(LAST, 17)),
                _ => (authority(FIRST), authority(LAST)),
            };
            let io = RecordedStream {
                native: native(before, after, SourceShutdown::Quiescent),
                work: SessionWork::default(),
            };
            logical_capture(io, budget)
        }
        IndependentObserver | ChangedOriginalSession => {
            let mut after = measured_authority(LAST, 17);
            if matches!(kind, ChangedOriginalSession) {
                after = replace(&after, &[("collector_session_id", Val::Int(99))]);
            }
            let io = crate::read::qualification::scripted_reader(
                vec![
                    Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
                    Ok(vec![measured_authority(FIRST, 11)]),
                    Ok(vec![clock(FIRST)]),
                    Ok(vec![pressure()]),
                    Ok(vec![pressure()]),
                    Ok(vec![recorded_state("READ_WRITE")]),
                    Ok(vec![clock(LAST)]),
                    Ok(vec![after]),
                ],
                vec![batch(culprit_mssql_knowledge::query_store::reads::fixture::compilation_row(), true).unwrap()],
                budget.clone(),
            );
            logical_capture(io, budget)
        }
    }
}

#[cfg(feature = "native-test-support")]
fn logical_capture(io: impl NativeStreamRead + 'static, budget: &CollectionBudget) -> LogicalCapture {
    Box::new(LogicalReader::new(
        io,
        LogicalRead::QueryCompilation,
        budget,
        None,
        "fixture.invalid".into(),
        1433,
        SnapshotPurpose::NativeCostMeasurement,
    ))
}
