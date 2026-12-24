use crate::activity::reads::held::database_context::fixture::row;
use crate::local_source::Context;
use crate::resources::session_read::qualification::SourceReadMetrics;
use crate::resources::session_read::{NativeReadOwnerBinding, NativeSessionReadSummary, SourceSessionWork};
use crate::row::{NativeRow, Val, replace};
use crate::session_work::{Observation, SessionWork, observation};
use culprit_protocol::read_metrics::ClientReadMetrics;

pub fn authority(at: u32) -> Context {
    let row = replace(&row(5), &[("observed_at", Val::Text(format!("2020-01-01T06:00:{at:02}Z")))]);
    crate::local_source::fixture::test_azure_authority(&row).unwrap()
}

pub fn self_row(cpu: Option<i64>, memory: Option<i64>) -> NativeRow {
    NativeRow::of(&[
        ("collector_session_id", Val::Int(71)),
        ("collector_login_without_offset", Val::Text("2020-01-01T05:30:00.003".into())),
        ("collector_cpu_ms", cpu.map(Val::Int).unwrap_or(Val::Null)),
        ("collector_reads", Val::Int(9_007_199_254_740_993)),
        ("collector_logical_reads", Val::Int(200)),
        ("collector_dirty_marks", Val::Int(3)),
        ("collector_memory_pages", memory.map(Val::Int).unwrap_or(Val::Null)),
    ])
}

pub fn sample(authority: &Context, row: &NativeRow, ordinal: u32, generation: u64) -> Observation {
    observation(authority, row, ordinal, Some(generation))
}

pub fn body(work: &SessionWork) -> SourceSessionWork {
    work.snapshot().unwrap()
}

pub fn empty_client() -> ClientReadMetrics {
    ClientReadMetrics { connection_work: None, active_tasks: 0, untracked_tasks: 0, templates: vec![] }
}

pub fn captured(work: &SessionWork) -> SourceReadMetrics {
    SourceReadMetrics::unqualified(empty_client(), Some(body(work)))
}

pub fn public(work: &SessionWork) -> NativeSessionReadSummary {
    let read = captured(work);
    assert!(read.is_valid());
    let reference = read.session_work_digest().unwrap();
    read.session.as_ref().unwrap().summary(reference, NativeReadOwnerBinding::Unverified)
}

pub fn measured(work: &SessionWork) -> Option<u64> {
    let NativeSessionReadSummary { interval, .. } = public(work);
    interval.and_then(|interval| interval.cpu_ms).map(culprit_model::Counter::get)
}

pub fn completed() -> SessionWork {
    let mut work = SessionWork::default();
    work.observe(sample(&authority(0), &self_row(Some(10), Some(30)), 3, 1));
    work.observe(sample(&authority(1), &self_row(Some(17), Some(20)), 9, 1));
    work
}
