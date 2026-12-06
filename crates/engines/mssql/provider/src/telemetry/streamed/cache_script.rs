//! Native cache frames and physical calls used by the installed SQL Server binding's conformance tests.
use super::{
    cache,
    fixture_stream::{self, StreamingRead, observed::ObservedStream},
};
use crate::{
    local_source::Context,
    read::{
        ReadError, ReadSession,
        scripted_input::{FakeRead, traced::ReadTrace},
    },
    value::Rec,
};
use culprit_mssql_knowledge::{
    plan_capture::cache::{CacheFocus, CacheRead},
    row::{NativeRow, Val},
};
use culprit_protocol::{CollectionBudget, NativeReadContext, SourceShutdown};
use culprit_read::ReadBatch;
use std::sync::Arc;

pub const DATABASE_PREDICATE: &str = crate::cached_statements::DATABASE_PREDICATE;
pub fn grant_authority(at: &str) -> NativeRow {
    crate::grants::fixture::authority(at).into_native()
}
pub fn grant_platform() -> NativeRow {
    crate::grants::fixture::platform().into_native()
}
pub fn grant_columns(available: bool) -> NativeRow {
    crate::grants::fixture::columns(available).into_native()
}
pub fn grant_statistics(row: NativeRow) -> culprit_mssql_knowledge::plan_cache::grants::StatementGrantStatistics {
    crate::grants::decode(&Rec::from_native(row), &crate::grants::fixture::layout()).unwrap()
}
pub fn binding_sql() -> &'static str {
    crate::relational_inputs::binding_check_sql()
}
pub fn feature(visible: i64, present: i64) -> NativeRow {
    crate::retained_definitions::fixture::feature(visible, present).into_native()
}
pub fn pressure() -> NativeRow {
    fixture_stream::pressure().into_native()
}
pub fn spill_columns() -> Vec<NativeRow> {
    crate::cached_runtime::fixture::spill_columns().into_iter().map(Rec::into_native).collect()
}
pub fn frame(read: CacheRead, writable: Option<bool>) -> NativeRow {
    let base = match read {
        CacheRead::Runtime => crate::cached_runtime::fixture::row(),
        CacheRead::StatementGrants => crate::grants::fixture::row(),
        CacheRead::Definitions | CacheRead::RetainedPlans => crate::cached_definitions::fixture::row(),
    }
    .into_native();
    match writable {
        Some(writable) => with_role(&base, writable),
        None => base,
    }
}
pub fn with_role(base: &NativeRow, writable: bool) -> NativeRow {
    assert!(base.columns().all(|(name, _)| name != "updateability"));
    NativeRow::new(
        base.columns().map(|(name, value)| (name, value.clone())).chain(std::iter::once((
            "updateability",
            Val::Text(if writable { "READ_WRITE" } else { "READ_ONLY" }.into()),
        ))),
    )
}
pub fn module_row(sql: &str, xml: &str) -> NativeRow {
    crate::cached_definitions::fixture::module_row(sql, xml).into_native()
}
pub fn statement_context(row: NativeRow) -> culprit_mssql_knowledge::plan_cache::runtime::CachedStatementContext {
    crate::cached_statements::context(&Rec::from_native(row)).unwrap()
}
pub fn binding_row(row: NativeRow) -> NativeRow {
    crate::relational_inputs::fixture::binding_row(&statement_context(row)).into_native()
}
pub async fn original_owner(metadata: NativeRow, epoch: NativeRow, authority: NativeRow) -> NativeReadContext {
    let replies = [metadata, epoch, authority].into_iter().map(|row| Ok(vec![Rec::from_native(row)])).collect();
    let mut probe = FakeRead::new(replies);
    let owner = Context::read(&mut probe, "fixture.invalid", 1433).await.unwrap();
    owner.completed(&owner).unwrap()
}

pub type Reply<T> = std::result::Result<T, ReadError>;
#[derive(Default)]
pub struct CacheScript {
    pub replies: Vec<Reply<Vec<NativeRow>>>,
    pub batches: Vec<Reply<ReadBatch<NativeRow>>>,
    pub pause_batches: bool,
    pub unconfirmed_shutdown: bool,
}
impl CacheScript {
    pub fn capture(
        self,
        read: CacheRead,
        budget: &CollectionBudget,
        focus: Option<CacheFocus>,
    ) -> culprit_model::Result<(cache::CacheCapture, Arc<ReadTrace>)> {
        let reader_budget = ReadSession::budget_after_setup(budget.clone())?;
        let native_rows = |rows: Vec<NativeRow>| rows.into_iter().map(Rec::from_native).collect();
        let replies = self.replies.into_iter().map(|reply| reply.map(native_rows)).collect();
        let mut native = FakeRead::new(replies).with_query_limit(reader_budget.max_queries);
        if self.unconfirmed_shutdown {
            native.shutdown = SourceShutdown::Unconfirmed;
        }
        let batches = self
            .batches
            .into_iter()
            .map(|batch| batch.map(|batch| ReadBatch { rows: native_rows(batch.rows), complete: batch.complete }))
            .collect();
        let io = StreamingRead { native, batches, starts: 0, pause_batches: self.pause_batches };
        let trace = Arc::new(ReadTrace::default());
        let source = cache::from_reader(
            ObservedStream { io, trace: trace.clone() },
            read,
            budget,
            focus,
            "fixture.invalid".into(),
            1433,
        );
        Ok((source, trace))
    }
}
