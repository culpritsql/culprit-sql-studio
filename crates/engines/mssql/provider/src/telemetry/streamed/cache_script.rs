//! Native cache frames and physical calls used by the installed SQL Server binding's conformance tests.
use super::{
    cache,
    fixture_stream::{self, script::StreamScript},
};
use crate::{
    local_source::Context,
    read::{
        scripted_input::{FakeRead, traced::ReadTrace},
    },
    value::Rec,
};
use culprit_mssql_knowledge::{
    plan_capture::cache::{CacheFocus, CacheRead},
    row::{NativeRow, Val},
};
use culprit_protocol::{CollectionBudget, NativeReadContext};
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

impl StreamScript {
    pub fn cache(self, read: CacheRead, budget: &CollectionBudget, focus: Option<CacheFocus>) -> culprit_model::Result<(cache::CacheCapture, Arc<ReadTrace>)> {
        let (io, trace) = self.reader(budget)?;
        let source = cache::from_reader(io, read, budget, focus, "fixture.invalid".into(), 1433);
        Ok((source, trace))
    }
}
