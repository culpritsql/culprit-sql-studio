//! Native cache frames and physical calls used by the installed SQL Server binding's conformance tests.
use super::fixture_stream;
use crate::local_source::Context;
pub use culprit_mssql_knowledge::plan_cache::reads::cached_statements::fixture::with_role;
use culprit_mssql_knowledge::session::scripted::FakeRead;
use culprit_mssql_knowledge::{dataset::MssqlDataset, row::NativeRow};
use culprit_protocol::{DatasetFields, NativeReadContext};

pub const DATABASE_PREDICATE: &str = crate::cached_statements::DATABASE_PREDICATE;
pub fn grant_authority(at: &str) -> NativeRow {
    culprit_mssql_knowledge::plan_cache::reads::grants::fixture::authority(at)
}
pub fn grant_platform() -> NativeRow {
    culprit_mssql_knowledge::plan_cache::reads::grants::fixture::platform()
}
pub fn grant_row() -> NativeRow {
    culprit_mssql_knowledge::plan_cache::reads::grants::fixture::row()
}
pub fn grant_columns(available: bool) -> NativeRow {
    crate::grants::fixture::columns(available)
}
pub fn grant_statistics(row: NativeRow) -> culprit_mssql_knowledge::plan_cache::grants::StatementGrantStatistics {
    crate::grants::decode(&row, &culprit_mssql_knowledge::plan_cache::reads::grants::fixture::layout()).unwrap()
}
pub fn binding_sql() -> &'static str {
    crate::relational_inputs::binding_check_sql()
}
pub fn feature(visible: i64, present: i64) -> NativeRow {
    culprit_mssql_knowledge::plan_cache::reads::retained_definitions::fixture::feature(visible, present)
}
pub fn pressure() -> NativeRow {
    fixture_stream::pressure()
}
pub fn spill_columns() -> Vec<NativeRow> {
    culprit_mssql_knowledge::plan_cache::reads::cached_runtime::fixture::spill_columns()
}
/// A statement as the read of this dataset finds it, with the role of its database if the capture asks for that.
pub fn frame(dataset: DatasetFields<MssqlDataset>, writable: Option<bool>) -> NativeRow {
    let base = match dataset {
        DatasetFields::Native(MssqlDataset::CachedRuntime) => {
            culprit_mssql_knowledge::plan_cache::reads::cached_runtime::fixture::row()
        }
        _ => culprit_mssql_knowledge::plan_cache::reads::cached_definitions::fixture::row(),
    };
    match writable {
        Some(writable) => with_role(&base, writable),
        None => base,
    }
}
/// The first statement that a question names, and its plan.
pub fn statement_plan() -> NativeRow {
    with_role(&culprit_mssql_knowledge::plan_cache::reads::statement_plans::fixture::row(0), true)
}
/// The answer to the question which statements the cache has, when this one is all of them.
pub fn ranking(row: &NativeRow) -> Vec<NativeRow> {
    vec![culprit_mssql_knowledge::plan_cache::reads::cached_definitions::fixture::ranked(row, 1)]
}
pub fn module_row(sql: &str, xml: &str) -> NativeRow {
    culprit_mssql_knowledge::plan_cache::reads::cached_definitions::fixture::module_row(sql, xml)
}
pub fn statement_context(row: NativeRow) -> culprit_mssql_knowledge::plan_cache::runtime::CachedStatementContext {
    crate::cached_statements::context(&row).unwrap()
}
pub fn binding_row(row: NativeRow) -> NativeRow {
    culprit_mssql_knowledge::plan_cache::reads::relational_inputs::fixture::binding_row(&statement_context(row))
}
pub async fn original_owner(metadata: NativeRow, epoch: NativeRow, authority: NativeRow) -> NativeReadContext {
    let replies = [metadata, epoch, authority].into_iter().map(|row| Ok(vec![row])).collect();
    let mut probe = FakeRead::new(replies);
    let owner = Context::read(&mut probe, "fixture.invalid", 1433).await.unwrap();
    owner.completed(&owner).unwrap()
}
