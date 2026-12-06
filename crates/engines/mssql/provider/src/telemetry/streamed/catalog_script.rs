//! Catalog-specific native rows and the same catalog reader factory used by the provider.
use super::{
    catalog,
    fixture_stream::{self, script::StreamScript},
};
use crate::read::scripted_input::traced::ReadTrace;
use culprit_mssql_knowledge::{catalog::capture::CatalogRead, row::NativeRow};
use culprit_protocol::CollectionBudget;
use std::sync::Arc;
pub fn row(read: CatalogRead) -> NativeRow {
    match read {
        CatalogRead::Tables => crate::tables::fixture::row(),
        CatalogRead::Indexes => crate::indexes::fixture::row(),
        CatalogRead::IndexOperations => crate::index_operations::fixture::row(),
        CatalogRead::Partitions => crate::partitions::fixture::row(),
        CatalogRead::Columns => crate::columns::fixture::row(),
        CatalogRead::Statistics => crate::statistics::fixture::row(),
        CatalogRead::ForeignKeys => crate::foreign_keys::fixture::row(),
        CatalogRead::CheckConstraints => crate::check_constraints::fixture::row(),
        CatalogRead::Objects => crate::recorded::fixture::row(),
        CatalogRead::Triggers => crate::triggers::fixture::row(),
    }
    .into_native()
}
pub fn without_full_text(availability: i64) -> NativeRow {
    crate::tables::fixture::without_full_text(availability).into_native()
}
pub fn index_operation_layout() -> NativeRow {
    crate::index_operations::fixture::layout_row(true, &[]).into_native()
}
pub fn clock(at: &str) -> NativeRow {
    fixture_stream::clock(at).into_native()
}
pub fn pressure() -> NativeRow {
    fixture_stream::pressure().into_native()
}
impl StreamScript {
    pub fn catalog(
        self,
        read: CatalogRead,
        budget: &CollectionBudget,
    ) -> culprit_model::Result<(catalog::CatalogCapture, Arc<ReadTrace>)> {
        let budget = catalog::bounded_budget(budget);
        let (io, trace) = self.reader(&budget)?;
        Ok((catalog::from_reader(io, read, budget, "fixture.invalid".into(), 1433), trace))
    }
}
