//! Catalog-specific native rows and the same catalog reader factory used by the provider.
use super::{
    OnSession, StreamedCapture,
    fixture_stream::{self, script::StreamScript},
};
use culprit_mssql_knowledge::session::scripted::traced::ReadTrace;
use culprit_mssql_knowledge::session::{Opening, StreamRequest};
use culprit_mssql_knowledge::{
    catalog::{capture::CatalogRead, reads::capture::CatalogRequest},
    row::NativeRow,
};
use culprit_protocol::{CollectionBudget, CollectionSubject};
use std::sync::Arc;
pub fn row(read: CatalogRead) -> NativeRow {
    match read {
        CatalogRead::Tables => culprit_mssql_knowledge::catalog::reads::tables::fixture::row(),
        CatalogRead::Indexes => culprit_mssql_knowledge::catalog::reads::indexes::fixture::row(),
        CatalogRead::IndexOperations => culprit_mssql_knowledge::catalog::reads::index_operations::fixture::row(),
        CatalogRead::Partitions => culprit_mssql_knowledge::catalog::reads::partitions::fixture::row(),
        CatalogRead::Columns => culprit_mssql_knowledge::catalog::reads::columns::fixture::row(),
        CatalogRead::Statistics => culprit_mssql_knowledge::catalog::reads::statistics::fixture::row(),
        CatalogRead::ForeignKeys => culprit_mssql_knowledge::catalog::reads::foreign_keys::fixture::row(),
        CatalogRead::CheckConstraints => culprit_mssql_knowledge::catalog::check_constraints::fixture::row(),
        CatalogRead::Objects => culprit_mssql_knowledge::catalog::objects::fixture::row(),
        CatalogRead::Triggers => culprit_mssql_knowledge::catalog::reads::triggers::fixture::row(),
    }
}
pub fn without_full_text(availability: i64) -> NativeRow {
    culprit_mssql_knowledge::catalog::reads::tables::fixture::without_full_text(availability)
}
pub fn index_operation_layout() -> NativeRow {
    culprit_mssql_knowledge::catalog::reads::index_operations::fixture::layout_row(true, &[])
}
pub fn clock(at: &str) -> NativeRow {
    fixture_stream::clock(at)
}
pub fn pressure() -> NativeRow {
    fixture_stream::pressure()
}
impl StreamScript {
    pub fn catalog(
        self,
        request: CatalogRequest,
        budget: &CollectionBudget,
    ) -> culprit_model::Result<(StreamedCapture<CatalogRequest>, Arc<ReadTrace>)> {
        let budget = crate::capture_budgets::catalog(request.read, budget);
        let (io, trace) = self.reader(&budget)?;
        let opening = Opening {
            subject: CollectionSubject::Database,
            budget,
            host: "fixture.invalid".into(),
            port: 1433,
            approval: None,
        };
        Ok((request.declare(opening, OnSession(io)), trace))
    }
}
