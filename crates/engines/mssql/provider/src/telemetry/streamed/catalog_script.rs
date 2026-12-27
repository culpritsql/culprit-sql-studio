//! Catalog-specific native rows and the same catalog reader factory used by the provider.
use super::{
    OnSession, StreamedCapture,
    fixture_stream::{self, script::StreamScript},
};
use culprit_mssql_knowledge::session::scripted::traced::ReadTrace;
use culprit_mssql_knowledge::session::{Opening, StreamRequest};
use culprit_mssql_knowledge::{
    catalog::{capture::CatalogRead, reads::capture::fixture::known_objects},
    row::NativeRow,
};
use culprit_protocol::{CollectionBudget, CollectionSubject};
use culprit_read::ReadBatch;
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
/// The one extra statement before reading an index list or its operational counters.
pub fn catalog_layout(read: CatalogRead) -> Option<Vec<NativeRow>> {
    match read {
        CatalogRead::Indexes => Some(Vec::new()),
        CatalogRead::IndexOperations => {
            Some(vec![culprit_mssql_knowledge::catalog::reads::index_operations::fixture::layout_row(true, &[])])
        }
        _ => None,
    }
}
pub fn clock(at: &str) -> NativeRow {
    fixture_stream::clock(at)
}
pub fn pressure() -> NativeRow {
    fixture_stream::pressure()
}
/// How many data queries a catalog with a few objects takes. A list first asks which objects there are.
pub fn statements(read: CatalogRead) -> u32 {
    1 + u32::from(known_objects(read, []).is_some())
}
impl StreamScript {
    /// The script has the rows. Their list first asks which objects they belong to.
    pub fn with_known_objects(mut self, read: CatalogRead) -> Self {
        let rows = self.batches.iter().flatten().flat_map(|batch| &batch.rows);
        if let Some(rows) = known_objects(read, rows) {
            self.batches.insert(0, Ok(ReadBatch { rows, complete: true }));
        }
        self
    }

    pub fn catalog(
        self,
        read: CatalogRead,
        budget: &CollectionBudget,
    ) -> culprit_model::Result<(StreamedCapture<CatalogRead>, Arc<ReadTrace>)> {
        let budget = crate::capture_budgets::catalog(read, budget);
        let (io, trace) = self.reader(&budget)?;
        let opening = Opening {
            subject: CollectionSubject::Database,
            budget,
            host: "fixture.invalid".into(),
            port: 1433,
            approval: None,
        };
        Ok((read.declare(opening, OnSession(io)), trace))
    }
}
