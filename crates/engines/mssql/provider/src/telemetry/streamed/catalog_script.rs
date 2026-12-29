//! Catalog-specific native rows, and what a catalog asks besides them.
use super::{
    OnSession, StreamedCapture,
    fixture_stream::{self, script::StreamScript},
};
use culprit_mssql_knowledge::{
    capture_recipes::{CaptureRead, DECLARED, Reader},
    catalog::{
        capture::CatalogRead,
        reads::{capture::fixture::known_objects, index_operations},
    },
    reads::DeclaredRead,
    row::NativeRow,
    session::{Opening, StreamRequest, scripted::traced::ReadTrace},
};
use culprit_protocol::{CollectionBudget, CollectionSubject};
use culprit_read::ReadBatch;
use std::sync::Arc;
/// A catalog that a script answers for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Catalog {
    /// It first asks which objects there are.
    Listed(CatalogRead),
    /// How often each index was used comes with one statement.
    IndexOperations,
}
impl From<CatalogRead> for Catalog {
    fn from(read: CatalogRead) -> Self {
        Self::Listed(read)
    }
}
impl Catalog {
    /// The recipe that reads it.
    pub fn recipe(self) -> &'static CaptureRead {
        let reads = |row: &&CaptureRead| match (self, row.reader()) {
            (Self::Listed(asked), Reader::Catalog(read)) => asked == read,
            (Self::IndexOperations, Reader::Declared(read)) => read == DeclaredRead::IndexOperations,
            _ => false,
        };
        DECLARED.iter().find(reads).unwrap()
    }

    pub fn row(self) -> NativeRow {
        match self {
            Self::Listed(read) => row(read),
            Self::IndexOperations => index_operations::fixture::row(),
        }
    }

    /// The one extra statement before reading an index list or its operational counters.
    pub fn layout(self) -> Option<Vec<NativeRow>> {
        match self {
            Self::Listed(CatalogRead::Indexes) => Some(Vec::new()),
            Self::Listed(_) => None,
            Self::IndexOperations => Some(vec![index_operations::fixture::layout_row(true, &[])]),
        }
    }

    /// How many data queries it takes if it has a few objects.
    pub fn statements(self) -> u32 {
        match self {
            Self::Listed(_) => 2,
            Self::IndexOperations => 1,
        }
    }

    /// Whether it asks for the right to see definitions, without which the server leaves objects out.
    pub fn proves_visibility(self) -> bool {
        matches!(self, Self::Listed(_))
    }
}
pub fn row(read: CatalogRead) -> NativeRow {
    match read {
        CatalogRead::Tables => culprit_mssql_knowledge::catalog::reads::tables::fixture::row(),
        CatalogRead::Indexes => culprit_mssql_knowledge::catalog::reads::indexes::fixture::row(),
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
pub fn clock(at: &str) -> NativeRow {
    fixture_stream::clock(at)
}
pub fn pressure() -> NativeRow {
    fixture_stream::pressure()
}
impl StreamScript {
    /// The script has the rows. Their list first asks which objects they belong to.
    pub fn with_known_objects(mut self, read: impl Into<Catalog>) -> Self {
        let rows = self.batches.iter().flatten().flat_map(|batch| &batch.rows);
        if let Catalog::Listed(read) = read.into() {
            let rows = known_objects(read, rows);
            self.batches.insert(0, Ok(ReadBatch { rows, complete: true }));
        }
        self
    }

    /// The capture of a catalog alone, without the session of a provider around it.
    pub fn catalog<D: StreamRequest>(
        self,
        catalog: D,
        budget: CollectionBudget,
    ) -> culprit_model::Result<(StreamedCapture<D>, Arc<ReadTrace>)>
    where
        D::Header: 'static,
        D::Row: 'static,
    {
        let (io, trace) = self.reader(&budget)?;
        let opening = Opening {
            subject: CollectionSubject::Database,
            budget,
            host: "fixture.invalid".into(),
            port: 1433,
            approval: None,
        };
        Ok((catalog.declare(opening, OnSession(io)), trace))
    }
}
