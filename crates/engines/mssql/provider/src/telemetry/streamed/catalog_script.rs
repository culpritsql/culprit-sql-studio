//! Catalog-specific native rows, and what a catalog asks besides them.
use super::{
    OnSession, StreamedCapture,
    fixture_stream::{self, script::StreamScript},
};
use culprit_mssql_knowledge::{
    catalog::{
        self,
        reads::{self, capture::fixture::known_objects},
    },
    reads::DeclaredRead,
    row::NativeRow,
    session::{Opening, StreamRequest, scripted::traced::ReadTrace},
};
use culprit_protocol::{CollectionBudget, CollectionSubject};
use culprit_read::ReadBatch;
use std::sync::Arc;
/// What a script needs to know about a read of the catalog.
pub trait Catalog {
    fn row(self) -> NativeRow;
    /// What it asks before its rows, one answer for each statement: which columns the server has, and what it shows.
    fn layout(self) -> Vec<Vec<NativeRow>>;
    /// How many data queries it takes if it has a few objects.
    fn statements(self) -> u32;
}
impl Catalog for DeclaredRead {
    fn row(self) -> NativeRow {
        match self {
            Self::Tables => reads::tables::fixture::row(),
            Self::Indexes => reads::indexes::fixture::row(),
            Self::IndexOperations => reads::index_operations::fixture::row(),
            Self::Partitions => reads::partitions::fixture::row(),
            Self::Columns => reads::columns::fixture::row(),
            Self::Statistics => reads::statistics::fixture::row(),
            Self::ForeignKeys => reads::foreign_keys::fixture::row(),
            Self::CheckConstraints => catalog::check_constraints::fixture::row(),
            Self::Objects => catalog::objects::fixture::row(),
            Self::Triggers => reads::triggers::fixture::row(),
            other => panic!("{other:?} doesn't read the catalog"),
        }
    }
    fn layout(self) -> Vec<Vec<NativeRow>> {
        match self {
            Self::Tables => vec![reads::tables::fixture::columns()],
            Self::Indexes => vec![reads::indexes::fixture::columns(), Vec::new()],
            Self::IndexOperations => vec![vec![reads::index_operations::fixture::layout_row(true, &[])]],
            _ => Vec::new(),
        }
    }
    fn statements(self) -> u32 {
        // The others first ask which objects there are.
        if self == Self::IndexOperations { 1 } else { 2 }
    }
}
pub fn without_full_text(availability: i64) -> NativeRow {
    reads::tables::fixture::without_full_text(availability)
}
pub fn clock(at: &str) -> NativeRow {
    fixture_stream::clock(at)
}
pub fn pressure() -> NativeRow {
    fixture_stream::pressure()
}
impl StreamScript {
    /// The script has the rows. Their list first asks which objects they belong to.
    pub fn with_known_objects(mut self, read: DeclaredRead) -> Self {
        if read.statements() > 1 {
            let rows = known_objects(self.batches.iter().flatten().flat_map(|batch| &batch.rows));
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
            kept_failures: Default::default(),
        };
        Ok((catalog.declare(opening, OnSession(io)), trace))
    }
}
