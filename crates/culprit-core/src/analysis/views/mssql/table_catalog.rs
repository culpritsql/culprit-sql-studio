//! Unpack the concrete catalog variants once. The native owner authenticates and interprets each population.
use crate::{
    Observation, ObservationBody, SnapshotDraft as Snapshot, TableStat,
    facts::{EngineFact, MssqlFact},
    telemetry::{CapturedOperationalRead, CollectionDescription},
};
use culprit_model::{Result, SourceOutcome, error_detail::CollectionStop, locate_error};
use culprit_mssql::catalog::interpretation::{
    CatalogObservation, CatalogOriginal, CatalogSource,
    scan::{CatalogScan, Table},
};
mod table_configuration;
pub use table_configuration::{
    full_text_for_tables, full_text_from_original, temporal_for_tables, temporal_from_original,
};

pub(super) fn scan(snapshot: &Snapshot) -> CatalogScan<'_> {
    CatalogScan { engine: &snapshot.server.engine, sources: &snapshot.sources }
}

pub(super) fn table(table: &TableStat) -> Option<Table<'_>> {
    Some(Table { schema: &table.schema, name: &table.name, is_heap: table.is_heap, native: table.mssql.as_ref()? })
}

pub struct MssqlCatalogEvidence<'a> {
    pub description: &'a CollectionDescription,
    pub observations: &'a [&'a Observation],
    pub source: &'a SourceOutcome,
    pub read_complete: bool,
}

impl<'a> MssqlCatalogEvidence<'a> {
    pub(super) fn bind(self) -> Result<CatalogOriginal<'a>> {
        original(
            self.description,
            self.observations.iter().copied(),
            CatalogSource::Archive(self.source),
            self.read_complete,
        )
    }
}

pub(super) fn captured<'a>(
    read: &'a CapturedOperationalRead,
    source: CatalogSource<'_>,
) -> Result<CatalogOriginal<'a>> {
    if !read.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    original(&read.description, read.observations.iter(), source, read.read_complete)
}

pub(crate) fn recorded(input: crate::evidence::OperationalRows<'_>) -> Result<CatalogOriginal<'_>> {
    original(input.source, input.observations.iter().copied(), CatalogSource::Recorded, input.read_complete)
}

pub(crate) fn original<'a>(
    description: &CollectionDescription,
    observations: impl ExactSizeIterator<Item = &'a Observation>,
    source: CatalogSource<'_>,
    read_complete: bool,
) -> Result<CatalogOriginal<'a>> {
    let snapshot =
        description.observation.snapshot().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    let rows = observations.map(|row| match &row.body {
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlTable(table))) => {
            Ok(CatalogObservation::Table(row.observed_sample(), table))
        }
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlIndex(index))) => {
            Ok(CatalogObservation::Index(row.observed_sample(), index))
        }
        _ => Err(locate_error!(CollectionStop::InvalidPage.error())),
    });
    CatalogOriginal::bind(snapshot, description.snapshot_read_context()?, source, read_complete, rows)
}
