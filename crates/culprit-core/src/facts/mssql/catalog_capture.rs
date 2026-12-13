//! Bind the qualified SQL Server catalog read to the installed snapshot format.

use crate::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

use super::MssqlFact;
use crate::{
    Observation, ObservationBody,
    facts::EngineFact,
    read_adapter::{BoundPagedReader, PageBinding, SnapshotRecord, SnapshotSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::catalog::capture::{CatalogHeader, CatalogRead, CatalogRow};
use culprit_read::NativePagedCapture;
use std::convert::Infallible;
pub const fn catalog_dataset(read: CatalogRead) -> SnapshotDataset {
    match read {
        CatalogRead::Tables => SnapshotDataset::Tables,
        CatalogRead::Indexes => SnapshotDataset::Indexes,
        CatalogRead::IndexOperations => SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::IndexOperations)),
        CatalogRead::Statistics => SnapshotDataset::Statistics,
        CatalogRead::Columns => SnapshotDataset::Columns,
        CatalogRead::CheckConstraints => SnapshotDataset::CheckConstraints,
        CatalogRead::ForeignKeys => SnapshotDataset::ForeignKeys,
        CatalogRead::Objects => SnapshotDataset::Objects,
        CatalogRead::Triggers => SnapshotDataset::Triggers,
        CatalogRead::Partitions => SnapshotDataset::Partitions,
    }
}
pub struct CatalogBinding<W>(fn(W) -> ReadWorkMetrics);
pub fn bind_catalog_capture<R, W>(
    reader: R,
    request: &CollectionRequest,
    read: CatalogRead,
    work: fn(W) -> ReadWorkMetrics,
) -> Result<SnapshotSource<BoundPagedReader<R, CatalogBinding<W>>>>
where
    R: NativePagedCapture<Header = CatalogHeader, Row = CatalogRow, Settings = Infallible, Work = W>,
    W: Send,
{
    request.validate()?;
    request.subject.require_database()?;
    if request.selection != CollectionSelection::plain_snapshot(catalog_dataset(read)) {
        return Err(CollectionStop::InvalidPage.error());
    }
    SnapshotSource::new(BoundPagedReader::new(reader, CatalogBinding(work)), request)
}
impl<R, W: Send> PageBinding<R> for CatalogBinding<W>
where
    R: NativePagedCapture<Header = CatalogHeader, Row = CatalogRow, Settings = Infallible, Work = W>,
{
    fn description(&self, header: &CatalogHeader) -> Result<CollectionDescription> {
        Ok(CollectionDescription {
            target: header.target.clone(),
            partition: header.partition.clone(),
            source: header.read.name().into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::paged(PagedSnapshotDescription {
                dataset: catalog_dataset(header.read),
                observed_from: header.observed_from.clone(),
                sources: vec![header.read.source().into()],
            }),
        })
    }
    fn record(&self, row: &CatalogRow, header: &CatalogHeader, _: &CollectionDescription) -> Result<SnapshotRecord> {
        if row.read() != header.read {
            return Err(CollectionStop::InvalidPage.error());
        }
        let source = header.read.source();
        let (key, fact) = match row {
            CatalogRow::Table(v) => (Some(v.identity.key()?), MssqlFact::MssqlTable(v.clone())),
            CatalogRow::Index(v) => (Some(v.key()?), MssqlFact::MssqlIndex(v.clone())),
            CatalogRow::IndexOperations(v) => (Some(v.identity.key()?), MssqlFact::MssqlIndexOperations(v.clone())),
            CatalogRow::Statistics(v) => (Some(v.key()?), MssqlFact::MssqlStatistics(v.clone())),
            CatalogRow::Column(v) => (None, MssqlFact::MssqlColumn(v.clone())),
            CatalogRow::CheckConstraint(v) => (None, MssqlFact::MssqlCheckConstraint(v.clone())),
            CatalogRow::ForeignKey(v) => (None, MssqlFact::MssqlForeignKey(v.clone())),
            CatalogRow::Object(v) => (None, MssqlFact::MssqlObject(v.clone())),
            CatalogRow::Trigger(v) => (None, MssqlFact::MssqlDmlTrigger(v.clone())),
            CatalogRow::Partition(v) => (None, MssqlFact::MssqlPartitionBoundary(v.clone())),
        };
        let fact = EngineFact::Mssql(fact);
        let record = match key {
            Some(key) => TelemetryRecord::Operational(Observation::sample(source, key, ObservationBody::Engine(fact))),
            None => TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
                source.into(),
                ObjectDefinitionFact::Engine(fact),
            )?),
        };
        Ok(SnapshotRecord { source: source.into(), record, complete_scope: row.complete_scope() })
    }
    fn settings(&self, settings: Infallible) -> Result<NativeSettingsContext> {
        match settings {}
    }
    fn work(&self, work: W) -> ReadWorkMetrics {
        (self.0)(work)
    }
}
