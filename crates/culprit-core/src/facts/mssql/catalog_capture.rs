//! Bind the qualified SQL Server catalog read to the installed snapshot format.

use crate::telemetry::NativeDataset;
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::MssqlDataset;

use super::MssqlFact;
use crate::{
    Observation, ObservationBody,
    facts::EngineFact,
    read_adapter::{PageBinding, SnapshotRecord, SnapshotSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::catalog::capture::{CatalogHeader, CatalogRead, CatalogRow};
use culprit_read::NativePagedCapture;
use std::convert::Infallible;
pub const fn catalog_dataset(read: CatalogRead) -> SnapshotDataset {
    match read.retained_dataset() {
        Some(dataset) => dataset,
        None => SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::IndexOperations)),
    }
}

pub struct CatalogBinding;
pub fn bind_catalog_capture<R>(
    reader: R,
    request: &CollectionRequest,
    read: CatalogRead,
) -> Result<SnapshotSource<R, CatalogBinding>>
where
    R: NativePagedCapture<Header = CatalogHeader, Row = CatalogRow, Settings = Infallible, Work = SourceReadMetrics>,
{
    request.validate()?;
    request.subject.require_database()?;
    if request.selection != CollectionSelection::plain_snapshot(catalog_dataset(read)) {
        return Err(CollectionStop::InvalidPage.error());
    }
    SnapshotSource::new(reader, CatalogBinding, request)
}
impl<R> PageBinding<R> for CatalogBinding
where
    R: NativePagedCapture<Header = CatalogHeader, Row = CatalogRow, Settings = Infallible, Work = SourceReadMetrics>,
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
    fn record(&self, row: CatalogRow, header: &CatalogHeader, _: &CollectionDescription) -> Result<SnapshotRecord> {
        let complete_scope = row.complete_scope();
        let fact = MssqlFact::from(row);
        if fact.catalog_read() != Some(header.read) {
            return Err(CollectionStop::InvalidPage.error());
        }
        let source = header.read.source();
        let record =
            match catalog_dataset(header.read).stream() {
                culprit_protocol::TelemetryStream::OperationalSamples => TelemetryRecord::Operational(
                    Observation::sample(source, fact.sample_key()?, ObservationBody::Engine(EngineFact::Mssql(fact))),
                ),
                culprit_protocol::TelemetryStream::ObjectDefinitions => TelemetryRecord::ObjectDefinition(
                    ObjectDefinitionRecord::new(source.into(), ObjectDefinitionFact::Engine(EngineFact::Mssql(fact)))?,
                ),
                _ => return Err(CollectionStop::InvalidPage.error()),
            };
        Ok(SnapshotRecord { source: source.into(), record, complete_scope })
    }
}
