//! Bind the qualified SQL Server catalog read to the installed snapshot format.

use super::MssqlFact;
use culprit_core::{
    Observation, ObservationBody,
    facts::EngineFact,
    read_adapter::{PageBinding, SnapshotRecord},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::catalog::capture::{CatalogHeader, CatalogRead, CatalogRow};
pub(crate) const fn catalog_dataset(read: CatalogRead) -> SnapshotDataset {
    read.dataset()
}

pub(crate) struct CatalogBinding(CatalogRead);
pub(crate) fn prepare_catalog_capture(request: &CollectionRequest, read: CatalogRead) -> Result<CatalogBinding> {
    request.validate()?;
    request.subject.require_database()?;
    match &request.selection {
        CollectionSelection::Snapshot { dataset, input: None } if *dataset == catalog_dataset(read) => {
            Ok(CatalogBinding(read))
        }
        _ => Err(CollectionStop::InvalidPage.error()),
    }
}
impl PageBinding<BuiltinCaptureFiles, CatalogHeader, CatalogRow> for CatalogBinding {
    fn description(&self, header: &CatalogHeader) -> Result<CollectionDescription> {
        Ok(CollectionDescription::of_read(
            header.target.clone(),
            header.partition.clone(),
            self.0.name(),
            SourceObservation::paged(PagedSnapshotDescription {
                dataset: catalog_dataset(self.0),
                observed_from: header.observed_from.clone(),
                sources: vec![self.0.source().into()],
            }),
        ))
    }
    fn record(&self, row: CatalogRow, _: &CatalogHeader, _: &CollectionDescription) -> Result<SnapshotRecord> {
        let complete_scope = row.complete_scope();
        let fact = MssqlFact::from(row);
        if fact.catalog_read() != Some(self.0) {
            return Err(CollectionStop::InvalidPage.error());
        }
        let source = self.0.source();
        let record =
            match catalog_dataset(self.0).stream() {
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
