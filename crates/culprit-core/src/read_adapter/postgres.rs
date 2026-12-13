//! Bind admitted PostgreSQL stream headers and their original rows to the host's records.

use super::{PageBinding, SnapshotRecord};
use crate::{Observation, ObservationBody, telemetry::*};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_postgres_knowledge::{
    paged_capture::{PageHeader, PageRead, PageRow},
    settings::cohort::PostgresSettingsContext,
};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_read::NativePagedCapture;

pub fn postgres_page_dataset(read: PageRead) -> SnapshotDataset {
    match read {
        PageRead::Statements => SnapshotDataset::StatementCounters,
        PageRead::Definitions => SnapshotDataset::StatementDefinitions,
        PageRead::Operational | PageRead::InstanceOperational => SnapshotDataset::Operational,
        PageRead::Settings => SnapshotDataset::Settings,
        PageRead::Tables => SnapshotDataset::Tables,
        PageRead::Indexes => SnapshotDataset::Indexes,
        PageRead::Replication => SnapshotDataset::Replication,
        PageRead::Sequences => SnapshotDataset::Sequences,
        PageRead::Cleanup => SnapshotDataset::Cleanup,
        PageRead::Catalog(kind) => kind.into(),
    }
}

pub struct PostgresPageBinding {
    request: CollectionRequest,
}
impl PostgresPageBinding {
    pub fn new(request: &CollectionRequest) -> Self {
        Self { request: request.clone() }
    }
}

impl<
    R: NativePagedCapture<
            Header = PageHeader,
            Row = PageRow,
            Settings = PostgresSettingsContext,
            Work = ClientReadMetrics,
        >,
> PageBinding<R> for PostgresPageBinding
{
    fn description(&self, header: &PageHeader) -> Result<CollectionDescription> {
        let snapshot = PagedSnapshotDescription {
            dataset: postgres_page_dataset(header.read),
            observed_from: header.observed_from.clone(),
            sources: header.sources.clone(),
        };
        let observation = match &header.execution {
            Some(execution) => SourceObservation::paged_acquisition(
                snapshot,
                Box::new(execution.clone()),
                header.settings.clone().map(Into::into),
            ),
            None => SourceObservation::paged(snapshot),
        };
        let description = CollectionDescription {
            target: header.target.clone(),
            partition: header.partition.clone(),
            source: header.read.name().into(),
            continuity: SourceContinuity::Unverified,
            observation,
        };
        if let Err(mismatch) = description.matches_request(&self.request) {
            return Err(CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch));
        }
        Ok(description)
    }
    fn record(&self, row: PageRow, header: &PageHeader, description: &CollectionDescription) -> Result<SnapshotRecord> {
        header.qualify(row)?.bind(|source, row| bind_row(row, source, header, description))
    }
}
impl From<PostgresSettingsContext> for NativeSettingsContext {
    fn from(context: PostgresSettingsContext) -> Self {
        Self { format: NativeSettingsFormat::PostgresSettings, version: context.version }
    }
}

fn bind_row(
    row: PageRow,
    source: &str,
    header: &PageHeader,
    description: &CollectionDescription,
) -> Result<TelemetryRecord> {
    Ok(match row {
        PageRow::StatementCounters(sample) => TelemetryRecord::Operational(Observation::sample(
            source,
            sample.key()?,
            ObservationBody::StatementCounters(sample),
        )),
        PageRow::StatementDefinition(identity, original) => {
            let definition = header.statement(identity, original, description)?;
            TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
                source.into(),
                ObjectDefinitionFact::Statement(Box::new(definition)),
            )?)
        }
        PageRow::Catalog(_, evidence) => TelemetryRecord::from_catalog(source, evidence)?,
        PageRow::Setting(row) => TelemetryRecord::Setting(row),
        PageRow::Index(row) | PageRow::Sequence(row) => {
            TelemetryRecord::from_catalog(source, culprit_model::catalog::CatalogEvidence::Counters(row))?
        }
        PageRow::Replication(row) => TelemetryRecord::Replication(crate::facts::postgres::bind_replication_point(*row)),
        PageRow::Table(set) | PageRow::Counters(_, set) => {
            TelemetryRecord::Operational(Observation::from_counters(source, set)?)
        }
        PageRow::Retention(holder) => TelemetryRecord::Operational(Observation::engine_sample(
            source,
            holder.key()?,
            crate::facts::PostgresFact::Retention(holder).into(),
        )),
        PageRow::RetentionCoverage(coverage) => TelemetryRecord::Operational(Observation::engine_sample(
            source,
            coverage.key()?,
            crate::facts::PostgresFact::RetentionCoverage(coverage).into(),
        )),
    })
}

mod jobs;
pub use jobs::bind_postgres_jobs;

mod recovery;
pub use recovery::bind_postgres_recovery;

mod transaction;
pub use transaction::bind_postgres_transaction;

mod blocking;
pub use blocking::bind_postgres_blocking;
