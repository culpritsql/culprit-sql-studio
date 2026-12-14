//! Bind admitted PostgreSQL stream headers and their original rows to the host's records.

use super::{PageBinding, SnapshotRecord};
use crate::{Observation, ObservationBody, telemetry::*};
use culprit_model::error::Result;
use culprit_model::time::SourceContinuity;
use culprit_postgres_knowledge::{
    paged_capture::{PageHeader, PageRow},
    settings::cohort::PostgresSettingsContext,
};
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_read::NativePagedCapture;

pub struct PostgresPageBinding;

impl<
    R: NativePagedCapture<
            Header = PageHeader,
            Row = PageRow,
            Settings = PostgresSettingsContext,
            Work = ClientReadMetrics,
        >,
> PageBinding<BuiltinCaptureFiles, R> for PostgresPageBinding
{
    fn description(&self, header: &PageHeader) -> Result<CollectionDescription> {
        let snapshot = header.snapshot();
        let observation = match header.acquisition() {
            Some((execution, settings)) => {
                SourceObservation::paged_acquisition(snapshot, execution.clone(), settings.cloned().map(Into::into))
            }
            None => SourceObservation::paged(snapshot),
        };
        Ok(CollectionDescription {
            target: header.target().clone(),
            partition: header.partition().clone(),
            source: header.source().into(),
            continuity: SourceContinuity::Unverified,
            observation,
        })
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
        PageRow::StatementDefinition(original) => {
            let definition = header.statement(original, description)?;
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

mod progress;
pub use progress::{
    BoundPostgresProgress, PostgresProgressRead, bind_postgres_focused_frame, bind_postgres_progress,
    postgres_progress_focus,
};
