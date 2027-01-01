//! Bind admitted PostgreSQL stream headers and their original rows to the host's records.

use culprit_core::{
    Observation, ObservationBody,
    read_adapter::{PageBinding, SettingsBinding, SnapshotRecord},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_postgres_knowledge::{
    paged_capture::{PageHeader, PageRow},
    replication::{ReplicationPoint, ReplicationRead},
    settings::cohort::PostgresSettingsContext,
};
use culprit_protocol::{CollectionStop, ShownStatements, StatementPopulation};

pub struct PostgresPageBinding;

impl PageBinding<BuiltinCaptureFiles, PageHeader, PageRow> for PostgresPageBinding {
    fn description(&self, header: &PageHeader) -> Result<CollectionDescription> {
        let snapshot = header.snapshot();
        let observation = match header.acquisition() {
            Some((execution, settings)) => SourceObservation::paged_acquisition(
                snapshot,
                execution.clone(),
                settings.map(|settings| self.settings(settings.clone())),
            ),
            None => SourceObservation::paged(snapshot),
        };
        Ok(CollectionDescription::of_read(
            header.target().clone(),
            header.partition().clone(),
            header.source(),
            observation,
        ))
    }

    fn record(&self, row: PageRow, header: &PageHeader, description: &CollectionDescription) -> Result<SnapshotRecord> {
        header.qualify(row)?.bind(|source, row| bind_row(row, source, header, description))
    }
}

impl SettingsBinding<PostgresSettingsContext, NativeSettingsContext> for PostgresPageBinding {
    fn settings(&self, context: PostgresSettingsContext) -> NativeSettingsContext {
        NativeSettingsContext { format: context.format.into(), version: context.version }
    }
}

fn bind_row(
    row: PageRow,
    source: &str,
    header: &PageHeader,
    description: &CollectionDescription,
) -> Result<TelemetryRecord> {
    Ok(match row {
        PageRow::StatementPopulation(all) => TelemetryRecord::Operational(Observation::sample(
            source,
            StatementPopulation::KEY,
            ObservationBody::StatementPopulation(all),
        )),
        PageRow::StatementCounters(block) => TelemetryRecord::Operational(Observation::sample(
            source,
            block.key()?,
            ObservationBody::StatementCounterBlock(block),
        )),
        PageRow::ShownStatements(known) => TelemetryRecord::Operational(Observation::sample(
            source,
            ShownStatements::KEY,
            ObservationBody::ShownStatements(Box::new(header.shown(known, description)?)),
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
        PageRow::Replication(row) => TelemetryRecord::Replication(bind_replication_point(*row)),
        PageRow::Table(set) | PageRow::Counters(_, set) => {
            TelemetryRecord::Operational(Observation::from_counters(source, set)?)
        }
        PageRow::Retention(holder) => TelemetryRecord::Operational(Observation::engine_sample(
            source,
            holder.key()?,
            culprit_postgres_knowledge::facts::PostgresFact::Retention(holder).into(),
        )),
        PageRow::RetentionCoverage(coverage) => TelemetryRecord::Operational(Observation::engine_sample(
            source,
            coverage.key()?,
            culprit_postgres_knowledge::facts::PostgresFact::RetentionCoverage(coverage).into(),
        )),
    })
}

pub(crate) fn bind_replication_point(point: ReplicationPoint) -> ReplicationObservation {
    ReplicationObservation { source: point.source, fact: ReplicationFact::Native(Box::new(point.sample)) }
}
pub(crate) fn bind_replication_read(read: ReplicationRead) -> Result<ReplicationSnapshot> {
    let snapshot = ReplicationSnapshot {
        context: read.context.into(),
        sources: read.sources,
        observations: read.observations.into_iter().map(bind_replication_point).collect(),
    };
    snapshot.is_valid().then_some(snapshot).ok_or_else(|| CollectionStop::InvalidPage.error())
}

mod activity;
pub use activity::{bind_locked_point, bind_postgres_activity};

mod jobs;
pub use jobs::bind_postgres_jobs;
pub(crate) use jobs::bind_timescale_job_read;

mod recovery;
pub use recovery::bind_postgres_recovery;

mod subscription;
pub(crate) use subscription::SUBSCRIPTION_WRITERS;
pub use subscription::bind_postgres_subscription_writers;

mod transaction;
pub use transaction::bind_postgres_transaction;

mod blocking;
pub use blocking::bind_postgres_blocking;

mod query_progress;
pub use query_progress::project_postgres_progress;

mod progress;
pub use progress::{
    BoundPostgresProgress, PostgresProgressRead, bind_postgres_focused_frame, bind_postgres_progress,
    postgres_progress_focus,
};
