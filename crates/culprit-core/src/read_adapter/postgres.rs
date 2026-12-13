//! Bind admitted PostgreSQL stream headers and their original rows to the host's records.

use culprit_postgres_knowledge::retention::RetentionCoverage;

use super::{PageBinding, SnapshotRecord};
use crate::{Observation, ObservationBody, telemetry::*};
use culprit_model::MeasurementScope;
use culprit_model::error::Result;
use culprit_model::{
    catalog::NativeCatalogCounters, error_detail::CollectionStop, native_counters::NativeCounterSet,
    time::SourceContinuity,
};
use culprit_postgres_knowledge::{
    family::catalog::DefinitionIdentity,
    paged_capture::{PageHeader, PageRead, PageRow},
    retention::read::scope_complete,
};
use culprit_read::{ClientReadMetrics, NativePagedCapture};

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

impl<R: NativePagedCapture<Header = PageHeader, Row = PageRow, Settings = u32, Work = ClientReadMetrics>> PageBinding<R>
    for PostgresPageBinding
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
                matches!(header.read, PageRead::Settings).then(|| settings_context(header.version)),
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
    fn record(
        &self,
        row: &PageRow,
        header: &PageHeader,
        description: &CollectionDescription,
    ) -> Result<SnapshotRecord> {
        let (source, record) = bind_row(row, header, description)?;
        let complete_scope = !matches!(header.read, PageRead::Cleanup) || scope_complete(&source, header.standby);
        Ok(SnapshotRecord { source, record, complete_scope })
    }
    fn settings(&self, version: u32) -> Result<NativeSettingsContext> {
        Ok(settings_context(version))
    }
    fn work(&self, work: ClientReadMetrics) -> ReadWorkMetrics {
        work.into()
    }
}
fn settings_context(version: u32) -> NativeSettingsContext {
    NativeSettingsContext { format: NativeSettingsFormat::PostgresSettings, version: version.to_string() }
}
fn bind_row(
    row: &PageRow,
    header: &PageHeader,
    description: &CollectionDescription,
) -> Result<(String, TelemetryRecord)> {
    match row {
        PageRow::StatementCounters(sample) => {
            let source = "pg_stat_statements";
            Ok((
                source.into(),
                TelemetryRecord::Operational(Observation::sample(
                    source,
                    sample.key()?,
                    ObservationBody::StatementCounters(sample.clone()),
                )),
            ))
        }
        PageRow::StatementDefinition(identity, original) => {
            let source = "pg_stat_statements";
            let definition = QueryDefinition::from_family_statement(
                identity.clone(),
                original.clone(),
                description,
                header.max_sql_bytes,
                header.owner.grammar(),
            )?;
            if header.execution.is_some() && definition.id != definition.identity.definition_id(description)? {
                return Err(CollectionStop::InvalidPage.error());
            }
            Ok((
                source.into(),
                TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
                    source.into(),
                    ObjectDefinitionFact::Statement(Box::new(definition)),
                )?),
            ))
        }
        PageRow::Catalog(kind, raw) => {
            let definition = bind_family_catalog(*kind, raw.clone(), &header.database_oid)?;
            let source = kind.source();
            let record = if *kind == culprit_protocol::CatalogDefinitionKind::Statistics {
                let counters = NativeCounterSet {
                    ratios: vec![],
                    ratio_gaps: vec![],
                    identity: definition.identity.clone(),
                    scope: MeasurementScope::Database,
                    counters: vec![],
                    properties: std::collections::BTreeMap::from([("object_type".into(), kind.object_type().into())]),
                };
                TelemetryRecord::Operational(Observation::sample(
                    source,
                    definition.key()?,
                    ObservationBody::CatalogCounters(Box::new(NativeCatalogCounters { catalog: definition, counters })),
                ))
            } else {
                TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
                    source.into(),
                    ObjectDefinitionFact::NativeCatalog(Box::new(definition)),
                )?)
            };
            Ok((source.into(), record))
        }
        PageRow::Setting(row) => Ok((
            "pg_settings".into(),
            TelemetryRecord::Setting(SettingObservation::from_family_setting(row.clone(), None)?),
        )),
        PageRow::CatalogCounters(source, row) => Ok((
            (*source).into(),
            TelemetryRecord::Operational(Observation::sample(
                *source,
                row.catalog.key()?,
                ObservationBody::CatalogCounters(row.clone()),
            )),
        )),
        PageRow::Replication(row) => {
            let point = crate::facts::postgres::bind_replication_point(row.as_ref().clone());
            Ok((point.source.clone(), TelemetryRecord::Replication(point)))
        }
        PageRow::Table(set) => {
            let source = "pg_stat_user_tables";
            Ok((
                source.into(),
                TelemetryRecord::Operational(Observation::sample(
                    source,
                    set.key()?,
                    ObservationBody::CounterSet(Box::new(set.clone())),
                )),
            ))
        }
        PageRow::Counters(source, counters) => Ok((
            source.clone(),
            TelemetryRecord::Operational(Observation::from_counters(source.clone(), counters.clone())?),
        )),
        PageRow::Retention(holder) => Ok((
            holder.source.clone(),
            TelemetryRecord::Operational(Observation::engine_sample(
                holder.source.clone(),
                holder.key()?,
                crate::facts::PostgresFact::Retention(holder.clone()).into(),
            )),
        )),
        PageRow::RetentionCoverage(coverage) => Ok((
            RetentionCoverage::SOURCE.into(),
            TelemetryRecord::Operational(Observation::engine_sample(
                RetentionCoverage::SOURCE,
                coverage.key()?,
                crate::facts::PostgresFact::RetentionCoverage(coverage.clone()).into(),
            )),
        )),
    }
}

mod jobs;
pub use jobs::bind_postgres_jobs;

mod recovery;
pub use recovery::bind_postgres_recovery;

mod transaction;
pub use transaction::bind_postgres_transaction;

mod blocking;
pub use blocking::bind_postgres_blocking;
