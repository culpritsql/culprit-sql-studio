//! Closed per-engine fact catalogs across live scans, background captures, and warehouse storage.
//!
//! Each engine defines **one** fact enum (`MssqlFact`, `PostgresFact`, `MysqlFact`, `YugabyteFact`, `ClickhouseFact`,
//! `SqliteFact`), carried inside [`EngineFact`]. Shared code may inspect portable [`crate::ObservationBody`] variants;
//! only `<engine>` modules (`providers/culprit-<engine>`, `checks/<engine>`, `views/<engine>`) may name or match any
//! per-engine fact enum.

pub mod clickhouse;
pub mod mssql;
pub mod mysql;
pub mod postgres;
pub mod sqlite;
pub mod yugabyte;

pub use clickhouse::ClickhouseFact;
pub use mssql::MssqlFact;
pub use mysql::MysqlFact;
pub use postgres::PostgresFact;
pub use sqlite::SqliteFact;
pub use yugabyte::YugabyteFact;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::operations::{
    ClusterHealth, FreezeAge, IndexUsageScope, LoggedFailure, OperationalCounter, SequenceCapacity, SpaceUsage,
    SqliteFileHealth,
};
use crate::telemetry::DefinitionReference;
use crate::{Observation, ObservationBody, SnapshotDraft as Snapshot};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "engine", content = "fact", rename_all = "lowercase")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum EngineFact {
    Mssql(MssqlFact),
    Postgres(PostgresFact),
    Mysql(MysqlFact),
    Yugabyte(YugabyteFact),
    Clickhouse(ClickhouseFact),
    Sqlite(SqliteFact),
}

impl From<MssqlFact> for EngineFact {
    fn from(fact: MssqlFact) -> Self {
        Self::Mssql(fact)
    }
}

impl From<PostgresFact> for EngineFact {
    fn from(fact: PostgresFact) -> Self {
        Self::Postgres(fact)
    }
}

impl From<MysqlFact> for EngineFact {
    fn from(fact: MysqlFact) -> Self {
        Self::Mysql(fact)
    }
}

impl From<YugabyteFact> for EngineFact {
    fn from(fact: YugabyteFact) -> Self {
        Self::Yugabyte(fact)
    }
}

impl From<ClickhouseFact> for EngineFact {
    fn from(fact: ClickhouseFact) -> Self {
        Self::Clickhouse(fact)
    }
}

impl From<SqliteFact> for EngineFact {
    fn from(fact: SqliteFact) -> Self {
        Self::Sqlite(fact)
    }
}

impl EngineFact {
    fn admission_owner(&self) -> Option<crate::EngineId> {
        Some(self.engine())
    }

    pub(crate) fn definition_key(&self) -> crate::Result<String> {
        match self {
            Self::Mssql(fact) => fact.definition_key(),
            Self::Postgres(fact) => fact.definition_key(),
            Self::Mysql(fact) => fact.definition_key(),
            Self::Yugabyte(fact) => fact.definition_key(),
            Self::Clickhouse(fact) => fact.definition_key(),
            Self::Sqlite(fact) => fact.definition_key(),
        }
    }

    pub(crate) fn is_valid_definition(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_definition(),
            Self::Postgres(fact) => fact.is_valid_definition(),
            Self::Mysql(fact) => fact.is_valid_definition(),
            Self::Yugabyte(fact) => fact.is_valid_definition(),
            Self::Clickhouse(fact) => fact.is_valid_definition(),
            Self::Sqlite(fact) => fact.is_valid_definition(),
        }
    }

    pub(crate) fn retained_catalog_dataset(&self) -> Option<crate::telemetry::SnapshotDataset> {
        match self {
            Self::Mssql(fact) => fact.retained_catalog_dataset(),
            _ => None,
        }
    }

    pub(crate) fn redact_definition(&mut self, profile: &crate::Profile) -> crate::Result<()> {
        match self {
            Self::Mssql(fact) => fact.redact_definition(profile),
            Self::Postgres(fact) => fact.redact_definition(profile),
            Self::Mysql(fact) => fact.redact_definition(profile),
            Self::Yugabyte(fact) => fact.redact_definition(profile),
            Self::Clickhouse(fact) => fact.redact_definition(profile),
            Self::Sqlite(fact) => fact.redact_definition(profile),
        }
    }

    pub fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion> {
        match self {
            Self::Mssql(fact) => fact.captured_question(),
            Self::Postgres(fact) => fact.captured_question(),
            Self::Mysql(fact) => fact.captured_question(),
            Self::Yugabyte(fact) => fact.captured_question(),
            Self::Clickhouse(fact) => fact.captured_question(),
            Self::Sqlite(fact) => fact.captured_question(),
        }
    }

    pub(crate) fn focused_analysis(&self) -> Option<crate::telemetry::FocusedAnalysis> {
        match self {
            Self::Mssql(fact) => fact.focused_analysis(),
            Self::Postgres(fact) => fact.focused_analysis(),
            Self::Mysql(fact) => fact.focused_analysis(),
            Self::Sqlite(fact) => fact.focused_analysis(),
            Self::Clickhouse(fact) => fact.focused_analysis(),
            Self::Yugabyte(fact) => fact.focused_analysis(),
        }
    }

    pub fn engine(&self) -> crate::EngineId {
        match self {
            Self::Mssql(_) => crate::engine_ids::MSSQL,
            Self::Postgres(_) => crate::engine_ids::POSTGRES,
            Self::Mysql(_) => crate::engine_ids::MYSQL,
            Self::Yugabyte(_) => crate::engine_ids::YUGABYTE,
            Self::Clickhouse(_) => crate::engine_ids::CLICKHOUSE,
            Self::Sqlite(_) => crate::engine_ids::SQLITE,
        }
    }

    pub(crate) fn is_valid_sample(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_sample(),
            Self::Postgres(fact) => fact.is_valid_sample(),
            Self::Mysql(fact) => fact.is_valid_sample(),
            Self::Yugabyte(fact) => fact.is_valid_sample(),
            Self::Clickhouse(fact) => fact.is_valid_sample(),
            Self::Sqlite(fact) => fact.is_valid_sample(),
        }
    }

    pub(crate) fn matches_sample_key(&self, key: &str) -> bool {
        match self {
            Self::Mssql(fact) => fact.matches_sample_key(key),
            Self::Postgres(fact) => fact.matches_sample_key(key),
            Self::Mysql(fact) => fact.matches_sample_key(key),
            Self::Yugabyte(fact) => fact.matches_sample_key(key),
            Self::Clickhouse(fact) => fact.matches_sample_key(key),
            Self::Sqlite(fact) => fact.matches_sample_key(key),
        }
    }

    pub(crate) fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::Mssql(fact) => fact.matches_sample_source(source),
            Self::Postgres(fact) => fact.matches_sample_source(source),
            Self::Mysql(fact) => fact.matches_sample_source(source),
            Self::Yugabyte(fact) => fact.matches_sample_source(source),
            Self::Clickhouse(fact) => fact.matches_sample_source(source),
            Self::Sqlite(fact) => fact.matches_sample_source(source),
        }
    }

    pub(crate) fn redact_sample(&mut self, profile: &crate::Profile) {
        match self {
            Self::Mssql(fact) => fact.redact_sample(profile),
            Self::Postgres(fact) => fact.redact_sample(profile.grammar()),
            Self::Mysql(fact) => fact.redact_sample(),
            Self::Yugabyte(fact) => fact.redact_sample(),
            Self::Clickhouse(fact) => fact.redact_sample(),
            Self::Sqlite(fact) => fact.redact_sample(),
        }
    }

    pub(crate) fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>> {
        match self {
            Self::Mssql(fact) => fact.definition_fields(prefix),
            Self::Postgres(fact) => fact.definition_fields(prefix),
            Self::Mysql(fact) => fact.definition_fields(prefix),
            Self::Yugabyte(fact) => fact.definition_fields(prefix),
            Self::Clickhouse(fact) => fact.definition_fields(prefix),
            Self::Sqlite(fact) => fact.definition_fields(prefix),
        }
    }

    pub(crate) fn default_sample_scope(&self) -> crate::MeasurementScope {
        match self {
            Self::Mssql(fact) => fact.default_sample_scope(),
            Self::Postgres(fact) => fact.default_sample_scope(),
            Self::Mysql(fact) => fact.default_sample_scope(),
            Self::Yugabyte(fact) => fact.default_sample_scope(),
            Self::Clickhouse(fact) => fact.default_sample_scope(),
            Self::Sqlite(fact) => fact.default_sample_scope(),
        }
    }

    pub fn recovery_reader(
        &self,
        source: &crate::telemetry::CollectionDescription,
    ) -> Option<(crate::telemetry::FocusedRequestMembership, &crate::telemetry::ActivityObservation)> {
        match self {
            Self::Postgres(fact) => fact.recovery_reader(source),
            Self::Mssql(fact) => fact.recovery_reader(source),
            Self::Mysql(_) | Self::Clickhouse(_) | Self::Sqlite(_) | Self::Yugabyte(_) => None,
        }
    }

    pub fn is_jobs_scope(&self) -> bool {
        match self {
            Self::Postgres(fact) => fact.is_jobs_scope(),
            Self::Mysql(fact) => fact.is_jobs_scope(),
            Self::Mssql(fact) => fact.is_jobs_scope(),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub fn jobs_from_source(
        source: &crate::telemetry::CollectionDescription,
        observations: Vec<crate::Observation>,
        read_complete: bool,
    ) -> crate::Result<Self> {
        use crate::telemetry::{CollectionStop, SourceObservation};
        let SourceObservation::Snapshot { header: None, scope: Some(scope), .. } = &source.observation else {
            return Err(CollectionStop::InvalidPage.error());
        };
        match scope {
            Self::Mssql(fact) => fact.jobs_from_source(source, observations, read_complete).map(Self::Mssql),
            Self::Postgres(fact) => fact.jobs_from_source(source, observations, read_complete).map(Self::Postgres),
            Self::Mysql(fact) => fact.jobs_from_source(source, observations, read_complete).map(Self::Mysql),
            Self::Yugabyte(fact) => fact.jobs_from_source(source, observations, read_complete).map(Self::Yugabyte),
            Self::Clickhouse(fact) => fact.jobs_from_source(source, observations, read_complete).map(Self::Clickhouse),
            Self::Sqlite(fact) => fact.jobs_from_source(source, observations, read_complete).map(Self::Sqlite),
        }
    }

    pub fn is_valid_jobs_read(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_jobs_read(),
            Self::Postgres(fact) => fact.is_valid_jobs_read(),
            Self::Mysql(fact) => fact.is_valid_jobs_read(),
            Self::Yugabyte(fact) => fact.is_valid_jobs_read(),
            Self::Clickhouse(fact) => fact.is_valid_jobs_read(),
            Self::Sqlite(fact) => fact.is_valid_jobs_read(),
        }
    }

    pub fn jobs_context(&self) -> Option<&crate::telemetry::NativeReadContext> {
        match self {
            Self::Mssql(fact) => fact.jobs_context(),
            Self::Postgres(fact) => fact.jobs_context(),
            Self::Mysql(fact) => fact.jobs_context(),
            Self::Yugabyte(fact) => fact.jobs_context(),
            Self::Clickhouse(fact) => fact.jobs_context(),
            Self::Sqlite(fact) => fact.jobs_context(),
        }
    }

    pub fn native_failures_from_observations(
        engine: crate::EngineId,
        source: String,
        observed_from: String,
        observed_until: String,
        resource: Option<crate::telemetry::SharedResourceIdentity>,
        observations: &[crate::Observation],
    ) -> crate::Result<Self> {
        match engine {
            ref owner if *owner == crate::engine_ids::MSSQL => {
                mssql::native_failures_from_observations(source, observed_from, observed_until, resource, observations)
                    .map(Self::Mssql)
            }
            ref owner if *owner == crate::engine_ids::POSTGRES => postgres::native_failures_from_observations(
                source,
                observed_from,
                observed_until,
                resource,
                observations,
            )
            .map(Self::Postgres),
            ref owner if *owner == crate::engine_ids::MYSQL => {
                mysql::native_failures_from_observations(source, observed_from, observed_until, resource, observations)
                    .map(Self::Mysql)
            }
            ref owner if *owner == crate::engine_ids::YUGABYTE => yugabyte::native_failures_from_observations(
                source,
                observed_from,
                observed_until,
                resource,
                observations,
            )
            .map(Self::Yugabyte),
            ref owner if *owner == crate::engine_ids::CLICKHOUSE => clickhouse::native_failures_from_observations(
                source,
                observed_from,
                observed_until,
                resource,
                observations,
            )
            .map(Self::Clickhouse),
            ref owner if *owner == crate::engine_ids::SQLITE => {
                sqlite::native_failures_from_observations(source, observed_from, observed_until, resource, observations)
                    .map(Self::Sqlite)
            }
            _ => Err(crate::Error::invalid(crate::t!("collection.invalid_source"))),
        }
    }

    pub fn is_valid_native_failures_read(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_native_failures_read(),
            Self::Postgres(fact) => fact.is_valid_native_failures_read(),
            Self::Mysql(fact) => fact.is_valid_native_failures_read(),
            Self::Yugabyte(fact) => fact.is_valid_native_failures_read(),
            Self::Clickhouse(fact) => fact.is_valid_native_failures_read(),
            Self::Sqlite(fact) => fact.is_valid_native_failures_read(),
        }
    }

    pub fn native_failures_count(&self) -> Option<usize> {
        match self {
            Self::Mssql(fact) => fact.native_failures_count(),
            Self::Postgres(fact) => fact.native_failures_count(),
            Self::Mysql(fact) => fact.native_failures_count(),
            Self::Yugabyte(fact) => fact.native_failures_count(),
            Self::Clickhouse(fact) => fact.native_failures_count(),
            Self::Sqlite(fact) => fact.native_failures_count(),
        }
    }

    pub fn is_operational_health(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_operational_health(),
            Self::Postgres(fact) => fact.is_operational_health(),
            Self::Mysql(fact) => fact.is_operational_health(),
            Self::Yugabyte(fact) => fact.is_operational_health(),
            Self::Clickhouse(fact) => fact.is_operational_health(),
            Self::Sqlite(fact) => fact.is_operational_health(),
        }
    }

    pub fn is_jobs_fact(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_jobs_fact(),
            Self::Postgres(fact) => fact.is_jobs_fact(),
            Self::Mysql(fact) => fact.is_jobs_fact(),
            Self::Yugabyte(fact) => fact.is_jobs_fact(),
            Self::Clickhouse(fact) => fact.is_jobs_fact(),
            Self::Sqlite(fact) => fact.is_jobs_fact(),
        }
    }

    pub fn is_native_failures_fact(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_native_failures_fact(),
            Self::Postgres(fact) => fact.is_native_failures_fact(),
            Self::Mysql(fact) => fact.is_native_failures_fact(),
            Self::Yugabyte(fact) => fact.is_native_failures_fact(),
            Self::Clickhouse(fact) => fact.is_native_failures_fact(),
            Self::Sqlite(fact) => fact.is_native_failures_fact(),
        }
    }

    pub fn maintenance_progress(&self) -> Option<&crate::telemetry::MaintenanceProgressSnapshot> {
        match self {
            Self::Mssql(fact) => fact.maintenance_progress(),
            Self::Postgres(fact) => fact.maintenance_progress(),
            Self::Mysql(fact) => fact.maintenance_progress(),
            Self::Yugabyte(fact) => fact.maintenance_progress(),
            Self::Clickhouse(fact) => fact.maintenance_progress(),
            Self::Sqlite(fact) => fact.maintenance_progress(),
        }
    }

    pub fn maintenance_progress_mut(&mut self) -> Option<&mut crate::telemetry::MaintenanceProgressSnapshot> {
        match self {
            Self::Mssql(fact) => fact.maintenance_progress_mut(),
            Self::Postgres(fact) => fact.maintenance_progress_mut(),
            Self::Mysql(fact) => fact.maintenance_progress_mut(),
            Self::Yugabyte(fact) => fact.maintenance_progress_mut(),
            Self::Clickhouse(fact) => fact.maintenance_progress_mut(),
            Self::Sqlite(fact) => fact.maintenance_progress_mut(),
        }
    }

    pub fn render_messages(&mut self) {
        match self {
            Self::Mssql(fact) => fact.render_messages(),
            Self::Postgres(fact) => fact.render_messages(),
            Self::Mysql(fact) => fact.render_messages(),
            Self::Yugabyte(fact) => fact.render_messages(),
            Self::Clickhouse(fact) => fact.render_messages(),
            Self::Sqlite(fact) => fact.render_messages(),
        }
    }

    pub fn clear_recorded_text(&mut self) {
        match self {
            Self::Mssql(fact) => fact.clear_recorded_text(),
            Self::Postgres(fact) => fact.clear_recorded_text(),
            Self::Mysql(fact) => fact.clear_recorded_text(),
            Self::Yugabyte(fact) => fact.clear_recorded_text(),
            Self::Clickhouse(fact) => fact.clear_recorded_text(),
            Self::Sqlite(fact) => fact.clear_recorded_text(),
        }
    }

    pub fn as_file_health(&self) -> Option<&SqliteFileHealth> {
        match self {
            Self::Mssql(fact) => fact.as_file_health(),
            Self::Postgres(fact) => fact.as_file_health(),
            Self::Mysql(fact) => fact.as_file_health(),
            Self::Yugabyte(fact) => fact.as_file_health(),
            Self::Clickhouse(fact) => fact.as_file_health(),
            Self::Sqlite(fact) => fact.as_file_health(),
        }
    }

    pub fn as_multixact(&self) -> Option<&FreezeAge> {
        match self {
            Self::Mssql(fact) => fact.as_multixact(),
            Self::Postgres(fact) => fact.as_multixact(),
            Self::Mysql(fact) => fact.as_multixact(),
            Self::Yugabyte(fact) => fact.as_multixact(),
            Self::Clickhouse(fact) => fact.as_multixact(),
            Self::Sqlite(fact) => fact.as_multixact(),
        }
    }

    pub fn as_cluster_health(&self) -> Option<&ClusterHealth> {
        match self {
            Self::Mssql(fact) => fact.as_cluster_health(),
            Self::Postgres(fact) => fact.as_cluster_health(),
            Self::Mysql(fact) => fact.as_cluster_health(),
            Self::Yugabyte(fact) => fact.as_cluster_health(),
            Self::Clickhouse(fact) => fact.as_cluster_health(),
            Self::Sqlite(fact) => fact.as_cluster_health(),
        }
    }

    pub fn singleton_envelope(&self) -> Option<(&str, crate::MeasurementScope)> {
        match self {
            Self::Mssql(fact) => fact.singleton_envelope(),
            Self::Postgres(fact) => fact.singleton_envelope(),
            Self::Mysql(fact) => fact.singleton_envelope(),
            Self::Yugabyte(fact) => fact.singleton_envelope(),
            Self::Clickhouse(fact) => fact.singleton_envelope(),
            Self::Sqlite(fact) => fact.singleton_envelope(),
        }
    }

    pub(crate) fn is_sample_history_scope(&self, header: &crate::telemetry::SampleHistoryHeader) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_sample_history_scope(header),
            Self::Postgres(fact) => fact.is_sample_history_scope(header),
            Self::Mysql(fact) => fact.is_sample_history_scope(header),
            Self::Yugabyte(fact) => fact.is_sample_history_scope(header),
            Self::Clickhouse(fact) => fact.is_sample_history_scope(header),
            Self::Sqlite(fact) => fact.is_sample_history_scope(header),
        }
    }

    pub(crate) fn is_valid_sample_header(&self, header: &crate::telemetry::SampleHistoryHeader) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_sample_header(header),
            Self::Postgres(fact) => fact.is_valid_sample_header(header),
            Self::Mysql(fact) => fact.is_valid_sample_header(header),
            Self::Yugabyte(fact) => fact.is_valid_sample_header(header),
            Self::Clickhouse(fact) => fact.is_valid_sample_header(header),
            Self::Sqlite(fact) => fact.is_valid_sample_header(header),
        }
    }

    pub(crate) fn sample_covers_request(&self, header: &crate::telemetry::SampleHistoryHeader) -> bool {
        match self {
            Self::Mssql(fact) => fact.sample_covers_request(header),
            Self::Postgres(fact) => fact.sample_covers_request(header),
            Self::Mysql(fact) => fact.sample_covers_request(header),
            Self::Yugabyte(fact) => fact.sample_covers_request(header),
            Self::Clickhouse(fact) => fact.sample_covers_request(header),
            Self::Sqlite(fact) => fact.sample_covers_request(header),
        }
    }

    pub fn is_valid_sample_scope(
        &self,
        source: &crate::telemetry::CollectionDescription,
        header: &crate::telemetry::SampleHistoryHeader,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_sample_scope(source, header),
            Self::Postgres(fact) => fact.is_valid_sample_scope(source, header),
            Self::Mysql(fact) => fact.is_valid_sample_scope(source, header),
            Self::Yugabyte(fact) => fact.is_valid_sample_scope(source, header),
            Self::Clickhouse(fact) => fact.is_valid_sample_scope(source, header),
            Self::Sqlite(fact) => fact.is_valid_sample_scope(source, header),
        }
    }

    pub(crate) fn sample_coverage_state(
        &self,
        header: &crate::telemetry::SampleHistoryHeader,
    ) -> crate::Result<crate::SourceState> {
        match self {
            Self::Mssql(fact) => fact.sample_coverage_state(header),
            Self::Postgres(fact) => fact.sample_coverage_state(header),
            Self::Mysql(fact) => fact.sample_coverage_state(header),
            Self::Yugabyte(fact) => fact.sample_coverage_state(header),
            Self::Clickhouse(fact) => fact.sample_coverage_state(header),
            Self::Sqlite(fact) => fact.sample_coverage_state(header),
        }
    }

    pub(crate) fn accepts_resource_sample(
        &self,
        source: &crate::telemetry::CollectionDescription,
        header: &crate::telemetry::SampleHistoryHeader,
        row: &crate::telemetry::ResourceMeasurement,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.accepts_resource_sample(source, header, row),
            Self::Postgres(fact) => fact.accepts_resource_sample(source, header, row),
            Self::Mysql(fact) => fact.accepts_resource_sample(source, header, row),
            Self::Yugabyte(fact) => fact.accepts_resource_sample(source, header, row),
            Self::Clickhouse(fact) => fact.accepts_resource_sample(source, header, row),
            Self::Sqlite(fact) => fact.accepts_resource_sample(source, header, row),
        }
    }

    pub(crate) fn is_valid_focused_blocking_scope(
        &self,
        snapshot: &crate::telemetry::ActivitySnapshotDescription,
        result: &crate::telemetry::ActivityBlockingFocusResult,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_focused_blocking_scope(snapshot, result),
            Self::Postgres(fact) => fact.is_valid_focused_blocking_scope(snapshot, result),
            Self::Mysql(fact) => fact.is_valid_focused_blocking_scope(snapshot, result),
            Self::Yugabyte(fact) => fact.is_valid_focused_blocking_scope(snapshot, result),
            Self::Clickhouse(fact) => fact.is_valid_focused_blocking_scope(snapshot, result),
            Self::Sqlite(fact) => fact.is_valid_focused_blocking_scope(snapshot, result),
        }
    }

    pub(crate) fn is_valid_activity_source_read_header(
        &self,
        snapshot: &crate::telemetry::ActivitySnapshotDescription,
        header: &crate::telemetry::SourceReadHeader,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_activity_source_read_header(snapshot, header),
            Self::Postgres(fact) => fact.is_valid_activity_source_read_header(snapshot, header),
            Self::Mysql(fact) => fact.is_valid_activity_source_read_header(snapshot, header),
            Self::Yugabyte(fact) => fact.is_valid_activity_source_read_header(snapshot, header),
            Self::Clickhouse(fact) => fact.is_valid_activity_source_read_header(snapshot, header),
            Self::Sqlite(fact) => fact.is_valid_activity_source_read_header(snapshot, header),
        }
    }

    pub(crate) fn is_valid_activity_source_read_source(
        &self,
        source: &crate::telemetry::CollectionDescription,
        snapshot: &crate::telemetry::ActivitySnapshotDescription,
        header: &crate::telemetry::SourceReadHeader,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_activity_source_read_source(source, snapshot, header),
            Self::Postgres(fact) => fact.is_valid_activity_source_read_source(source, snapshot, header),
            Self::Mysql(fact) => fact.is_valid_activity_source_read_source(source, snapshot, header),
            Self::Yugabyte(fact) => fact.is_valid_activity_source_read_source(source, snapshot, header),
            Self::Clickhouse(fact) => fact.is_valid_activity_source_read_source(source, snapshot, header),
            Self::Sqlite(fact) => fact.is_valid_activity_source_read_source(source, snapshot, header),
        }
    }

    pub(crate) fn accepts_activity_row(&self, row: &crate::telemetry::ActivityObservation) -> bool {
        match self {
            Self::Mssql(fact) => fact.accepts_activity_row(row),
            Self::Postgres(fact) => fact.accepts_activity_row(row),
            Self::Mysql(fact) => fact.accepts_activity_row(row),
            Self::Yugabyte(fact) => fact.accepts_activity_row(row),
            Self::Clickhouse(fact) => fact.accepts_activity_row(row),
            Self::Sqlite(fact) => fact.accepts_activity_row(row),
        }
    }

    pub(crate) fn snapshot_collection(
        &self,
        snapshot: &crate::telemetry::StateSnapshotDescription,
    ) -> crate::telemetry::TelemetryCollection {
        match self {
            Self::Mssql(fact) => fact.snapshot_collection(snapshot),
            Self::Postgres(fact) => fact.snapshot_collection(snapshot),
            Self::Mysql(fact) => fact.snapshot_collection(snapshot),
            Self::Yugabyte(fact) => fact.snapshot_collection(snapshot),
            Self::Clickhouse(fact) => fact.snapshot_collection(snapshot),
            Self::Sqlite(fact) => fact.snapshot_collection(snapshot),
        }
    }

    pub(crate) fn activity_blocking_result(&self) -> Option<&crate::telemetry::ActivityBlockingFocusResult> {
        match self {
            Self::Mssql(fact) => fact.activity_blocking_result(),
            Self::Postgres(fact) => fact.activity_blocking_result(),
            Self::Mysql(fact) => fact.activity_blocking_result(),
            Self::Yugabyte(fact) => fact.activity_blocking_result(),
            Self::Clickhouse(fact) => fact.activity_blocking_result(),
            Self::Sqlite(fact) => fact.activity_blocking_result(),
        }
    }

    pub fn scope_activity_focus(&self) -> Option<&crate::telemetry::ActivityRequestFocus> {
        match self {
            Self::Mssql(fact) => fact.scope_activity_focus(),
            Self::Postgres(fact) => fact.scope_activity_focus(),
            Self::Mysql(fact) => fact.scope_activity_focus(),
            Self::Yugabyte(fact) => fact.scope_activity_focus(),
            Self::Clickhouse(fact) => fact.scope_activity_focus(),
            Self::Sqlite(fact) => fact.scope_activity_focus(),
        }
    }

    pub(crate) fn scope_diagnostic_focus(&self) -> Option<crate::telemetry::DiagnosticFocus> {
        match self {
            Self::Mssql(fact) => fact.scope_diagnostic_focus(),
            Self::Postgres(fact) => fact.scope_diagnostic_focus(),
            Self::Mysql(fact) => fact.scope_diagnostic_focus(),
            Self::Yugabyte(fact) => fact.scope_diagnostic_focus(),
            Self::Clickhouse(fact) => fact.scope_diagnostic_focus(),
            Self::Sqlite(fact) => fact.scope_diagnostic_focus(),
        }
    }

    pub(crate) fn scope_focus_key(&self) -> crate::Result<Option<String>> {
        match self {
            Self::Mssql(fact) => fact.scope_focus_key(),
            Self::Postgres(fact) => fact.scope_focus_key(),
            Self::Mysql(fact) => fact.scope_focus_key(),
            Self::Yugabyte(fact) => fact.scope_focus_key(),
            Self::Clickhouse(fact) => fact.scope_focus_key(),
            Self::Sqlite(fact) => fact.scope_focus_key(),
        }
    }

    pub(crate) fn snapshot_scope_covers_request(&self, snapshot: &crate::telemetry::StateSnapshotDescription) -> bool {
        match self {
            Self::Mssql(fact) => fact.snapshot_scope_covers_request(snapshot),
            Self::Postgres(fact) => fact.snapshot_scope_covers_request(snapshot),
            Self::Mysql(fact) => fact.snapshot_scope_covers_request(snapshot),
            Self::Yugabyte(fact) => fact.snapshot_scope_covers_request(snapshot),
            Self::Clickhouse(fact) => fact.snapshot_scope_covers_request(snapshot),
            Self::Sqlite(fact) => fact.snapshot_scope_covers_request(snapshot),
        }
    }

    pub(crate) fn scope_database_writable(&self) -> Option<bool> {
        match self {
            Self::Mssql(fact) => fact.scope_database_writable(),
            Self::Postgres(fact) => fact.scope_database_writable(),
            Self::Mysql(fact) => fact.scope_database_writable(),
            Self::Yugabyte(fact) => fact.scope_database_writable(),
            Self::Clickhouse(fact) => fact.scope_database_writable(),
            Self::Sqlite(fact) => fact.scope_database_writable(),
        }
    }

    pub(crate) fn investigation_database_writable(&self, is_shared_target: bool) -> Option<Option<bool>> {
        match self {
            Self::Mssql(fact) => fact.investigation_database_writable(is_shared_target),
            Self::Postgres(fact) => fact.investigation_database_writable(is_shared_target),
            Self::Mysql(fact) => fact.investigation_database_writable(is_shared_target),
            Self::Yugabyte(fact) => fact.investigation_database_writable(is_shared_target),
            Self::Clickhouse(fact) => fact.investigation_database_writable(is_shared_target),
            Self::Sqlite(fact) => fact.investigation_database_writable(is_shared_target),
        }
    }

    pub(crate) fn scope_partition_is_consistent(
        &self,
        source: &crate::telemetry::CollectionDescription,
        snapshot: &crate::telemetry::StateSnapshotDescription,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.scope_partition_is_consistent(source, snapshot),
            Self::Postgres(fact) => fact.scope_partition_is_consistent(source, snapshot),
            Self::Mysql(fact) => fact.scope_partition_is_consistent(source, snapshot),
            Self::Yugabyte(fact) => fact.scope_partition_is_consistent(source, snapshot),
            Self::Clickhouse(fact) => fact.scope_partition_is_consistent(source, snapshot),
            Self::Sqlite(fact) => fact.scope_partition_is_consistent(source, snapshot),
        }
    }

    pub(crate) fn matches_selection_scope(
        &self,
        source: &crate::telemetry::CollectionDescription,
        snapshot: &crate::telemetry::StateSnapshotDescription,
        request: &crate::telemetry::CollectionRequest,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.matches_selection_scope(source, snapshot, request),
            Self::Postgres(fact) => fact.matches_selection_scope(source, snapshot, request),
            Self::Mysql(fact) => fact.matches_selection_scope(source, snapshot, request),
            Self::Yugabyte(fact) => fact.matches_selection_scope(source, snapshot, request),
            Self::Clickhouse(fact) => fact.matches_selection_scope(source, snapshot, request),
            Self::Sqlite(fact) => fact.matches_selection_scope(source, snapshot, request),
        }
    }

    pub(crate) fn selection_recipe_kind(
        &self,
        dataset: crate::telemetry::SnapshotDataset,
    ) -> Option<crate::telemetry::FocusedRecipeKind> {
        match self {
            Self::Mssql(fact) => fact.selection_recipe_kind(dataset),
            Self::Postgres(fact) => fact.selection_recipe_kind(dataset),
            Self::Mysql(fact) => fact.selection_recipe_kind(dataset),
            Self::Yugabyte(fact) => fact.selection_recipe_kind(dataset),
            Self::Clickhouse(fact) => fact.selection_recipe_kind(dataset),
            Self::Sqlite(fact) => fact.selection_recipe_kind(dataset),
        }
    }

    pub(crate) fn is_valid_snapshot_selection(
        &self,
        subject: &crate::telemetry::CollectionSubject,
        dataset: crate::telemetry::SnapshotDataset,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_snapshot_selection(subject, dataset),
            Self::Postgres(fact) => fact.is_valid_snapshot_selection(subject, dataset),
            Self::Mysql(fact) => fact.is_valid_snapshot_selection(subject, dataset),
            Self::Yugabyte(fact) => fact.is_valid_snapshot_selection(subject, dataset),
            Self::Clickhouse(fact) => fact.is_valid_snapshot_selection(subject, dataset),
            Self::Sqlite(fact) => fact.is_valid_snapshot_selection(subject, dataset),
        }
    }

    pub(crate) fn selection_activity_focus(&self) -> Option<&crate::telemetry::ActivityRequestFocus> {
        match self {
            Self::Mssql(fact) => fact.selection_activity_focus(),
            Self::Postgres(fact) => fact.selection_activity_focus(),
            Self::Mysql(fact) => fact.selection_activity_focus(),
            Self::Yugabyte(fact) => fact.selection_activity_focus(),
            Self::Clickhouse(fact) => fact.selection_activity_focus(),
            Self::Sqlite(fact) => fact.selection_activity_focus(),
        }
    }

    pub(crate) fn selection_requires_authenticated_parent(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.selection_requires_authenticated_parent(),
            Self::Postgres(fact) => fact.selection_requires_authenticated_parent(),
            Self::Mysql(fact) => fact.selection_requires_authenticated_parent(),
            Self::Yugabyte(fact) => fact.selection_requires_authenticated_parent(),
            Self::Clickhouse(fact) => fact.selection_requires_authenticated_parent(),
            Self::Sqlite(fact) => fact.selection_requires_authenticated_parent(),
        }
    }

    pub(crate) fn selection_diagnostic_focus(
        &self,
        dataset: crate::telemetry::SnapshotDataset,
    ) -> Option<crate::telemetry::DiagnosticFocus> {
        match self {
            Self::Mssql(fact) => fact.selection_diagnostic_focus(dataset),
            Self::Postgres(fact) => fact.selection_diagnostic_focus(dataset),
            Self::Mysql(fact) => fact.selection_diagnostic_focus(dataset),
            Self::Yugabyte(fact) => fact.selection_diagnostic_focus(dataset),
            Self::Clickhouse(fact) => fact.selection_diagnostic_focus(dataset),
            Self::Sqlite(fact) => fact.selection_diagnostic_focus(dataset),
        }
    }

    pub(crate) fn is_recorded_execution_selection(&self, dataset: crate::telemetry::SnapshotDataset) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_recorded_execution_selection(dataset),
            Self::Postgres(fact) => fact.is_recorded_execution_selection(dataset),
            Self::Mysql(fact) => fact.is_recorded_execution_selection(dataset),
            Self::Yugabyte(fact) => fact.is_recorded_execution_selection(dataset),
            Self::Clickhouse(fact) => fact.is_recorded_execution_selection(dataset),
            Self::Sqlite(fact) => fact.is_recorded_execution_selection(dataset),
        }
    }

    pub(crate) fn matches_recorded_execution_scope(
        &self,
        dataset: crate::telemetry::SnapshotDataset,
        scope: &crate::telemetry::DiagnosticScope,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.matches_recorded_execution_scope(dataset, scope),
            Self::Postgres(fact) => fact.matches_recorded_execution_scope(dataset, scope),
            Self::Mysql(fact) => fact.matches_recorded_execution_scope(dataset, scope),
            Self::Yugabyte(fact) => fact.matches_recorded_execution_scope(dataset, scope),
            Self::Clickhouse(fact) => fact.matches_recorded_execution_scope(dataset, scope),
            Self::Sqlite(fact) => fact.matches_recorded_execution_scope(dataset, scope),
        }
    }

    pub(crate) fn accepts_scoped_operational_row(
        &self,
        source: &crate::telemetry::CollectionDescription,
        snapshot: &crate::telemetry::StateSnapshotDescription,
        row: &crate::Observation,
    ) -> crate::Result<Option<bool>> {
        match self {
            Self::Mssql(fact) => fact.accepts_scoped_operational_row(source, snapshot, row),
            Self::Postgres(fact) => fact.accepts_scoped_operational_row(source, snapshot, row),
            Self::Mysql(fact) => fact.accepts_scoped_operational_row(source, snapshot, row),
            Self::Yugabyte(fact) => fact.accepts_scoped_operational_row(source, snapshot, row),
            Self::Clickhouse(fact) => fact.accepts_scoped_operational_row(source, snapshot, row),
            Self::Sqlite(fact) => fact.accepts_scoped_operational_row(source, snapshot, row),
        }
    }

    pub(crate) fn fits_focused_request_memory_source(
        &self,
        source: &crate::telemetry::CollectionDescription,
        result: &crate::telemetry::ActivityRequestMemoryFocusResult,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.fits_focused_request_memory_source(source, result),
            Self::Postgres(fact) => fact.fits_focused_request_memory_source(source, result),
            Self::Mysql(fact) => fact.fits_focused_request_memory_source(source, result),
            Self::Yugabyte(fact) => fact.fits_focused_request_memory_source(source, result),
            Self::Clickhouse(fact) => fact.fits_focused_request_memory_source(source, result),
            Self::Sqlite(fact) => fact.fits_focused_request_memory_source(source, result),
        }
    }

    pub(crate) fn fits_restricted_source_read(
        &self,
        source: &crate::telemetry::CollectionDescription,
        dataset: crate::telemetry::SnapshotDataset,
        execution: &crate::telemetry::NativeReadContext,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.fits_restricted_source_read(source, dataset, execution),
            Self::Postgres(fact) => fact.fits_restricted_source_read(source, dataset, execution),
            Self::Mysql(fact) => fact.fits_restricted_source_read(source, dataset, execution),
            Self::Yugabyte(fact) => fact.fits_restricted_source_read(source, dataset, execution),
            Self::Clickhouse(fact) => fact.fits_restricted_source_read(source, dataset, execution),
            Self::Sqlite(fact) => fact.fits_restricted_source_read(source, dataset, execution),
        }
    }

    pub(crate) fn is_change_capture_sample(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_change_capture_sample(),
            Self::Postgres(fact) => fact.is_change_capture_sample(),
            Self::Mysql(fact) => fact.is_change_capture_sample(),
            Self::Yugabyte(fact) => fact.is_change_capture_sample(),
            Self::Clickhouse(fact) => fact.is_change_capture_sample(),
            Self::Sqlite(fact) => fact.is_change_capture_sample(),
        }
    }

    pub(crate) fn fits_unscoped_operational_source(&self, source: &crate::telemetry::CollectionDescription) -> bool {
        match self {
            Self::Mssql(fact) => fact.fits_unscoped_operational_source(source),
            Self::Postgres(fact) => fact.fits_unscoped_operational_source(source),
            Self::Mysql(fact) => fact.fits_unscoped_operational_source(source),
            Self::Yugabyte(fact) => fact.fits_unscoped_operational_source(source),
            Self::Clickhouse(fact) => fact.fits_unscoped_operational_source(source),
            Self::Sqlite(fact) => fact.fits_unscoped_operational_source(source),
        }
    }

    pub(crate) fn fits_readable_secondary_recovery_request(
        &self,
        request: &crate::telemetry::ActivityRequestFocus,
        source: &crate::telemetry::CollectionDescription,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.fits_readable_secondary_recovery_request(request, source),
            Self::Postgres(fact) => fact.fits_readable_secondary_recovery_request(request, source),
            Self::Mysql(fact) => fact.fits_readable_secondary_recovery_request(request, source),
            Self::Yugabyte(fact) => fact.fits_readable_secondary_recovery_request(request, source),
            Self::Clickhouse(fact) => fact.fits_readable_secondary_recovery_request(request, source),
            Self::Sqlite(fact) => fact.fits_readable_secondary_recovery_request(request, source),
        }
    }

    pub(crate) fn matches_readable_secondary_recovery_answer(
        &self,
        answer: &crate::telemetry::ReadableSecondaryRecoveryAnswer,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.matches_readable_secondary_recovery_answer(answer),
            Self::Postgres(fact) => fact.matches_readable_secondary_recovery_answer(answer),
            Self::Mysql(fact) => fact.matches_readable_secondary_recovery_answer(answer),
            Self::Yugabyte(fact) => fact.matches_readable_secondary_recovery_answer(answer),
            Self::Clickhouse(fact) => fact.matches_readable_secondary_recovery_answer(answer),
            Self::Sqlite(fact) => fact.matches_readable_secondary_recovery_answer(answer),
        }
    }

    pub(crate) fn withdraw_for_sharing(&mut self) -> crate::redact::FactShareDisposition {
        match self {
            Self::Mssql(fact) => fact.withdraw_for_sharing(),
            Self::Postgres(fact) => fact.withdraw_for_sharing(),
            Self::Mysql(fact) => fact.withdraw_for_sharing(),
            Self::Yugabyte(fact) => fact.withdraw_for_sharing(),
            Self::Clickhouse(fact) => fact.withdraw_for_sharing(),
            Self::Sqlite(fact) => fact.withdraw_for_sharing(),
        }
    }

    pub(crate) fn redact_for_sharing(
        &mut self,
        grammar: &crate::dialect::GrammarProfile,
        obs_source: &mut crate::SourceId,
        sources: &mut [crate::SourceOutcome],
    ) -> crate::redact::FactShareDisposition {
        match self {
            Self::Mssql(fact) => fact.redact_for_sharing(grammar, obs_source, sources),
            Self::Postgres(fact) => fact.redact_for_sharing(obs_source, sources),
            Self::Mysql(fact) => fact.redact_for_sharing(obs_source, sources),
            Self::Yugabyte(fact) => fact.redact_for_sharing(obs_source, sources),
            Self::Clickhouse(fact) => fact.redact_for_sharing(obs_source, sources),
            Self::Sqlite(fact) => fact.redact_for_sharing(obs_source, sources),
        }
    }

    pub(crate) fn is_withheld_replication_fact(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_withheld_replication_fact(),
            Self::Postgres(fact) => fact.is_withheld_replication_fact(),
            Self::Mysql(fact) => fact.is_withheld_replication_fact(),
            Self::Yugabyte(fact) => fact.is_withheld_replication_fact(),
            Self::Clickhouse(fact) => fact.is_withheld_replication_fact(),
            Self::Sqlite(fact) => fact.is_withheld_replication_fact(),
        }
    }

    pub(crate) fn redact_replication_for_sharing(&mut self) -> crate::Result<()> {
        match self {
            Self::Mssql(fact) => fact.redact_replication_for_sharing(),
            Self::Postgres(fact) => fact.redact_replication_for_sharing(),
            Self::Mysql(fact) => fact.redact_replication_for_sharing(),
            Self::Yugabyte(fact) => fact.redact_replication_for_sharing(),
            Self::Clickhouse(fact) => fact.redact_replication_for_sharing(),
            Self::Sqlite(fact) => fact.redact_replication_for_sharing(),
        }
    }

    pub fn current_request_statement(&self) -> Option<&crate::telemetry::DefinitionPayload> {
        match self {
            Self::Mssql(fact) => fact.current_request_statement(),
            Self::Postgres(fact) => fact.current_request_statement(),
            Self::Mysql(fact) => fact.current_request_statement(),
            Self::Yugabyte(fact) => fact.current_request_statement(),
            Self::Clickhouse(fact) => fact.current_request_statement(),
            Self::Sqlite(fact) => fact.current_request_statement(),
        }
    }
    pub(crate) fn is_current_request_work(&self) -> bool {
        self.current_request_statement().is_some()
    }

    pub(crate) fn fits_current_request_work_source(&self, source: &crate::telemetry::CollectionDescription) -> bool {
        match self {
            Self::Mssql(fact) => fact.fits_current_request_work_source(source),
            Self::Postgres(fact) => fact.fits_current_request_work_source(source),
            Self::Mysql(fact) => fact.fits_current_request_work_source(source),
            Self::Yugabyte(fact) => fact.fits_current_request_work_source(source),
            Self::Clickhouse(fact) => fact.fits_current_request_work_source(source),
            Self::Sqlite(fact) => fact.fits_current_request_work_source(source),
        }
    }

    pub(crate) fn matches_current_request_work_snapshot(
        &self,
        profile: crate::telemetry::CurrentRequestWorkProfile,
        context: &crate::telemetry::NativeReadContext,
        result: &crate::telemetry::FocusedRequestResult,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.matches_current_request_work_snapshot(profile, context, result),
            Self::Postgres(fact) => fact.matches_current_request_work_snapshot(profile, context, result),
            Self::Mysql(fact) => fact.matches_current_request_work_snapshot(profile, context, result),
            Self::Yugabyte(fact) => fact.matches_current_request_work_snapshot(profile, context, result),
            Self::Clickhouse(fact) => fact.matches_current_request_work_snapshot(profile, context, result),
            Self::Sqlite(fact) => fact.matches_current_request_work_snapshot(profile, context, result),
        }
    }

    pub(crate) fn is_maintenance_progress_sample(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_maintenance_progress_sample(),
            Self::Postgres(fact) => fact.is_maintenance_progress_sample(),
            Self::Mysql(fact) => fact.is_maintenance_progress_sample(),
            Self::Yugabyte(fact) => fact.is_maintenance_progress_sample(),
            Self::Clickhouse(fact) => fact.is_maintenance_progress_sample(),
            Self::Sqlite(fact) => fact.is_maintenance_progress_sample(),
        }
    }

    pub(crate) fn fits_maintenance_progress_source(&self, source: &crate::telemetry::CollectionDescription) -> bool {
        match self {
            Self::Mssql(fact) => fact.fits_maintenance_progress_source(source),
            Self::Postgres(fact) => fact.fits_maintenance_progress_source(source),
            Self::Mysql(fact) => fact.fits_maintenance_progress_source(source),
            Self::Yugabyte(fact) => fact.fits_maintenance_progress_source(source),
            Self::Clickhouse(fact) => fact.fits_maintenance_progress_source(source),
            Self::Sqlite(fact) => fact.fits_maintenance_progress_source(source),
        }
    }

    pub(crate) fn matches_maintenance_progress_snapshot(
        &self,
        context: &crate::telemetry::NativeReadContext,
        result: &crate::telemetry::FocusedRequestResult,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.matches_maintenance_progress_snapshot(context, result),
            Self::Postgres(fact) => fact.matches_maintenance_progress_snapshot(context, result),
            Self::Mysql(fact) => fact.matches_maintenance_progress_snapshot(context, result),
            Self::Yugabyte(fact) => fact.matches_maintenance_progress_snapshot(context, result),
            Self::Clickhouse(fact) => fact.matches_maintenance_progress_snapshot(context, result),
            Self::Sqlite(fact) => fact.matches_maintenance_progress_snapshot(context, result),
        }
    }

    pub(crate) fn redact_maintenance_statement(&mut self, redact_fn: fn(&mut crate::telemetry::NativeIdentity)) {
        match self {
            Self::Mssql(fact) => fact.redact_maintenance_statement(redact_fn),
            Self::Postgres(fact) => fact.redact_maintenance_statement(redact_fn),
            Self::Mysql(fact) => fact.redact_maintenance_statement(redact_fn),
            Self::Yugabyte(fact) => fact.redact_maintenance_statement(redact_fn),
            Self::Clickhouse(fact) => fact.redact_maintenance_statement(redact_fn),
            Self::Sqlite(fact) => fact.redact_maintenance_statement(redact_fn),
        }
    }

    pub(crate) fn tuning_key(&self) -> String {
        match self {
            Self::Mssql(fact) => fact.tuning_key(),
            Self::Postgres(fact) => fact.tuning_key(),
            Self::Mysql(fact) => fact.tuning_key(),
            Self::Yugabyte(fact) => fact.tuning_key(),
            Self::Clickhouse(fact) => fact.tuning_key(),
            Self::Sqlite(fact) => fact.tuning_key(),
        }
    }

    pub(crate) fn tuning_attribution_is_complete(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.tuning_attribution_is_complete(),
            Self::Postgres(fact) => fact.tuning_attribution_is_complete(),
            Self::Mysql(fact) => fact.tuning_attribution_is_complete(),
            Self::Yugabyte(fact) => fact.tuning_attribution_is_complete(),
            Self::Clickhouse(fact) => fact.tuning_attribution_is_complete(),
            Self::Sqlite(fact) => fact.tuning_attribution_is_complete(),
        }
    }

    pub(crate) fn is_valid_tuning_fact(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_tuning_fact(),
            Self::Postgres(fact) => fact.is_valid_tuning_fact(),
            Self::Mysql(fact) => fact.is_valid_tuning_fact(),
            Self::Yugabyte(fact) => fact.is_valid_tuning_fact(),
            Self::Clickhouse(fact) => fact.is_valid_tuning_fact(),
            Self::Sqlite(fact) => fact.is_valid_tuning_fact(),
        }
    }

    pub(crate) fn redact_tuning(&mut self, grammar: &crate::dialect::GrammarProfile) {
        match self {
            Self::Mssql(fact) => fact.redact_tuning(grammar),
            Self::Postgres(fact) => fact.redact_tuning(grammar),
            Self::Mysql(fact) => fact.redact_tuning(grammar),
            Self::Yugabyte(fact) => fact.redact_tuning(grammar),
            Self::Clickhouse(fact) => fact.redact_tuning(grammar),
            Self::Sqlite(fact) => fact.redact_tuning(grammar),
        }
    }
}

/// Summary of counter and file-health observations for CLI/MCP `waits` views, omitting private raw captures.
#[derive(Serialize)]
pub struct CountersSummary<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index_usage_scope: Option<IndexUsageScope>,
    pub log_failures: Vec<&'a LoggedFailure>,
    pub spaces: Vec<&'a SpaceUsage>,
    pub counters: Vec<&'a OperationalCounter>,
    pub sequences: Vec<&'a SequenceCapacity>,
    pub multixacts: Vec<&'a FreezeAge>,
    pub sqlite: Option<&'a SqliteFileHealth>,
    pub cluster: Option<&'a ClusterHealth>,
}

impl Snapshot {
    /// Borrow the lightweight counter and health summary without serializing or cloning raw histories and captures.
    pub fn counters_summary(&self) -> CountersSummary<'_> {
        CountersSummary {
            index_usage_scope: self.index_usage_scope(),
            log_failures: self.log_failures().collect(),
            spaces: self.spaces().collect(),
            counters: self.counters().collect(),
            sequences: self.sequences().collect(),
            multixacts: self.observations.iter().filter_map(|obs| obs.body.engine_fact()?.as_multixact()).collect(),
            sqlite: self.observations.iter().find_map(|obs| obs.body.engine_fact()?.as_file_health()),
            cluster: self.observations.iter().find_map(|obs| obs.body.engine_fact()?.as_cluster_health()),
        }
    }

    /// Whether the snapshot recorded any operational counter, capacity, or file-health observation for the dashboard
    /// health tile when pressure signals are absent.
    pub fn has_operational_health(&self) -> bool {
        self.observations.iter().any(|obs| match &obs.body {
            ObservationBody::Space(_) | ObservationBody::Counter(_) | ObservationBody::Sequence(_) => true,
            ObservationBody::Engine(fact) => fact.is_operational_health(),
            _ => false,
        })
    }

    /// Native job diagnostics and retained error buffers are independent source-owned assessments of the opt-in.
    /// An explicit unavailable/not-applicable source still counts as assessed; it never becomes successful evidence.
    pub fn native_failure_diagnostics_assessed(&self) -> bool {
        crate::SnapshotOptIn::NativeFailures.is_assessed(self)
    }

    /// Borrow whichever maintenance-progress snapshot this snapshot carries.
    pub fn maintenance_progress(&self) -> Option<&crate::telemetry::MaintenanceProgressSnapshot> {
        self.observations.iter().find_map(|obs| obs.body.engine_fact()?.maintenance_progress())
    }

    /// Borrow whichever scheduler/agent/event jobs fact this snapshot carries.
    pub fn jobs_fact(&self) -> Option<&EngineFact> {
        self.observations.iter().find_map(|obs| obs.body.engine_fact().filter(|fact| fact.is_jobs_fact()))
    }

    pub fn jobs_fact_mut(&mut self) -> Option<&mut EngineFact> {
        self.observations.iter_mut().find_map(|obs| obs.body.engine_fact_mut().filter(|fact| fact.is_jobs_fact()))
    }

    pub fn set_jobs_fact(&mut self, value: Option<EngineFact>) {
        self.observations.retain(|obs| !matches!(&obs.body, ObservationBody::Engine(fact) if fact.is_jobs_fact()));
        if let Some(fact) = value
            && fact.is_jobs_fact()
            && let Some((source, scope)) = fact.singleton_envelope()
        {
            let source = source.to_owned();
            self.observations.push(Observation::new(source, scope, ObservationBody::Engine(fact)));
        }
    }

    /// Borrow whichever retained native-failures fact this snapshot carries.
    pub fn native_failures_fact(&self) -> Option<&EngineFact> {
        self.observations.iter().find_map(|obs| obs.body.engine_fact().filter(|fact| fact.is_native_failures_fact()))
    }

    pub fn set_native_failures_fact(&mut self, value: Option<EngineFact>) {
        self.observations
            .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(fact) if fact.is_native_failures_fact()));
        if let Some(fact) = value
            && fact.is_native_failures_fact()
            && let Some((source, scope)) = fact.singleton_envelope()
        {
            let source = source.to_owned();
            self.observations.push(Observation::new(source, scope, ObservationBody::Engine(fact)));
        }
    }

    pub fn maintenance_progress_mut(&mut self) -> Option<&mut crate::telemetry::MaintenanceProgressSnapshot> {
        self.observations.iter_mut().find_map(|obs| obs.body.engine_fact_mut()?.maintenance_progress_mut())
    }

    pub fn render_observation_messages(&mut self) {
        for obs in &mut self.observations {
            if let ObservationBody::Engine(fact) = &mut obs.body {
                fact.render_messages();
            }
        }
    }

    pub fn clear_observation_recorded_text(&mut self) {
        for obs in &mut self.observations {
            if let ObservationBody::Engine(fact) = &mut obs.body {
                fact.clear_recorded_text();
            }
        }
    }
}

#[cfg(test)]
mod tests;

impl crate::telemetry::SourceReadQuestion {
    pub fn snapshot_scope(self, engine: crate::EngineId) -> Option<EngineFact> {
        match engine {
            ref owner if *owner == crate::engine_ids::MSSQL => mssql::snapshot_question_scope(self),
            ref owner if *owner == crate::engine_ids::POSTGRES => postgres::snapshot_question_scope(self),
            ref owner if *owner == crate::engine_ids::MYSQL => mysql::snapshot_question_scope(self),
            ref owner if *owner == crate::engine_ids::YUGABYTE => yugabyte::snapshot_question_scope(self),
            ref owner if *owner == crate::engine_ids::SQLITE => sqlite::snapshot_question_scope(self),
            ref owner if *owner == crate::engine_ids::CLICKHOUSE => clickhouse::snapshot_question_scope(self),
            _ => None,
        }
    }
}

mod report_projection;
pub(crate) use report_projection::CleanupObservation;

impl EngineFact {
    pub(crate) fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)> {
        match self {
            Self::Mssql(fact) => fact.native_schedule(),
            Self::Postgres(fact) => fact.native_schedule(),
            Self::Mysql(fact) => fact.native_schedule(),
            _ => None,
        }
    }

    fn cleanup_observation(&self) -> Option<CleanupObservation<'_>> {
        match self {
            Self::Mssql(fact) => fact.cleanup_observation(),
            Self::Postgres(fact) => fact.cleanup_observation(),
            _ => None,
        }
    }

    fn log_file_reset(&self) -> Option<&crate::ResetMarker> {
        match self {
            Self::Mssql(fact) => fact.log_file_reset(),
            _ => None,
        }
    }

    pub(crate) fn commit_observation(
        &self,
        original: crate::CommitPipelineOriginal,
    ) -> Option<crate::CommitPipelineFact> {
        match self {
            Self::Mssql(fact) => fact.commit_observation(original),
            _ if self.is_maintenance_progress_sample() => {
                Some(crate::CommitPipelineFact::Engine { original, fact: self.clone() })
            }
            _ => None,
        }
    }

    pub(crate) fn commit_context_summary(&self) -> Option<String> {
        match self {
            Self::Mssql(fact) => fact.commit_context_summary(),
            _ if self.is_maintenance_progress_sample() => {
                Some(culprit_postgres_family_knowledge::maintenance_commit_context())
            }
            _ => None,
        }
    }

    pub(crate) fn native_failure_descriptor(
        &self,
    ) -> Option<crate::analysis::views::native_failures::NativeFailureDescriptor<'_>> {
        match self {
            Self::Mysql(fact) => fact.native_failure_descriptor(),
            Self::Postgres(fact) => fact.native_failure_descriptor(),
            Self::Mssql(fact) => fact.native_failure_descriptor(),
            _ => None,
        }
    }

    fn request_work_entry(&self) -> crate::Result<crate::CurrentRequestWorkEntry> {
        match self {
            Self::Clickhouse(fact) => fact.request_work_entry(),
            Self::Mysql(fact) => fact.request_work_entry(),
            Self::Postgres(fact) => fact.request_work_entry(),
            Self::Mssql(fact) => fact.request_work_entry(),
            _ => Err(crate::locate_error!(crate::Error::invalid(crate::t!("view.current_request_work.invalid")))),
        }
    }

    fn statement_event_work(&self) -> Option<&crate::telemetry::MysqlCurrentRequestWorkObservation> {
        match self {
            Self::Mysql(fact) => fact.statement_event_work(),
            _ => None,
        }
    }

    fn maintenance_progress_entry(&self) -> crate::Result<crate::MaintenanceProgressEntry> {
        match self {
            Self::Postgres(fact) => fact.maintenance_progress_entry(),
            Self::Yugabyte(fact) => fact.maintenance_progress_entry(),
            _ => Err(crate::locate_error!(crate::Error::invalid(crate::t!("view.maintenance_progress.invalid")))),
        }
    }

    fn has_member_progress(&self) -> bool {
        matches!(self, Self::Yugabyte(fact) if fact.is_maintenance_progress_sample())
    }

    fn maintenance_work(&self) -> Option<&crate::telemetry::PostgresMaintenanceWork> {
        match self {
            Self::Postgres(fact) => fact.maintenance_point().map(|row| &row.work),
            _ => None,
        }
    }

    fn secondary_recovery_context(
        &self,
        answer: &crate::telemetry::ReadableSecondaryRecoveryAnswer,
        report: &mut crate::telemetry::ReadableSecondaryRecoveryReport,
    ) -> crate::Result<crate::telemetry::BlockingRequestState> {
        match self {
            Self::Postgres(fact) => fact.secondary_recovery_context(answer, report),
            Self::Mssql(fact) => fact.secondary_recovery_context(answer, report),
            _ => Err(crate::locate_error!(crate::telemetry::CollectionStop::InvalidPage.error())),
        }
    }

    pub(crate) fn replication_conditions(&self) -> Option<Vec<crate::ReplicationCondition>> {
        match self {
            Self::Mssql(fact) => fact.replication_conditions(),
            _ => None,
        }
    }
}
