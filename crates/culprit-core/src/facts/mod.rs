//! Closed per-engine fact catalogs across live scans, background captures, and warehouse storage.
//!
//! Each engine defines **one** fact enum (`MssqlFact`, `PostgresFact`, `MysqlFact`, `YugabyteFact`, `ClickhouseFact`,
//! `SqliteFact`), carried inside [`EngineFact`]. Shared code may inspect portable [`crate::ObservationBody`] variants;
//! only `<engine>` modules (`engines/<engine>/provider`, `checks/<engine>`, `views/<engine>`) may name or match any
//! per-engine fact enum.

#[cfg(test)]
export_bindings!(EngineFact,);

use culprit_model::i18n::ReportText;
pub mod clickhouse;
pub mod mssql;
pub mod mysql;
pub mod postgres;
pub mod recorded;
pub mod sqlite;
mod synthesis;
pub mod yugabyte;

use crate::telemetry::{MssqlDefinitionFact, MssqlFocusFact};
use clickhouse::CaptureEnvelope;
pub(crate) use clickhouse::ClickHouseInvestigationSelection;
use culprit_clickhouse_knowledge::evidence::ClickhouseFact;
use culprit_protocol::CollectionStop;
use culprit_protocol::redact::FactShareDisposition;
use culprit_sqlite_knowledge::evidence::SqliteFact;
use culprit_yugabyte_knowledge::evidence::YugabyteFact;
pub use mssql::MssqlFact;
use mssql::{MssqlCaptureFact, MssqlHostFact, MssqlReportFact, sharing::SharedSnapshot};
pub use mysql::MysqlFact;
use mysql::MysqlRecords;
pub use postgres::PostgresFact;
use postgres::PostgresRecords;
use yugabyte::YugabyteEnvelope;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::operations::{IndexUsageScope, SpaceUsage};
use crate::{Observation, ObservationBody, SnapshotDraft as Snapshot};
use culprit_model::resources::{OperationalCounter, SequenceCapacity};
use culprit_model::workload::LoggedFailure;
use culprit_mysql_knowledge::galera::ClusterHealth;
use culprit_postgres_knowledge::maintenance::FreezeAge;
use culprit_protocol::DefinitionReference;
use culprit_sqlite_knowledge::file::SqliteFileHealth;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "engine", content = "fact", rename_all = "lowercase")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum EngineFact {
    Mssql(MssqlFact),
    Postgres(PostgresFact),
    Mysql(MysqlFact),
    Yugabyte(YugabyteFact<crate::telemetry::MaintenanceProgressSnapshot>),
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

impl From<YugabyteFact<crate::telemetry::MaintenanceProgressSnapshot>> for EngineFact {
    fn from(fact: YugabyteFact<crate::telemetry::MaintenanceProgressSnapshot>) -> Self {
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

fn native_failure_rows<T: Clone>(
    observations: &[crate::Observation],
    point: impl Fn(&EngineFact) -> Option<&T>,
) -> culprit_model::error::Result<Vec<T>> {
    observations
        .iter()
        .map(|observation| {
            observation.body.engine_fact().and_then(&point).cloned().ok_or_else(|| CollectionStop::InvalidPage.error())
        })
        .collect()
}

impl EngineFact {
    /// Only a native failure point from the admitted owner can become an original incident.
    pub(crate) fn original_failure(
        &self,
        owner: &culprit_model::EngineId,
    ) -> Option<crate::telemetry::DiagnosticOriginalCondition> {
        use crate::telemetry::DiagnosticOriginalCondition as Condition;

        if &self.engine() != owner {
            return None;
        }
        if let Some(event) = self.mssql_failure_point() {
            return culprit_mssql::native_failures::extended_events::is_incident_event(event)
                .then_some(Condition::MssqlExtendedEvent);
        }
        if let Some(event) = self.mysql_failure_point() {
            return event.establishes_failure().then_some(Condition::MysqlError);
        }
        self.postgres_failure_point().map(|_| Condition::PostgresFailure)
    }

    pub(crate) fn original_resource_condition(
        &self,
        source: crate::telemetry::DiagnosticSourceKind,
        owner: &culprit_model::EngineId,
    ) -> Option<crate::telemetry::DiagnosticOriginalCondition> {
        match self {
            Self::Mssql(fact) => source.mssql_resource_condition(fact, owner),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        Some(self.engine())
    }

    pub(crate) fn definition_key(&self) -> culprit_model::error::Result<String> {
        match self {
            Self::Mssql(fact) => fact.definition_key(),
            Self::Mysql(_) | Self::Postgres(_) => Err(culprit_model::error_detail::CollectionStop::InvalidPage.error()),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => {
                Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
            }
        }
    }

    pub(crate) fn is_valid_definition(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_definition(),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn retained_catalog_dataset(&self) -> Option<crate::telemetry::SnapshotDataset> {
        match self {
            Self::Mssql(fact) => fact.retained_catalog_dataset(),
            _ => None,
        }
    }

    pub(crate) fn redact_definition(&mut self, profile: &culprit_model::Profile) -> culprit_model::error::Result<()> {
        match self {
            Self::Mssql(fact) => fact.redact_definition(profile),
            Self::Mysql(_) | Self::Postgres(_) => Err(culprit_model::error_detail::CollectionStop::InvalidPage.error()),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => {
                Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
            }
        }
    }

    pub fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion> {
        match self {
            Self::Mssql(fact) => fact.captured_question(),
            Self::Postgres(fact) => fact.captured_question(),
            Self::Mysql(fact) => fact.captured_question(),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub(crate) fn focused_analysis(&self) -> Option<crate::telemetry::FocusedAnalysis> {
        match self {
            Self::Mssql(fact) => fact.focused_analysis(),
            Self::Mysql(_) | Self::Postgres(_) | Self::Sqlite(_) | Self::Clickhouse(_) | Self::Yugabyte(_) => None,
        }
    }

    pub fn engine(&self) -> culprit_model::EngineId {
        match self {
            Self::Mssql(_) => culprit_portable_roster::engine_ids::MSSQL,
            Self::Postgres(_) => culprit_portable_roster::engine_ids::POSTGRES,
            Self::Mysql(_) => culprit_portable_roster::engine_ids::MYSQL,
            Self::Yugabyte(_) => culprit_portable_roster::engine_ids::YUGABYTE,
            Self::Clickhouse(_) => culprit_portable_roster::engine_ids::CLICKHOUSE,
            Self::Sqlite(_) => culprit_portable_roster::engine_ids::SQLITE,
        }
    }

    pub(crate) fn is_valid_sample(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_sample(),
            Self::Postgres(fact) => fact.is_valid_sample(),
            Self::Mysql(fact) => fact.is_valid_sample(),
            Self::Yugabyte(fact) => fact.is_valid_sample(),
            Self::Clickhouse(fact) => fact.is_valid_sample(),
            Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn matches_sample_key(&self, key: &str) -> bool {
        match self {
            Self::Mssql(fact) => fact.matches_sample_key(key),
            Self::Postgres(fact) => fact.matches_sample_key(key),
            Self::Mysql(fact) => fact.matches_sample_key(key),
            Self::Yugabyte(fact) => fact.matches_sample_key(key),
            Self::Clickhouse(fact) => fact.matches_sample_key(key),
            Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::Mssql(fact) => fact.matches_sample_source(source),
            Self::Postgres(fact) => fact.matches_sample_source(source),
            Self::Mysql(fact) => fact.matches_sample_source(source),
            Self::Yugabyte(fact) => fact.matches_sample_source(source),
            Self::Clickhouse(fact) => fact.matches_sample_source(source),
            Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn redact_sample(&mut self, profile: &culprit_model::Profile) {
        let grammar = profile.grammar();
        match self {
            Self::Mssql(fact) => fact.redact_sample(grammar, |point| point.redact_for_grammar(grammar)),
            Self::Postgres(fact) => fact.redact_sample(
                |actor| actor.redact_for_grammar(grammar),
                |request| request.original.redact_for_grammar(grammar),
            ),
            Self::Mysql(fact) => fact.redact_sample(),
            Self::Yugabyte(_) => {}
            Self::Clickhouse(fact) => fact.redact_sample(),
            Self::Sqlite(_) => (),
        }
    }

    pub(crate) fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>> {
        match self {
            Self::Mssql(fact) => fact.definition_fields(prefix),
            Self::Postgres(fact) => fact.definition_fields(prefix),
            Self::Mysql(fact) => fact.definition_fields(prefix),
            Self::Yugabyte(_) => Vec::new(),
            Self::Clickhouse(fact) => fact.definition_fields(prefix),
            Self::Sqlite(_) => Vec::new(),
        }
    }

    pub(crate) fn default_sample_scope(&self) -> culprit_model::MeasurementScope {
        match self {
            Self::Mssql(fact) => fact.default_sample_scope(),
            Self::Postgres(fact) => fact.default_sample_scope(),
            Self::Mysql(fact) => fact.default_sample_scope(),
            Self::Yugabyte(fact) => fact.default_sample_scope(),
            Self::Clickhouse(fact) => fact.default_sample_scope(),
            Self::Sqlite(_) => culprit_model::MeasurementScope::Database,
        }
    }

    pub fn recovery_reader(
        &self,
        source: &crate::telemetry::CollectionDescription,
    ) -> Option<(culprit_model::identity::FocusedRequestMembership, &crate::telemetry::ActivityObservation)> {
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
    ) -> culprit_model::error::Result<Self> {
        use crate::telemetry::SourceObservation;
        use culprit_model::error_detail::CollectionStop;
        let SourceObservation::Snapshot { header: None, scope: Some(scope), .. } = &source.observation else {
            return Err(CollectionStop::InvalidPage.error());
        };
        match scope {
            Self::Mssql(fact) => fact.jobs_from_source(source, observations, read_complete).map(Self::Mssql),
            Self::Postgres(fact) => fact.jobs_from_source(source, observations, read_complete).map(Self::Postgres),
            Self::Mysql(fact) => fact.jobs_from_source(source, observations, read_complete).map(Self::Mysql),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => {
                Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
            }
        }
    }

    pub fn is_valid_jobs_read(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_jobs_read(),
            Self::Postgres(fact) => fact.is_valid_jobs_read(),
            Self::Mysql(fact) => fact.is_valid_jobs_read(),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub fn jobs_context(&self) -> Option<&culprit_protocol::NativeReadContext> {
        match self {
            Self::Mssql(fact) => fact.jobs_context(),
            Self::Postgres(fact) => fact.jobs_context(),
            Self::Mysql(fact) => fact.jobs_context(),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub fn native_failures_from_observations(
        engine: culprit_model::EngineId,
        source: String,
        observed_from: String,
        observed_until: String,
        resource: Option<culprit_model::identity::SharedResourceIdentity>,
        observations: &[crate::Observation],
    ) -> culprit_model::error::Result<Self> {
        use culprit_mssql::native_failures::extended_events::MssqlExtendedEventsSnapshot;
        use culprit_mysql_knowledge::native_failures::error_log::MysqlErrorLogSnapshot;
        use culprit_postgres_knowledge::native_failures::log::PostgresLogFailuresSnapshot;

        match engine {
            ref owner if *owner == culprit_portable_roster::engine_ids::MSSQL => {
                let rows = native_failure_rows(observations, Self::mssql_failure_point)?;
                let snapshot = MssqlExtendedEventsSnapshot::from_observations(
                    source,
                    observed_from,
                    observed_until,
                    resource,
                    rows,
                )?;
                Ok(snapshot.into())
            }
            ref owner if *owner == culprit_portable_roster::engine_ids::POSTGRES => {
                let rows = native_failure_rows(observations, Self::postgres_failure_point)?;
                let snapshot = PostgresLogFailuresSnapshot::from_observations(
                    source,
                    observed_from,
                    observed_until,
                    resource,
                    rows,
                )?;
                Ok(snapshot.into())
            }
            ref owner if *owner == culprit_portable_roster::engine_ids::MYSQL => {
                let rows = native_failure_rows(observations, Self::mysql_failure_point)?;
                let snapshot =
                    MysqlErrorLogSnapshot::from_observations(source, observed_from, observed_until, resource, rows)?;
                Ok(snapshot.into())
            }
            ref owner if *owner == culprit_portable_roster::engine_ids::YUGABYTE => {
                Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
            }
            ref owner if *owner == culprit_portable_roster::engine_ids::CLICKHOUSE => {
                Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
            }
            ref owner if *owner == culprit_portable_roster::engine_ids::SQLITE => {
                Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
            }
            _ => Err(culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_source"))),
        }
    }

    pub fn is_valid_native_failures_read(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_native_failures_read(),
            Self::Postgres(fact) => fact.is_valid_native_failures_read(),
            Self::Mysql(fact) => fact.is_valid_native_failures_read(),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub fn native_failures_count(&self) -> Option<usize> {
        match self {
            Self::Mssql(fact) => fact.native_failures_count(),
            Self::Postgres(fact) => fact.native_failures_count(),
            Self::Mysql(fact) => fact.native_failures_count(),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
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
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub fn is_native_failures_fact(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_native_failures_fact(),
            Self::Postgres(fact) => fact.is_native_failures_fact(),
            Self::Mysql(fact) => fact.is_native_failures_fact(),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub fn maintenance_progress(&self) -> Option<&crate::telemetry::MaintenanceProgressSnapshot> {
        match self {
            Self::Mssql(fact) => fact.maintenance_progress(),
            Self::Postgres(fact) => fact.maintenance_progress(),
            Self::Yugabyte(fact) => fact.maintenance_progress(),
            Self::Mysql(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub fn maintenance_progress_mut(&mut self) -> Option<&mut crate::telemetry::MaintenanceProgressSnapshot> {
        match self {
            Self::Mssql(fact) => fact.maintenance_progress_mut(),
            Self::Postgres(fact) => fact.maintenance_progress_mut(),
            Self::Yugabyte(fact) => fact.maintenance_progress_mut(),
            Self::Mysql(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub fn render_messages(&mut self) {
        match self {
            Self::Mssql(fact) => fact.render_messages(),
            Self::Mysql(_) | Self::Postgres(_) => (),
            Self::Yugabyte(fact) => fact.render_messages(),
            Self::Clickhouse(_) => {}
            Self::Sqlite(_) => (),
        }
    }

    pub fn clear_recorded_text(&mut self) {
        match self {
            Self::Mssql(fact) => fact.clear_recorded_text(),
            Self::Mysql(_) | Self::Postgres(_) => (),
            Self::Yugabyte(fact) => fact.clear_recorded_text(),
            Self::Clickhouse(_) => {}
            Self::Sqlite(_) => (),
        }
    }

    pub fn as_file_health(&self) -> Option<&SqliteFileHealth> {
        match self {
            Self::Mssql(fact) => fact.as_file_health(),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) => None,
            Self::Clickhouse(_) => None,
            Self::Sqlite(fact) => Some(fact.file_health()),
        }
    }

    pub fn as_multixact(&self) -> Option<&FreezeAge> {
        match self {
            Self::Mssql(fact) => fact.as_multixact(),
            Self::Postgres(fact) => fact.as_multixact(),
            Self::Mysql(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub fn as_cluster_health(&self) -> Option<&ClusterHealth> {
        match self {
            Self::Mssql(fact) => fact.as_cluster_health(),
            Self::Mysql(fact) => fact.as_cluster_health(),
            Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub fn singleton_envelope(&self) -> Option<(&str, culprit_model::MeasurementScope)> {
        match self {
            Self::Mssql(fact) => fact.singleton_envelope(),
            Self::Postgres(fact) => fact.singleton_envelope(),
            Self::Mysql(fact) => fact.singleton_envelope(),
            Self::Yugabyte(fact) => fact.singleton_envelope(),
            Self::Clickhouse(_) => None,
            Self::Sqlite(fact) => Some(fact.singleton_envelope()),
        }
    }

    pub(crate) fn is_sample_history_scope(&self, header: &culprit_protocol::SampleHistoryHeader) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_sample_history_scope(header),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn is_valid_sample_header(&self, header: &culprit_protocol::SampleHistoryHeader) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_sample_header(header),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn sample_covers_request(&self, header: &culprit_protocol::SampleHistoryHeader) -> bool {
        match self {
            Self::Mssql(fact) => fact.sample_covers_request(header),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn sample_identity_is_capture_local(&self, header: &culprit_protocol::SampleHistoryHeader) -> bool {
        match self {
            Self::Mssql(fact) => fact.sample_identity_is_capture_local(header),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub fn is_valid_sample_scope(
        &self,
        source: &crate::telemetry::CollectionDescription,
        header: &culprit_protocol::SampleHistoryHeader,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_sample_scope(source, header),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn sample_coverage_state(
        &self,
        header: &culprit_protocol::SampleHistoryHeader,
    ) -> culprit_model::error::Result<culprit_model::coverage::SourceState> {
        match self {
            Self::Mssql(fact) => fact.sample_coverage_state(header),
            Self::Postgres(_) => Err(culprit_model::error_detail::CollectionStop::InvalidPage.error()),
            Self::Mysql(_) => Err(culprit_model::error_detail::CollectionStop::InvalidPage.error()),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => {
                Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
            }
        }
    }

    pub(crate) fn accepts_resource_sample(
        &self,
        source: &crate::telemetry::CollectionDescription,
        header: &culprit_protocol::SampleHistoryHeader,
        row: &crate::telemetry::ResourceMeasurement,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.accepts_resource_sample(source, header, row),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn is_valid_focused_blocking_scope(
        &self,
        snapshot: &culprit_protocol::ActivitySnapshotDescription,
        result: &crate::telemetry::ActivityBlockingFocusResult,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_focused_blocking_scope(snapshot, result),
            Self::Postgres(fact) => fact.is_valid_focused_blocking_scope(snapshot, result),
            Self::Mysql(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn is_valid_activity_source_read_header(
        &self,
        snapshot: &culprit_protocol::ActivitySnapshotDescription,
        header: &culprit_protocol::SourceReadHeader,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_activity_source_read_header(snapshot, header),
            Self::Mysql(fact) => fact.is_valid_activity_source_read_header(snapshot, header),
            Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn is_valid_activity_source_read_source(
        &self,
        source: &crate::telemetry::CollectionDescription,
        snapshot: &culprit_protocol::ActivitySnapshotDescription,
        header: &culprit_protocol::SourceReadHeader,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_activity_source_read_source(source, snapshot, header),
            Self::Mysql(fact) => fact.is_valid_activity_source_read_source(source, snapshot, header),
            Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn accepts_activity_row(&self, row: &crate::telemetry::ActivityObservation) -> bool {
        match self {
            Self::Mssql(fact) => fact.accepts_activity_row(row),
            Self::Mysql(fact) => fact.accepts_activity_row(row),
            Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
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
            Self::Yugabyte(_) => crate::telemetry::TelemetryCollection::Snapshot(snapshot.dataset),
            Self::Clickhouse(fact) => fact.snapshot_collection(snapshot),
            Self::Sqlite(_) => crate::telemetry::TelemetryCollection::Snapshot(snapshot.dataset),
        }
    }

    pub(crate) fn activity_blocking_result(&self) -> Option<&crate::telemetry::ActivityBlockingFocusResult> {
        match self {
            Self::Mssql(fact) => fact.activity_blocking_result(),
            Self::Mysql(fact) => fact.activity_blocking_result(),
            Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub fn scope_activity_focus(&self) -> Option<&crate::telemetry::ActivityRequestFocus> {
        match self {
            Self::Mssql(fact) => fact.scope_activity_focus(),
            Self::Mysql(fact) => fact.scope_activity_focus(),
            Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub(crate) fn scope_diagnostic_focus(&self) -> Option<crate::telemetry::DiagnosticFocus> {
        match self {
            Self::Mssql(fact) => fact.scope_diagnostic_focus(),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub(crate) fn scope_focus_key(&self) -> culprit_model::error::Result<Option<String>> {
        match self {
            Self::Mssql(fact) => fact.scope_focus_key(),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) => Ok(None),
            Self::Clickhouse(fact) => fact.scope_focus_key(),
            Self::Sqlite(_) => Ok(None),
        }
    }

    pub(crate) fn snapshot_scope_covers_request(&self, snapshot: &crate::telemetry::StateSnapshotDescription) -> bool {
        match self {
            Self::Mssql(fact) => fact.snapshot_scope_covers_request(snapshot),
            Self::Postgres(fact) => fact.snapshot_scope_covers_request(snapshot),
            Self::Mysql(fact) => fact.snapshot_scope_covers_request(snapshot),
            Self::Yugabyte(_) => false,
            Self::Clickhouse(fact) => fact.snapshot_scope_covers_request(snapshot),
            Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn scope_database_writable(&self) -> Option<bool> {
        match self {
            Self::Mssql(fact) => fact.scope_database_writable(),
            Self::Postgres(fact) => fact.scope_database_writable(),
            Self::Mysql(fact) => fact.scope_database_writable(),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub(crate) fn investigation_database_writable(&self, is_shared_target: bool) -> Option<Option<bool>> {
        match self {
            Self::Mssql(fact) => fact.investigation_database_writable(is_shared_target),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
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
            Self::Yugabyte(_) => false,
            Self::Clickhouse(fact) => fact.scope_partition_is_consistent(source, snapshot),
            Self::Sqlite(_) => false,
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
            Self::Yugabyte(_) => false,
            Self::Clickhouse(fact) => fact.matches_selection_scope(source, snapshot, request),
            Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn selection_recipe_kind(
        &self,
        dataset: crate::telemetry::SnapshotDataset,
    ) -> Option<crate::telemetry::FocusedRecipeKind> {
        match self {
            Self::Mssql(fact) => fact.selection_recipe_kind(dataset),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) => None,
            Self::Clickhouse(fact) => fact.selection_recipe_kind(dataset),
            Self::Sqlite(_) => None,
        }
    }

    pub(crate) fn is_valid_snapshot_selection(
        &self,
        subject: &culprit_protocol::CollectionSubject,
        dataset: crate::telemetry::SnapshotDataset,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_snapshot_selection(subject, dataset),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) => false,
            Self::Clickhouse(fact) => fact.is_valid_snapshot_selection(subject, dataset),
            Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn selection_activity_focus(&self) -> Option<&crate::telemetry::ActivityRequestFocus> {
        match self {
            Self::Mssql(fact) => fact.selection_activity_focus(),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub(crate) fn selection_requires_authenticated_parent(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.selection_requires_authenticated_parent(),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn selection_diagnostic_focus(
        &self,
        dataset: crate::telemetry::SnapshotDataset,
    ) -> Option<crate::telemetry::DiagnosticFocus> {
        match self {
            Self::Mssql(fact) => fact.selection_diagnostic_focus(dataset),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub(crate) fn is_recorded_execution_selection(&self, dataset: crate::telemetry::SnapshotDataset) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_recorded_execution_selection(dataset),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) => false,
            Self::Clickhouse(fact) => fact.is_recorded_execution_selection(dataset),
            Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn matches_recorded_execution_scope(
        &self,
        dataset: crate::telemetry::SnapshotDataset,
        scope: &crate::telemetry::DiagnosticScope,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.matches_recorded_execution_scope(dataset, scope),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) => false,
            Self::Clickhouse(fact) => fact.matches_recorded_execution_scope(dataset, scope),
            Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn accepts_retained_operational_row(
        &self,
        snapshot: &crate::telemetry::StateSnapshotDescription,
        row: &crate::Observation,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.accepts_retained_operational_row(snapshot, row),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => true,
        }
    }

    pub(crate) fn accepts_scoped_operational_row(
        &self,
        source: &crate::telemetry::CollectionDescription,
        snapshot: &crate::telemetry::StateSnapshotDescription,
        row: &crate::Observation,
    ) -> culprit_model::error::Result<Option<bool>> {
        match self {
            Self::Mssql(fact) => fact.accepts_scoped_operational_row(source, snapshot, row),
            Self::Postgres(fact) => fact.accepts_scoped_operational_row(source, snapshot, row),
            Self::Mysql(fact) => fact.accepts_scoped_operational_row(source, snapshot, row),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => Ok(None),
        }
    }

    pub(crate) fn fits_focused_request_memory_source(
        &self,
        source: &crate::telemetry::CollectionDescription,
        result: &crate::telemetry::ActivityRequestMemoryFocusResult,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.fits_focused_request_memory_source(source, result),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn fits_restricted_source_read(
        &self,
        source: &crate::telemetry::CollectionDescription,
        dataset: crate::telemetry::SnapshotDataset,
        execution: &culprit_protocol::NativeReadContext,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.fits_restricted_source_read(source, dataset, execution),
            Self::Postgres(fact) => fact.fits_restricted_source_read(source, dataset, execution),
            Self::Mysql(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn is_change_capture_sample(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_change_capture_sample(),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn fits_unscoped_operational_source(&self, source: &crate::telemetry::CollectionDescription) -> bool {
        match self {
            Self::Mssql(fact) => fact.fits_unscoped_operational_source(source),
            Self::Postgres(fact) => fact.fits_unscoped_operational_source(source),
            Self::Mysql(fact) => fact.fits_unscoped_operational_source(source),
            Self::Yugabyte(fact) => fact.fits_unscoped_operational_source(source),
            Self::Clickhouse(fact) => fact.fits_unscoped_operational_source(source),
            Self::Sqlite(_) => false,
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
            Self::Mysql(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn matches_readable_secondary_recovery_answer(
        &self,
        answer: &crate::telemetry::ReadableSecondaryRecoveryAnswer,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.matches_readable_secondary_recovery_answer(answer),
            Self::Postgres(fact) => fact.matches_readable_secondary_recovery_answer(answer),
            Self::Mysql(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn withdraw_for_sharing(&mut self, lookup: &culprit_model::StampLookup<'_>) -> FactShareDisposition {
        match self {
            Self::Mssql(fact) => {
                fact.withdraw_for_sharing(crate::telemetry::RecordedChangeCaptureHistories::withdraw_for_sharing)
            }
            Self::Postgres(fact) => fact.withdraw_for_sharing(),
            Self::Mysql(fact) => fact.withdraw_for_sharing(),
            Self::Yugabyte(fact) => fact.snapshot_disposition(),
            Self::Clickhouse(fact) => fact.withdraw_for_sharing(lookup),
            Self::Sqlite(_) => FactShareDisposition::Keep,
        }
    }

    pub(crate) fn redact_for_sharing(
        &mut self,
        grammar: &culprit_model::dialect::grammar::GrammarProfile,
        database: &str,
        obs_source: &mut culprit_protocol::ObservedSourceId,
        sources: &mut crate::redact::SourceLabels<'_, '_>,
        lookup: &culprit_model::StampLookup<'_>,
    ) -> FactShareDisposition {
        match self {
            Self::Mssql(fact) => fact.redact_for_sharing(grammar, database, obs_source, sources, lookup),
            Self::Postgres(fact) => fact.redact_for_sharing(obs_source, lookup, |raw| sources.name(raw)),
            Self::Mysql(fact) => fact.redact_for_sharing(lookup, |raw| sources.name(raw)),
            Self::Yugabyte(fact) => {
                fact.redact_presentation(&|message| crate::redact::redact_scoped_message(message, lookup), lookup);
                FactShareDisposition::Keep
            }
            Self::Clickhouse(_) => FactShareDisposition::Keep,
            Self::Sqlite(fact) => crate::redact::redact_counter_reference(&mut fact.file_health_mut().before, lookup),
        }
    }

    pub(crate) fn is_withheld_replication_fact(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_withheld_replication_fact(),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn redact_replication_for_sharing(
        &mut self,
        lookup: &culprit_model::StampLookup<'_>,
    ) -> culprit_model::error::Result<()> {
        match self {
            Self::Mssql(fact) => fact.redact_replication_for_sharing(lookup),
            Self::Postgres(_) => Err(culprit_model::error_detail::CollectionStop::InvalidPage.error()),
            Self::Mysql(_) => Err(culprit_model::error_detail::CollectionStop::InvalidPage.error()),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => {
                Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
            }
        }
    }

    pub fn current_request_statement(&self) -> Option<&culprit_model::plan::DefinitionPayload> {
        match self {
            Self::Mssql(fact) => fact.current_request_statement(),
            Self::Postgres(fact) => fact.current_request_statement(),
            Self::Mysql(fact) => fact.current_request_statement(),
            Self::Yugabyte(_) => None,
            Self::Clickhouse(fact) => fact.current_request_statement(),
            Self::Sqlite(_) => None,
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
            Self::Yugabyte(_) => false,
            Self::Clickhouse(fact) => fact.fits_current_request_work_source(source),
            Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn matches_current_request_work_snapshot(
        &self,
        profile: crate::telemetry::CurrentRequestWorkProfile,
        context: &culprit_protocol::NativeReadContext,
        result: &crate::telemetry::FocusedRequestResult,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.matches_current_request_work_snapshot(profile, context, result),
            Self::Postgres(fact) => fact.matches_current_request_work_snapshot(profile, context, result),
            Self::Mysql(fact) => fact.matches_current_request_work_snapshot(profile, context, result),
            Self::Yugabyte(_) => false,
            Self::Clickhouse(fact) => fact.matches_current_request_work_snapshot(profile, context, result),
            Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn is_maintenance_progress_sample(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_maintenance_progress_sample(),
            Self::Postgres(fact) => fact.is_maintenance_progress_sample(),
            Self::Yugabyte(fact) => fact.maintenance_point().is_some(),
            Self::Mysql(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn fits_maintenance_progress_source(&self, source: &crate::telemetry::CollectionDescription) -> bool {
        match self {
            Self::Mssql(fact) => fact.fits_maintenance_progress_source(source),
            Self::Postgres(fact) => fact.fits_maintenance_progress_source(source),
            Self::Yugabyte(fact) => fact.fits_maintenance_progress_source(source),
            Self::Mysql(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn matches_maintenance_progress_snapshot(
        &self,
        context: &culprit_protocol::NativeReadContext,
        result: &crate::telemetry::FocusedRequestResult,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.matches_maintenance_progress_snapshot(context, result),
            Self::Postgres(fact) => fact.matches_maintenance_progress_snapshot(context, result),
            Self::Yugabyte(fact) => fact.matches_maintenance_progress_snapshot(context, result),
            Self::Mysql(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn redact_maintenance_statement(
        &mut self,
        redact_fn: &dyn Fn(&mut culprit_model::identity::NativeIdentity),
    ) {
        match self {
            Self::Postgres(fact) => fact.redact_maintenance_statement(redact_fn),
            Self::Yugabyte(fact) => fact.redact_maintenance_statement(redact_fn),
            Self::Mssql(_) | Self::Clickhouse(_) | Self::Mysql(_) | Self::Sqlite(_) => {}
        }
    }

    pub(crate) fn maintenance_statement(&self) -> Option<&culprit_model::identity::NativeIdentity> {
        match self {
            Self::Postgres(fact) => fact.maintenance_statement(),
            Self::Yugabyte(fact) => fact.maintenance_statement(),
            Self::Mssql(_) | Self::Mysql(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub(crate) fn visit_sensitive(&self, visit: &mut dyn FnMut(culprit_model::SensitiveKind, &str)) {
        match self {
            Self::Clickhouse(fact) => fact.visit_sensitive(visit),
            Self::Yugabyte(fact) => fact.visit_sensitive(visit),
            Self::Mssql(fact) => fact.visit_sensitive(visit),
            Self::Postgres(fact) => fact.visit_sensitive(visit),
            Self::Mysql(fact) => fact.visit_sensitive(visit),
            Self::Sqlite(fact) => {
                if let Some(reference) = fact.file_health().before.as_ref().and_then(|b| b.reference.as_ref()) {
                    crate::redact::visit::visit_reference(reference, visit);
                }
            }
        }
    }

    pub(crate) fn visit_replication_sensitive(&self, visit: &mut dyn FnMut(culprit_model::SensitiveKind, &str)) {
        if let Self::Mssql(fact) = self {
            fact.visit_replication_sensitive(visit);
        }
    }

    pub(crate) fn tuning_key(&self) -> String {
        match self {
            Self::Mssql(fact) => fact.tuning_key(),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => {
                String::new()
            }
        }
    }

    pub(crate) fn tuning_attribution_is_complete(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.tuning_attribution_is_complete(),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn is_valid_tuning_fact(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.is_valid_tuning_fact(),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn redact_tuning(&mut self, grammar: &culprit_model::dialect::grammar::GrammarProfile) {
        match self {
            Self::Mssql(fact) => fact.redact_tuning(grammar),
            Self::Mysql(_) | Self::Postgres(_) => (),
            Self::Yugabyte(_) => {}
            Self::Clickhouse(_) => {}
            Self::Sqlite(_) => (),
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
            match &mut obs.body {
                ObservationBody::Engine(fact) => fact.render_messages(),
                ObservationBody::Posture(posture) => {
                    posture.coverage_notes.iter_mut().for_each(culprit_model::LocalizedText::render)
                }
                _ => {}
            }
        }
    }

    pub fn clear_observation_recorded_text(&mut self) {
        for obs in &mut self.observations {
            match &mut obs.body {
                ObservationBody::Engine(fact) => fact.clear_recorded_text(),
                ObservationBody::Posture(posture) => {
                    posture.coverage_notes.iter_mut().for_each(culprit_model::LocalizedText::clear_rendered)
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;

impl crate::telemetry::SourceReadQuestion {
    pub fn snapshot_scope(self, engine: culprit_model::EngineId) -> Option<EngineFact> {
        use crate::telemetry::SourceReadQuestion;
        if self.admission_owner().is_some_and(|owner| owner != engine) {
            return None;
        }
        Some(match self {
            SourceReadQuestion::Mssql(question) => question.into(),
            SourceReadQuestion::Postgres(question) => question.into(),
            SourceReadQuestion::ReadableSecondaryRecovery if engine == culprit_portable_roster::engine_ids::MSSQL => {
                EngineFact::mssql_secondary_recovery_scope()
            }
            SourceReadQuestion::ReadableSecondaryRecovery
                if engine == culprit_portable_roster::engine_ids::POSTGRES =>
            {
                EngineFact::postgres_secondary_recovery_scope()
            }
            _ => return None,
        })
    }
}

mod report_projection;
pub(crate) use report_projection::CleanupObservation;
pub(crate) use report_projection::maintenance_native_limitations;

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

    fn log_file_reset(&self) -> Option<&culprit_model::time::ResetMarker> {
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
            Self::Postgres(fact) => {
                fact.is_commit_observation().then(|| crate::CommitPipelineFact::Engine { original, fact: self.clone() })
            }
            Self::Yugabyte(fact) => {
                fact.is_commit_observation().then(|| crate::CommitPipelineFact::Engine { original, fact: self.clone() })
            }
            Self::Mysql(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub(crate) fn commit_context_summary(&self) -> Option<ReportText> {
        match self {
            Self::Mssql(fact) => fact.commit_context_summary(),
            Self::Postgres(fact) => fact.commit_context_summary(),
            Self::Yugabyte(fact) => fact.commit_context_summary(),
            Self::Mysql(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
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

    fn request_work_entry(
        &self,
    ) -> culprit_model::error::Result<culprit_protocol::reports::current_request_work_report::CurrentRequestWorkEntry>
    {
        match self {
            Self::Clickhouse(fact) => fact.request_work_entry(),
            Self::Mysql(fact) => fact.request_work_entry(),
            Self::Postgres(fact) => fact.request_work_entry(),
            Self::Mssql(fact) => fact.request_work_entry(),
            _ => Err(culprit_model::locate_error!(culprit_model::error::Error::invalid(culprit_model::t!(
                "view.current_request_work.invalid"
            )))),
        }
    }

    fn statement_event_work(
        &self,
    ) -> Option<&culprit_mysql_knowledge::request_work::MysqlCurrentRequestWorkObservation> {
        match self {
            Self::Mysql(fact) => fact.statement_event_work(),
            _ => None,
        }
    }

    fn maintenance_progress_entry(&self) -> culprit_model::error::Result<crate::MaintenanceProgressEntry> {
        match self {
            Self::Postgres(fact) => fact.maintenance_progress_entry(),
            Self::Yugabyte(fact) => fact.maintenance_progress_entry(),
            _ => Err(culprit_model::locate_error!(culprit_model::error::Error::invalid(culprit_model::t!(
                "view.maintenance_progress.invalid"
            )))),
        }
    }

    fn collect_maintenance_limitations<'a>(facts: impl IntoIterator<Item = &'a Self>, limitations: &mut Vec<String>) {
        let mut yugabyte = Vec::new();
        let mut postgres = Vec::new();
        for fact in facts {
            match fact {
                Self::Yugabyte(fact) => yugabyte.push(fact),
                Self::Postgres(fact) => postgres.push(fact),
                Self::Mssql(_) | Self::Mysql(_) | Self::Clickhouse(_) | Self::Sqlite(_) => {}
            }
        }
        collect_owner_limitations(yugabyte, limitations);
        collect_owner_limitations(postgres, limitations);
    }

    fn secondary_recovery_context(
        &self,
        answer: &crate::telemetry::ReadableSecondaryRecoveryAnswer,
        report: &mut crate::telemetry::ReadableSecondaryRecoveryReport,
    ) -> culprit_model::error::Result<culprit_model::identity::BlockingRequestState> {
        match self {
            Self::Postgres(fact) => fact.secondary_recovery_context(answer, report),
            Self::Mssql(fact) => fact.secondary_recovery_context(answer, report),
            _ => Err(culprit_model::locate_error!(culprit_model::error_detail::CollectionStop::InvalidPage.error())),
        }
    }
}

pub(super) trait MaintenanceLimitations: Sized {
    fn collect_limitations<'a>(facts: impl IntoIterator<Item = &'a Self>, limitations: &mut Vec<String>)
    where
        Self: 'a;
}

fn collect_owner_limitations<'a, T: MaintenanceLimitations + 'a>(facts: Vec<&'a T>, limitations: &mut Vec<String>) {
    T::collect_limitations(facts, limitations);
}

mod publication;
