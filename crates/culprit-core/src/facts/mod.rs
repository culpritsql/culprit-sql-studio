//! Closed per-engine fact catalogs across live scans, background captures, and warehouse storage.
//!
//! Each engine defines **one** fact enum (`MssqlFact`, `PostgresFact`, `MysqlFact`, `YugabyteFact`, `ClickhouseFact`,
//! `SqliteFact`), carried inside [`EngineFact`]. Shared code may inspect portable [`crate::ObservationBody`] variants;
//! only `<engine>` modules (`engines/<engine>/provider`, `checks/<engine>`, `views/<engine>`) may name or match any
//! per-engine fact enum.

#[cfg(test)]
export_bindings!(EngineFact,);

use culprit_model::i18n::ReportText;
use std::mem::Discriminant;
pub mod clickhouse;
mod failures;
pub(crate) use failures::FailureHistory;
pub use failures::NativeFailureRead;
pub mod mssql;
pub mod mysql;
mod observation;
pub mod postgres;
pub mod recorded;
mod singleton;
pub mod sqlite;

pub(crate) use singleton::validate_snapshot_facts;
mod synthesis;
use culprit_protocol::collection_selection::SelectionTarget;
use culprit_protocol::source_observation::SampleScope;
use culprit_protocol::source_read::ReadQuestion;
pub mod yugabyte;

use crate::telemetry::MssqlFocusFact;
use clickhouse::CaptureEnvelope;
pub(crate) use clickhouse::ClickHouseInvestigationSelection;
use culprit_clickhouse_knowledge::evidence::ClickhouseFact;
use culprit_mssql::resources::history::scope::ScopedHistory;
use culprit_protocol::redact::FactShareDisposition;
use culprit_protocol::{CollectionStop, SampleHistoryHeader};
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

use crate::{ObservationBody, SnapshotDraft as Snapshot};
use culprit_model::catalog::IndexUsageScope;
use culprit_model::resources::SpaceUsage;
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

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum NativeSlot {
    Jobs,
    NativeFailures,
    Maintenance,
    Mssql(Discriminant<MssqlFact>),
    Mysql(Discriminant<MysqlFact>),
    Postgres(Discriminant<PostgresFact>),
    Yugabyte(Discriminant<YugabyteFact<crate::telemetry::MaintenanceProgressSnapshot>>),
    Sqlite(Discriminant<SqliteFact>),
}

/// Typed setters must identify their engine even when the input is a clear.
trait NativeFact: Into<EngineFact> + culprit_model::EngineOwners<culprit_model::EngineId> {
    const ENGINE: culprit_model::EngineId = Self::FIXED_OWNER.expect("a native fact must declare its engine");

    fn native_engine(&self) -> culprit_model::EngineId {
        Self::ENGINE
    }
}

impl<T> NativeFact for T where T: Into<EngineFact> + culprit_model::EngineOwners<culprit_model::EngineId> {}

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

impl crate::Observation {
    fn native_failure_fact(&self, coverage: &culprit_model::StateSourceCoverage) -> Option<&EngineFact> {
        if coverage.records == 0
            || self.source.as_str() != coverage.source
            || !self.observed_sample().is_plain()
            || !self.is_valid_sample()
        {
            return None;
        }
        self.body.engine_fact()
    }
}

pub(crate) fn native_failure_rows<'a, T: Clone + 'a>(
    coverage: &culprit_model::StateSourceCoverage,
    observations: impl IntoIterator<Item = &'a crate::Observation>,
    point: impl Fn(&EngineFact) -> Option<&T>,
) -> culprit_model::error::Result<Vec<T>> {
    let invalid = || CollectionStop::InvalidPage.error();
    let mut rows = Vec::new();
    for observation in observations {
        if rows.len() >= coverage.records as usize {
            return Err(invalid());
        }
        let event = observation.native_failure_fact(coverage).and_then(&point).ok_or_else(invalid)?;
        rows.push(event.clone());
    }
    Ok(rows)
}

impl EngineFact {
    /// Only a native failure point from the admitted owner can become an original incident.
    fn original_failure(
        &self,
        owner: &culprit_model::EngineId,
    ) -> Option<crate::telemetry::DiagnosticOriginalCondition> {
        use crate::telemetry::DiagnosticOriginalCondition as Condition;

        if &self.engine() != owner {
            return None;
        }
        if let Self::Mssql(fact) = self {
            return fact.original_failure_condition().map(Condition::Mssql);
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
        let Self::Mssql(fact) = self else { return None };
        if &self.engine() != owner {
            return None;
        }
        let condition = fact.original_resource_condition()?;
        (source == crate::telemetry::DiagnosticSourceKind::from(condition.resource_family()?))
            .then_some(crate::telemetry::DiagnosticOriginalCondition::Mssql(condition))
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

    /// The physical stream alone cannot distinguish tables from indexes or columns from keys.
    pub(crate) fn require_catalog_dataset(
        &self,
        observed: Option<crate::telemetry::SnapshotDataset>,
    ) -> culprit_model::Result<()> {
        if let Self::Mssql(fact) = self
            && let Some(required) = fact.catalog_dataset()
            && observed.and_then(|dataset| dataset.try_map_native(crate::telemetry::NativeDataset::mssql))
                != Some(required)
        {
            return Err(culprit_model::locate_error!(
                CollectionStop::InvalidPage.error(),
                "telemetry.replay.catalog_dataset_matches"
            ));
        }
        Ok(())
    }

    pub(crate) fn redact_definition(
        &mut self,
        grammar: &culprit_model::GrammarProfile,
    ) -> culprit_model::error::Result<()> {
        match self {
            Self::Mssql(fact) => fact.redact_definition(grammar),
            Self::Mysql(_) | Self::Postgres(_) => Err(culprit_model::error_detail::CollectionStop::InvalidPage.error()),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => {
                Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
            }
        }
    }

    pub(crate) fn focused_analysis(&self) -> Option<crate::telemetry::FocusedAnalysis<'_>> {
        match self {
            Self::Mssql(fact) => fact.focused_analysis(),
            Self::Mysql(_) | Self::Postgres(_) | Self::Sqlite(_) | Self::Clickhouse(_) | Self::Yugabyte(_) => None,
        }
    }

    pub fn engine(&self) -> culprit_model::EngineId {
        match self {
            Self::Mssql(fact) => fact.native_engine(),
            Self::Postgres(fact) => fact.native_engine(),
            Self::Mysql(fact) => fact.native_engine(),
            Self::Yugabyte(fact) => fact.native_engine(),
            Self::Clickhouse(fact) => fact.native_engine(),
            Self::Sqlite(fact) => fact.native_engine(),
        }
    }

    /// Select the physical sample owner once. SQLite currently contributes snapshot facts only.
    pub(crate) fn sample_payload(&self) -> Option<&dyn culprit_protocol::SamplePayload> {
        match self {
            Self::Mssql(fact) => Some(fact),
            Self::Postgres(fact) => Some(fact),
            Self::Mysql(fact) => Some(fact),
            Self::Yugabyte(fact) => Some(fact),
            Self::Clickhouse(fact) => Some(fact),
            Self::Sqlite(_) => None,
        }
    }

    pub(crate) fn redact_sample(&mut self, profile: &culprit_model::Profile) {
        let grammar = profile.grammar();
        match self {
            Self::Mssql(fact) => fact.redact_sample(grammar),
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
        let mut fields = culprit_protocol::DefinitionFields::new(prefix);
        match self {
            Self::Mssql(fact) => fact.record_definitions(&mut fields),
            Self::Postgres(fact) => fact.record_definitions(&mut fields),
            Self::Mysql(fact) => fact.record_definitions(&mut fields),
            Self::Clickhouse(fact) => fact.record_definitions(&mut fields),
            Self::Yugabyte(_) | Self::Sqlite(_) => {}
        }
        fields.into_references()
    }

    pub fn is_jobs_scope(&self) -> bool {
        match self {
            Self::Postgres(fact) => fact.is_jobs_scope(),
            Self::Mysql(fact) => fact.is_jobs_scope(),
            Self::Mssql(fact) => fact.is_jobs_scope(),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn bind_jobs(
        &self,
        rows: culprit_protocol::scheduler::SchedulerRows<crate::Observation>,
        read_complete: bool,
    ) -> Option<Self> {
        match self {
            Self::Mssql(fact) => fact.bind_jobs(rows, read_complete).map(Self::Mssql),
            Self::Postgres(fact) => fact.bind_jobs(rows, read_complete).map(Self::Postgres),
            Self::Mysql(fact) => fact.bind_jobs(rows, read_complete).map(Self::Mysql),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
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

    pub fn is_valid_native_failures_read(&self) -> bool {
        self.with_native_failures(|buffer| buffer.is_valid()).unwrap_or(false)
    }

    pub fn native_failures_count(&self) -> Option<usize> {
        self.with_native_failures(|buffer| buffer.source().count)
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
        self.native_failures_count().is_some()
    }

    pub fn maintenance_progress(&self) -> Option<&crate::telemetry::MaintenanceProgressSnapshot> {
        match self {
            Self::Postgres(fact) => fact.maintenance_progress(),
            Self::Yugabyte(fact) => fact.maintenance_progress(),
            Self::Mssql(_) | Self::Mysql(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub fn maintenance_progress_mut(&mut self) -> Option<&mut crate::telemetry::MaintenanceProgressSnapshot> {
        match self {
            Self::Postgres(fact) => fact.maintenance_progress_mut(),
            Self::Yugabyte(fact) => fact.maintenance_progress_mut(),
            Self::Mssql(_) | Self::Mysql(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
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
            Self::Sqlite(fact) => Some(fact.file_health()),
            Self::Mssql(_) | Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) => None,
        }
    }

    pub fn as_multixact(&self) -> Option<&FreezeAge> {
        match self {
            Self::Postgres(fact) => fact.as_multixact(),
            Self::Mssql(_) | Self::Mysql(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub fn as_cluster_health(&self) -> Option<&ClusterHealth> {
        match self {
            Self::Mysql(fact) => fact.as_cluster_health(),
            Self::Mssql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    /// Slot identity is independent of the recorded source label. Different
    /// engines can supply a schedule, failure log or maintenance read, but the
    /// snapshot has just one place for each of those assessments.
    fn snapshot_binding(&self) -> Option<(NativeSlot, &str, culprit_model::MeasurementScope)> {
        use std::mem::discriminant;
        let (native, (source, scope)) = match self {
            Self::Mssql(fact) => (NativeSlot::Mssql(discriminant(fact)), fact.singleton_envelope()?),
            Self::Postgres(fact) => (NativeSlot::Postgres(discriminant(fact)), fact.singleton_envelope()?),
            Self::Mysql(fact) => (NativeSlot::Mysql(discriminant(fact)), fact.singleton_envelope()?),
            Self::Yugabyte(fact) => {
                (NativeSlot::Yugabyte(discriminant(fact)), fact.singleton_envelope(|read| &read.source)?)
            }
            Self::Clickhouse(_) => return None,
            Self::Sqlite(fact) => (NativeSlot::Sqlite(discriminant(fact)), fact.singleton_envelope()),
        };
        let slot = if self.is_jobs_fact() {
            NativeSlot::Jobs
        } else if self.is_native_failures_fact() {
            NativeSlot::NativeFailures
        } else if self.maintenance_progress().is_some() {
            NativeSlot::Maintenance
        } else {
            native
        };
        Some((slot, source, scope))
    }

    pub fn singleton_envelope(&self) -> Option<(&str, culprit_model::MeasurementScope)> {
        self.snapshot_binding().map(|(_, source, scope)| (source, scope))
    }

    pub(crate) fn accepts_resource_sample(
        &self,
        source: &crate::telemetry::CollectionDescription,
        header: &SampleHistoryHeader,
        row: &crate::telemetry::ResourceMeasurement,
    ) -> bool {
        matches!(self.source_history(source, header), Some(ScopedHistory::Readable(reader))
            if reader.accepts_point(row))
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
            Self::Mssql(fact) => fact.scope_diagnostic_focus().map(crate::telemetry::DiagnosticFocus::Mssql),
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
            Self::Mysql(fact) => fact.matches_selection_scope(source, snapshot),
            Self::Yugabyte(_) => false,
            Self::Clickhouse(fact) => fact.scope_partition_is_consistent(source, snapshot),
            Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn selection_recipe_kind(
        &self,
        dataset: crate::telemetry::SnapshotDataset,
    ) -> Option<crate::telemetry::FocusedRecipeKind> {
        match self {
            Self::Mssql(fact) => fact
                .selection_recipe_kind(dataset.try_map_native(crate::telemetry::NativeDataset::mssql)?)
                .map(crate::telemetry::FocusedRecipeKind::Mssql),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) => None,
            Self::Clickhouse(fact) => fact.selection_recipe_kind(dataset),
            Self::Sqlite(_) => None,
        }
    }

    pub(crate) fn selection_diagnostic_focus(
        &self,
        dataset: crate::telemetry::SnapshotDataset,
    ) -> Option<crate::telemetry::DiagnosticFocus> {
        match self {
            Self::Mssql(fact) => fact
                .selection_diagnostic_focus(dataset.try_map_native(crate::telemetry::NativeDataset::mssql)?)
                .map(crate::telemetry::DiagnosticFocus::Mssql),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    pub(crate) fn is_recorded_execution_selection(&self, dataset: crate::telemetry::SnapshotDataset) -> bool {
        match self {
            Self::Clickhouse(fact) => fact.is_recorded_execution_selection(dataset),
            Self::Mssql(_) | Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn matches_recorded_execution_scope(
        &self,
        dataset: crate::telemetry::SnapshotDataset,
        scope: &crate::telemetry::DiagnosticScope,
    ) -> bool {
        match self {
            Self::Clickhouse(fact) => fact.matches_recorded_execution_scope(dataset, scope),
            Self::Mssql(_) | Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn accepts_scoped_operational_row(
        &self,
        source: &crate::telemetry::CollectionDescription,
        snapshot: &crate::telemetry::StateSnapshotDescription,
        row: &crate::Observation,
    ) -> culprit_model::error::Result<Option<bool>> {
        match self {
            Self::Mssql(fact) => fact.accepts_scoped_operational_row(source, row).map(Some),
            Self::Postgres(fact) => fact.accepts_scoped_operational_row(source, snapshot, row),
            Self::Mysql(fact) => fact.accepts_scoped_operational_row(source, snapshot, row),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => Ok(None),
        }
    }

    pub(crate) fn fits_restricted_source_read(
        &self,
        source: &crate::telemetry::CollectionDescription,
        dataset: crate::telemetry::SnapshotDataset,
    ) -> bool {
        match self {
            Self::Mssql(fact) => fact.fits_restricted_source_read(source, dataset),
            Self::Postgres(fact) => fact.fits_restricted_source_read(source, dataset),
            Self::Mysql(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn fits_unscoped_operational_source(&self, source: &crate::telemetry::CollectionDescription) -> bool {
        match self {
            Self::Mssql(fact) => fact.fits_unscoped_operational_source(source),
            Self::Postgres(fact) => fact.fits_unscoped_operational_source(source),
            Self::Yugabyte(fact) => fact.fits_unscoped_operational_source(source),
            Self::Clickhouse(fact) => fact.fits_unscoped_operational_source(source),
            Self::Mysql(_) | Self::Sqlite(_) => false,
        }
    }

    pub(crate) fn withdraw_for_sharing(&mut self, lookup: &culprit_model::StampLookup<'_>) -> FactShareDisposition {
        match self {
            Self::Mssql(fact) => fact.withdraw_for_sharing(),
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
        database: &culprit_model::DatabaseIdentity,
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
            Self::Mssql(fact) => fact.current_request_work().map(|point| &point.statement),
            Self::Postgres(fact) => fact.current_request_work().map(|point| &point.statement),
            Self::Mysql(fact) => fact.statement_event_work().map(|point| &point.statement),
            Self::Yugabyte(_) => None,
            Self::Clickhouse(fact) => fact.current_request_work().map(|point| &point.statement),
            Self::Sqlite(_) => None,
        }
    }
    pub(crate) fn is_current_request_work(&self) -> bool {
        self.current_request_statement().is_some()
    }

    pub(crate) fn is_maintenance_progress_sample(&self) -> bool {
        match self {
            Self::Postgres(fact) => fact.maintenance_point().is_some(),
            Self::Yugabyte(fact) => fact.maintenance_point().is_some(),
            Self::Mssql(_) | Self::Mysql(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }

    /// Bind the native point of the admitted observation. A missing profile denotes maintenance.
    pub(crate) fn matches_request_point(
        &self,
        context: &culprit_protocol::NativeReadContext,
        source: &str,
        profile: Option<crate::telemetry::CurrentRequestWorkProfile>,
        result: &crate::telemetry::FocusedRequestResult,
    ) -> bool {
        use crate::telemetry::CurrentRequestWorkProfile as Profile;
        if self.engine() != context.target.engine() {
            return false;
        }
        match (profile, self) {
            (Some(Profile::MssqlRequest), Self::Mssql(fact)) => {
                fact.current_request_work().is_some_and(|point| result.matches_work(context, point))
            }
            (Some(Profile::PostgresCopy), Self::Postgres(fact)) => {
                fact.current_request_work().is_some_and(|point| result.matches_work(context, point))
            }
            (Some(Profile::MysqlStatementEvent), Self::Mysql(fact)) => {
                fact.statement_event_work().is_some_and(|point| result.matches_work(context, point))
            }
            (Some(Profile::ClickHouseProcess), Self::Clickhouse(fact)) => {
                fact.current_request_work().is_some_and(|point| result.matches_work(context, point))
            }
            (None, Self::Postgres(fact)) => fact.maintenance_point().is_some_and(|point| {
                point.work.matches_source(source)
                    && result.matches_point(context, &point.actor, point.statement.as_ref(), &point.observed_at)
            }),
            (None, Self::Yugabyte(fact)) => fact.maintenance_point().is_some_and(|point| {
                result.matches_point(context, &point.actor, point.statement.as_ref(), &point.observed_at)
            }),
            _ => false,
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
        if let Some(read) = self.maintenance_progress() {
            read.visit_sensitive(
                crate::redact::visit::visit_activity_context,
                crate::redact::visit::visit_observation,
                |row| row.body.engine_fact().and_then(Self::maintenance_statement),
                visit,
            );
        }
    }

    pub(crate) fn redact_maintenance_progress_for_sharing(
        &mut self,
        source: &str,
        grammar: &culprit_model::dialect::grammar::GrammarProfile,
        lookup: &culprit_model::StampLookup<'_>,
        labels: &mut crate::redact::SourceLabels<'_, '_>,
    ) -> culprit_model::error::Result<()> {
        let Some(read) = self.maintenance_progress_mut() else {
            return Ok(());
        };
        read.redact_for_sharing(
            source,
            lookup,
            labels,
            |request, statement_identity| {
                request.redact_for_grammar(grammar);
                crate::redact::redact_activity_context_for_sharing(request, lookup);
                request.statement_identity = Some(statement_identity.clone());
            },
            |row, redact_id| {
                if let Some(fact) = row.body.engine_fact_mut() {
                    fact.redact_maintenance_statement(redact_id);
                }
            },
        )
    }

    pub(crate) fn visit_replication_sensitive(&self, visit: &mut dyn FnMut(culprit_model::SensitiveKind, &str)) {
        if let Self::Mssql(fact) = self {
            fact.visit_replication_sensitive(visit);
        }
    }

    pub(crate) fn tuning_evidence(&self) -> Option<culprit_mssql::workload_advice::capture::TuningEvidence<'_>> {
        match self {
            Self::Mssql(fact) => fact.tuning_evidence(),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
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
            sqlite: sqlite::file_health(self),
            cluster: mysql::cluster_health(self),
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
        original: culprit_protocol::reports::commit_pipeline::CommitPipelineOriginal,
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

    pub(crate) fn with_native_failures<'a, T>(
        &'a self,
        visit: impl FnOnce(&dyn culprit_check_kit::sections::failures::NativeFailureBuffer<'a>) -> T,
    ) -> Option<T> {
        Some(match self {
            Self::Mysql(fact) => visit(&fact.native_failure_buffer()?),
            Self::Postgres(fact) => visit(&fact.native_failure_buffer()?),
            Self::Mssql(fact) => visit(&fact.native_failure_buffer()?),
            Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => return None,
        })
    }

    fn request_work_entry(
        &self,
        context: &culprit_protocol::NativeReadContext,
        key: &str,
    ) -> culprit_model::Result<culprit_protocol::reports::current_request_work_report::CurrentRequestWorkEntry> {
        use culprit_checks::views::current_request_work::entry;
        let invalid = || {
            culprit_model::locate_error!(culprit_model::Error::invalid(culprit_model::t!(
                "view.current_request_work.invalid"
            )))
        };
        match self {
            Self::Mssql(fact) => entry(context, fact.current_request_work().ok_or_else(invalid)?, key),
            Self::Postgres(fact) => entry(context, fact.current_request_work().ok_or_else(invalid)?, key),
            Self::Mysql(fact) => entry(context, fact.statement_event_work().ok_or_else(invalid)?, key),
            Self::Clickhouse(fact) => entry(context, fact.current_request_work().ok_or_else(invalid)?, key),
            Self::Yugabyte(_) | Self::Sqlite(_) => Err(invalid()),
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

    fn maintenance_progress_entry(
        &self,
        limitations: &mut Vec<String>,
    ) -> culprit_model::error::Result<crate::MaintenanceProgressEntry> {
        match self {
            Self::Postgres(fact) => fact.maintenance_progress_entry(limitations),
            Self::Yugabyte(fact) => fact.maintenance_progress_entry(limitations),
            _ => Err(culprit_model::locate_error!(culprit_model::error::Error::invalid(culprit_model::t!(
                "view.maintenance_progress.invalid"
            )))),
        }
    }

    pub(crate) fn secondary_recovery_context(
        &self,
        report: &mut crate::telemetry::ReadableSecondaryRecoveryReport,
    ) -> culprit_model::error::Result<culprit_model::identity::BlockingRequestState> {
        match self {
            Self::Postgres(fact) => fact.secondary_recovery_context(report),
            Self::Mssql(fact) => fact.secondary_recovery_context(report),
            _ => Err(culprit_model::locate_error!(culprit_model::error_detail::CollectionStop::InvalidPage.error())),
        }
    }
}

mod publication;

impl SelectionTarget<crate::telemetry::ActivityObservation> for EngineFact {
    type Dataset = crate::telemetry::NativeDataset;
    fn is_valid_snapshot_selection(
        &self,
        subject: &culprit_protocol::CollectionSubject,
        dataset: crate::telemetry::SnapshotDataset,
    ) -> bool {
        match self {
            Self::Mssql(fact) => dataset
                .try_map_native(crate::telemetry::NativeDataset::mssql)
                .is_some_and(|dataset| fact.is_valid_snapshot_selection(subject, dataset)),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) => false,
            Self::Clickhouse(fact) => fact.is_valid_snapshot_selection(subject, dataset),
            Self::Sqlite(_) => false,
        }
    }

    fn selection_activity_focus(&self) -> Option<&crate::telemetry::ActivityRequestFocus> {
        match self {
            Self::Mssql(fact) => fact.selection_activity_focus(),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => None,
        }
    }

    fn selection_requires_authenticated_parent(&self) -> bool {
        match self {
            Self::Mssql(fact) => fact.selection_requires_authenticated_parent(),
            Self::Mysql(_) | Self::Postgres(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }
}

impl EngineFact {
    /// Verify and project an unowned offline native-failures batch (`PostgresLog` or `ExtendedEvents`) for display.
    pub fn project_unowned_native_failures(
        &mut self,
        expected_engine: &culprit_model::EngineId,
        disclosure: culprit_model::AdviceDisclosure,
    ) -> bool {
        if &self.engine() != expected_engine {
            return false;
        }
        match self {
            Self::Mssql(fact) => fact.project_unowned_failures(disclosure),
            Self::Postgres(fact) => fact.project_unowned_failures(disclosure),
            Self::Mysql(_) | Self::Yugabyte(_) | Self::Clickhouse(_) | Self::Sqlite(_) => false,
        }
    }
}
