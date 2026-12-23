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
mod ask;
pub(crate) use ask::ask;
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

    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        Some(self.engine())
    }

    pub(crate) fn definition_key(&self) -> culprit_model::error::Result<String> {
        ask!(
            definitions,
            self,
            |fact| fact.definition_key(),
            Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
        )
    }

    pub(crate) fn is_valid_definition(&self) -> bool {
        ask!(definitions, self, |fact| fact.is_valid_definition(), false)
    }

    pub(crate) fn redact_definition(
        &mut self,
        grammar: &culprit_model::GrammarProfile,
    ) -> culprit_model::error::Result<()> {
        ask!(
            definitions,
            self,
            |fact| fact.redact_definition(grammar),
            Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
        )
    }

    pub(crate) fn focused_analysis(&self) -> Option<crate::telemetry::FocusedAnalysis<'_>> {
        ask!(investigations, self, |fact| fact.focused_analysis(), None)
    }

    pub fn engine(&self) -> culprit_model::EngineId {
        ask!(every, self, |fact| fact.native_engine())
    }

    /// Select the physical sample owner once. SQLite currently contributes snapshot facts only.
    pub(crate) fn sample_payload(&self) -> Option<&dyn culprit_protocol::SamplePayload> {
        ask!(samples, self, |fact| Some(fact), None)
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
        ask!(jobs, self, |fact| fact.is_jobs_scope(), false)
    }

    pub(crate) fn bind_jobs(
        &self,
        rows: culprit_protocol::scheduler::SchedulerRows<crate::Observation>,
        read_complete: bool,
    ) -> Option<Self> {
        ask!(jobs, self, |fact| fact.bind_jobs(rows, read_complete).map(Self::from), None)
    }

    pub fn is_valid_jobs_read(&self) -> bool {
        ask!(jobs, self, |fact| fact.is_valid_jobs_read(), false)
    }

    pub fn jobs_context(&self) -> Option<&culprit_protocol::NativeReadContext> {
        ask!(jobs, self, |fact| fact.jobs_context(), None)
    }

    pub fn is_valid_native_failures_read(&self) -> bool {
        self.with_native_failures(|buffer| buffer.is_valid()).unwrap_or(false)
    }

    pub fn native_failures_count(&self) -> Option<usize> {
        self.with_native_failures(|buffer| buffer.source().count)
    }

    pub fn is_operational_health(&self) -> bool {
        ask!(health, self, |fact| fact.is_operational_health(), false)
    }

    pub fn is_jobs_fact(&self) -> bool {
        ask!(jobs, self, |fact| fact.is_jobs_fact(), false)
    }

    pub fn is_native_failures_fact(&self) -> bool {
        self.native_failures_count().is_some()
    }

    pub fn maintenance_progress(&self) -> Option<&crate::telemetry::MaintenanceProgressSnapshot> {
        ask!(maintenance, self, |fact| fact.maintenance_progress(), None)
    }

    pub fn maintenance_progress_mut(&mut self) -> Option<&mut crate::telemetry::MaintenanceProgressSnapshot> {
        ask!(maintenance, self, |fact| fact.maintenance_progress_mut(), None)
    }

    pub fn render_messages(&mut self) {
        ask!(wording, self, |fact| fact.render_messages(), ())
    }

    pub fn clear_recorded_text(&mut self) {
        ask!(wording, self, |fact| fact.clear_recorded_text(), ())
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
            _ => None,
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
            Self::Clickhouse(fact) => fact.scope_partition_is_consistent(source, snapshot),
            _ => false,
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
            Self::Clickhouse(fact) => fact.selection_recipe_kind(dataset),
            _ => None,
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
            _ => Ok(None),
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
            _ => false,
        }
    }

    pub(crate) fn fits_unscoped_operational_source(&self, source: &crate::telemetry::CollectionDescription) -> bool {
        match self {
            Self::Mssql(fact) => fact.fits_unscoped_operational_source(source),
            Self::Postgres(fact) => fact.fits_unscoped_operational_source(source),
            Self::Yugabyte(fact) => fact.fits_unscoped_operational_source(source),
            Self::Clickhouse(fact) => fact.fits_unscoped_operational_source(source),
            _ => false,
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
        ask!(replication, self, |fact| fact.is_withheld_replication_fact(), false)
    }

    pub(crate) fn redact_replication_for_sharing(
        &mut self,
        lookup: &culprit_model::StampLookup<'_>,
    ) -> culprit_model::error::Result<()> {
        ask!(
            replication,
            self,
            |fact| fact.redact_replication_for_sharing(lookup),
            Err(culprit_model::error_detail::CollectionStop::InvalidPage.error())
        )
    }

    pub fn current_request_statement(&self) -> Option<&culprit_model::plan::DefinitionPayload> {
        ask!(request_work, self, |fact| fact.current_request_work().map(|point| &point.statement), None)
    }
    pub(crate) fn is_current_request_work(&self) -> bool {
        self.current_request_statement().is_some()
    }

    pub(crate) fn is_maintenance_progress_sample(&self) -> bool {
        ask!(maintenance, self, |fact| fact.maintenance_point().is_some(), false)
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
                fact.current_request_work().is_some_and(|point| result.matches_work(context, point))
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
        ask!(maintenance, self, |fact| fact.redact_maintenance_statement(redact_fn), ())
    }

    pub(crate) fn maintenance_statement(&self) -> Option<&culprit_model::identity::NativeIdentity> {
        ask!(maintenance, self, |fact| fact.maintenance_statement(), None)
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
        ask!(replication, self, |fact| fact.visit_replication_sensitive(visit), ())
    }

    pub(crate) fn redact_tuning(&mut self, grammar: &culprit_model::dialect::grammar::GrammarProfile) {
        ask!(tuning, self, |fact| fact.redact_tuning(grammar), ())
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
        ask!(jobs, self, |fact| fact.native_schedule(), None)
    }

    fn cleanup_observation(&self) -> Option<CleanupObservation<'_>> {
        match self {
            Self::Mssql(fact) => fact.cleanup_observation(),
            Self::Postgres(fact) => fact.cleanup_observation(),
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
            _ => None,
        }
    }

    pub(crate) fn commit_context_summary(&self) -> Option<ReportText> {
        match self {
            Self::Mssql(fact) => fact.commit_context_summary(),
            Self::Postgres(fact) => fact.commit_context_summary(),
            Self::Yugabyte(fact) => fact.commit_context_summary(),
            _ => None,
        }
    }

    pub(crate) fn with_native_failures<'a, T>(
        &'a self,
        visit: impl FnOnce(&dyn culprit_check_kit::sections::failures::NativeFailureBuffer<'a>) -> T,
    ) -> Option<T> {
        ask!(failures, self, |fact| Some(visit(&fact.native_failure_buffer()?)), None)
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
        ask!(
            request_work,
            self,
            |fact| entry(context, fact.current_request_work().ok_or_else(invalid)?, key),
            Err(invalid())
        )
    }

    fn maintenance_progress_entry(
        &self,
        limitations: &mut Vec<String>,
    ) -> culprit_model::error::Result<crate::MaintenanceProgressEntry> {
        ask!(
            maintenance,
            self,
            |fact| fact.maintenance_progress_entry(limitations),
            Err(culprit_model::locate_error!(culprit_model::error::Error::invalid(culprit_model::t!(
                "view.maintenance_progress.invalid"
            ))))
        )
    }

    pub(crate) fn secondary_recovery_context(
        &self,
        report: &mut crate::telemetry::ReadableSecondaryRecoveryReport,
    ) -> culprit_model::error::Result<culprit_model::identity::BlockingRequestState> {
        ask!(
            recovery,
            self,
            |fact| fact.secondary_recovery_context(report),
            Err(culprit_model::locate_error!(culprit_model::error_detail::CollectionStop::InvalidPage.error()))
        )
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
            Self::Clickhouse(fact) => fact.is_valid_snapshot_selection(subject, dataset),
            _ => false,
        }
    }

    fn selection_activity_focus(&self) -> Option<&crate::telemetry::ActivityRequestFocus> {
        ask!(investigations, self, |fact| fact.selection_activity_focus(), None)
    }

    fn selection_requires_authenticated_parent(&self) -> bool {
        ask!(investigations, self, |fact| fact.selection_requires_authenticated_parent(), false)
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
        ask!(failure_files, self, |fact| fact.project_unowned_failures(disclosure), false)
    }
}
