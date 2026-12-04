//! SQLite native facts (`SqliteFact`).

use crate::facts::EngineFact;
use crate::operations::SqliteFileHealth;
use crate::{Observation, ObservationBody, SnapshotDraft as Snapshot, source_id};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Closed catalog of SQLite facts.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum SqliteFact {
    FileHealth(Box<SqliteFileHealth>),
}

impl SqliteFact {
    pub(super) fn focused_analysis(&self) -> Option<crate::telemetry::FocusedAnalysis> {
        None
    }

    pub(super) fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion> {
        None
    }

    pub(crate) fn definition_key(&self) -> crate::Result<String> {
        Err(crate::telemetry::CollectionStop::InvalidPage.error())
    }

    pub(crate) fn is_valid_definition(&self) -> bool {
        false
    }

    pub(crate) fn redact_definition(&mut self, _profile: &crate::Profile) -> crate::Result<()> {
        Err(crate::telemetry::CollectionStop::InvalidPage.error())
    }

    pub(crate) fn as_cluster_health(&self) -> Option<&crate::operations::ClusterHealth> {
        None
    }

    pub(crate) fn as_multixact(&self) -> Option<&crate::operations::FreezeAge> {
        None
    }

    pub(crate) fn as_file_health(&self) -> Option<&SqliteFileHealth> {
        let Self::FileHealth(h) = self;
        Some(h)
    }

    pub(crate) fn is_valid_sample(&self) -> bool {
        false
    }

    pub(crate) fn matches_sample_key(&self, _key: &str) -> bool {
        false
    }

    pub(crate) fn matches_sample_source(&self, _source: &str) -> bool {
        false
    }

    pub(crate) fn redact_sample(&mut self) {}

    pub(crate) fn definition_fields(&self, _prefix: &str) -> Vec<crate::telemetry::DefinitionReference<'_>> {
        Vec::new()
    }

    pub(crate) fn default_sample_scope(&self) -> crate::MeasurementScope {
        crate::MeasurementScope::Database
    }

    pub(crate) fn jobs_from_source(
        &self,
        _source: &crate::telemetry::CollectionDescription,
        _observations: Vec<Observation>,
        _read_complete: bool,
    ) -> crate::Result<Self> {
        Err(crate::telemetry::CollectionStop::InvalidPage.error())
    }

    pub(crate) fn is_valid_jobs_read(&self) -> bool {
        false
    }

    pub(crate) fn jobs_context(&self) -> Option<&crate::telemetry::NativeReadContext> {
        None
    }

    pub(crate) fn is_valid_native_failures_read(&self) -> bool {
        false
    }

    pub(crate) fn native_failures_count(&self) -> Option<usize> {
        None
    }

    pub(crate) fn is_operational_health(&self) -> bool {
        matches!(self, Self::FileHealth(_))
    }

    pub(crate) fn is_jobs_fact(&self) -> bool {
        false
    }

    pub(crate) fn is_native_failures_fact(&self) -> bool {
        false
    }

    pub(crate) fn maintenance_progress(&self) -> Option<&crate::telemetry::MaintenanceProgressSnapshot> {
        None
    }

    pub(crate) fn maintenance_progress_mut(&mut self) -> Option<&mut crate::telemetry::MaintenanceProgressSnapshot> {
        None
    }

    pub(crate) fn render_messages(&mut self) {}

    pub(crate) fn clear_recorded_text(&mut self) {}

    pub(crate) fn singleton_envelope(&self) -> Option<(&str, crate::MeasurementScope)> {
        let Self::FileHealth(_) = self;
        Some((source_id::WAL_FILE, crate::MeasurementScope::Database))
    }

    pub(crate) fn is_sample_history_scope(&self, _header: &crate::telemetry::SampleHistoryHeader) -> bool {
        false
    }

    pub(crate) fn is_valid_sample_header(&self, _header: &crate::telemetry::SampleHistoryHeader) -> bool {
        false
    }

    pub(crate) fn sample_covers_request(&self, _header: &crate::telemetry::SampleHistoryHeader) -> bool {
        false
    }

    pub(crate) fn is_valid_sample_scope(
        &self,
        _source: &crate::telemetry::CollectionDescription,
        _header: &crate::telemetry::SampleHistoryHeader,
    ) -> bool {
        false
    }

    pub(crate) fn sample_coverage_state(
        &self,
        _header: &crate::telemetry::SampleHistoryHeader,
    ) -> crate::Result<crate::SourceState> {
        Err(crate::telemetry::CollectionStop::InvalidPage.error())
    }

    pub(crate) fn accepts_resource_sample(
        &self,
        _source: &crate::telemetry::CollectionDescription,
        _header: &crate::telemetry::SampleHistoryHeader,
        _row: &crate::telemetry::ResourceMeasurement,
    ) -> bool {
        false
    }

    pub(crate) fn is_valid_focused_blocking_scope(
        &self,
        _snapshot: &crate::telemetry::ActivitySnapshotDescription,
        _result: &crate::telemetry::ActivityBlockingFocusResult,
    ) -> bool {
        false
    }

    pub(crate) fn is_valid_activity_source_read_header(
        &self,
        _snapshot: &crate::telemetry::ActivitySnapshotDescription,
        _header: &crate::telemetry::SourceReadHeader,
    ) -> bool {
        false
    }

    pub(crate) fn is_valid_activity_source_read_source(
        &self,
        _source: &crate::telemetry::CollectionDescription,
        _snapshot: &crate::telemetry::ActivitySnapshotDescription,
        _header: &crate::telemetry::SourceReadHeader,
    ) -> bool {
        false
    }

    pub(crate) fn accepts_activity_row(&self, _row: &crate::telemetry::ActivityObservation) -> bool {
        false
    }

    pub(crate) fn snapshot_collection(
        &self,
        snapshot: &crate::telemetry::StateSnapshotDescription,
    ) -> crate::telemetry::TelemetryCollection {
        crate::telemetry::TelemetryCollection::Snapshot(snapshot.dataset)
    }

    pub(crate) fn activity_blocking_result(&self) -> Option<&crate::telemetry::ActivityBlockingFocusResult> {
        None
    }

    pub(crate) fn scope_activity_focus(&self) -> Option<&crate::telemetry::ActivityRequestFocus> {
        None
    }

    pub(crate) fn scope_diagnostic_focus(&self) -> Option<crate::telemetry::DiagnosticFocus> {
        None
    }

    pub(crate) fn scope_focus_key(&self) -> crate::Result<Option<String>> {
        Ok(None)
    }

    pub(crate) fn snapshot_scope_covers_request(&self, _snapshot: &crate::telemetry::StateSnapshotDescription) -> bool {
        false
    }

    pub(crate) fn scope_database_writable(&self) -> Option<bool> {
        None
    }

    pub(crate) fn investigation_database_writable(&self, _is_shared_target: bool) -> Option<Option<bool>> {
        None
    }

    pub(crate) fn scope_partition_is_consistent(
        &self,
        _source: &crate::telemetry::CollectionDescription,
        _snapshot: &crate::telemetry::StateSnapshotDescription,
    ) -> bool {
        false
    }

    pub(crate) fn matches_selection_scope(
        &self,
        _source: &crate::telemetry::CollectionDescription,
        _snapshot: &crate::telemetry::StateSnapshotDescription,
        _request: &crate::telemetry::CollectionRequest,
    ) -> bool {
        false
    }

    pub(crate) fn selection_recipe_kind(
        &self,
        _dataset: crate::telemetry::SnapshotDataset,
    ) -> Option<crate::telemetry::FocusedRecipeKind> {
        None
    }

    pub(crate) fn is_valid_snapshot_selection(
        &self,
        _subject: &crate::telemetry::CollectionSubject,
        _dataset: crate::telemetry::SnapshotDataset,
    ) -> bool {
        false
    }

    pub(crate) fn selection_activity_focus(&self) -> Option<&crate::telemetry::ActivityRequestFocus> {
        None
    }

    pub(crate) fn selection_requires_authenticated_parent(&self) -> bool {
        false
    }

    pub(crate) fn selection_diagnostic_focus(
        &self,
        _dataset: crate::telemetry::SnapshotDataset,
    ) -> Option<crate::telemetry::DiagnosticFocus> {
        None
    }

    pub(crate) fn is_recorded_execution_selection(&self, _dataset: crate::telemetry::SnapshotDataset) -> bool {
        false
    }

    pub(crate) fn matches_recorded_execution_scope(
        &self,
        _dataset: crate::telemetry::SnapshotDataset,
        _scope: &crate::telemetry::DiagnosticScope,
    ) -> bool {
        false
    }

    pub(crate) fn accepts_scoped_operational_row(
        &self,
        _source: &crate::telemetry::CollectionDescription,
        _snapshot: &crate::telemetry::StateSnapshotDescription,
        _row: &Observation,
    ) -> crate::Result<Option<bool>> {
        Ok(None)
    }

    pub(crate) fn fits_focused_request_memory_source(
        &self,
        _source: &crate::telemetry::CollectionDescription,
        _result: &crate::telemetry::ActivityRequestMemoryFocusResult,
    ) -> bool {
        false
    }

    pub(crate) fn fits_restricted_source_read(
        &self,
        _source: &crate::telemetry::CollectionDescription,
        _dataset: crate::telemetry::SnapshotDataset,
        _execution: &crate::telemetry::NativeReadContext,
    ) -> bool {
        false
    }

    pub(crate) fn is_change_capture_sample(&self) -> bool {
        false
    }

    pub(crate) fn fits_unscoped_operational_source(&self, _source: &crate::telemetry::CollectionDescription) -> bool {
        false
    }

    pub(crate) fn fits_readable_secondary_recovery_request(
        &self,
        _request: &crate::telemetry::ActivityRequestFocus,
        _source: &crate::telemetry::CollectionDescription,
    ) -> bool {
        false
    }

    pub(crate) fn matches_readable_secondary_recovery_answer(
        &self,
        _answer: &crate::telemetry::ReadableSecondaryRecoveryAnswer,
    ) -> bool {
        false
    }

    pub(crate) fn withdraw_for_sharing(&mut self) -> crate::redact::FactShareDisposition {
        crate::redact::FactShareDisposition::Keep
    }

    pub(crate) fn redact_for_sharing(
        &mut self,
        _obs_source: &mut crate::SourceId,
        _sources: &mut [crate::SourceOutcome],
    ) -> crate::redact::FactShareDisposition {
        crate::redact::sqlite::redact_for_sharing(self)
    }

    pub(crate) fn is_withheld_replication_fact(&self) -> bool {
        false
    }

    pub(crate) fn redact_replication_for_sharing(&mut self) -> crate::Result<()> {
        Err(crate::telemetry::CollectionStop::InvalidPage.error())
    }

    pub(super) fn current_request_statement(&self) -> Option<&crate::telemetry::DefinitionPayload> {
        None
    }

    pub(crate) fn fits_current_request_work_source(&self, _source: &crate::telemetry::CollectionDescription) -> bool {
        false
    }

    pub(crate) fn matches_current_request_work_snapshot(
        &self,
        _profile: crate::telemetry::CurrentRequestWorkProfile,
        _context: &crate::telemetry::NativeReadContext,
        _result: &crate::telemetry::FocusedRequestResult,
    ) -> bool {
        false
    }

    pub(crate) fn is_maintenance_progress_sample(&self) -> bool {
        false
    }

    pub(crate) fn fits_maintenance_progress_source(&self, _source: &crate::telemetry::CollectionDescription) -> bool {
        false
    }

    pub(crate) fn matches_maintenance_progress_snapshot(
        &self,
        _context: &crate::telemetry::NativeReadContext,
        _result: &crate::telemetry::FocusedRequestResult,
    ) -> bool {
        false
    }

    pub(crate) fn redact_maintenance_statement(&mut self, _redact_fn: fn(&mut crate::telemetry::NativeIdentity)) {}

    pub(crate) fn tuning_key(&self) -> String {
        String::new()
    }

    pub(crate) fn tuning_attribution_is_complete(&self) -> bool {
        false
    }

    pub(crate) fn is_valid_tuning_fact(&self) -> bool {
        false
    }

    pub(crate) fn redact_tuning(&mut self, _grammar: &crate::dialect::GrammarProfile) {}
}

pub(super) fn native_failures_from_observations(
    _source: String,
    _observed_from: String,
    _observed_until: String,
    _resource: Option<crate::telemetry::SharedResourceIdentity>,
    _observations: &[Observation],
) -> crate::Result<SqliteFact> {
    Err(crate::telemetry::CollectionStop::InvalidPage.error())
}

pub fn file_health(snapshot: &Snapshot) -> Option<&SqliteFileHealth> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Sqlite(SqliteFact::FileHealth(h))) => Some(h.as_ref()),
        _ => None,
    })
}

pub fn file_health_mut(snapshot: &mut Snapshot) -> Option<&mut SqliteFileHealth> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Sqlite(SqliteFact::FileHealth(h))) => Some(h.as_mut()),
        _ => None,
    })
}

pub fn set_file_health(snapshot: &mut Snapshot, value: Option<SqliteFileHealth>) {
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Sqlite(SqliteFact::FileHealth(_)))));
    if let Some(value) = value {
        snapshot.observations.push(Observation::database(
            source_id::WAL_FILE,
            ObservationBody::Engine(EngineFact::Sqlite(SqliteFact::FileHealth(Box::new(value)))),
        ));
    }
}

pub(super) fn snapshot_question_scope(_question: crate::telemetry::SourceReadQuestion) -> Option<super::EngineFact> {
    None
}
