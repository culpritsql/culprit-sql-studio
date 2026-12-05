//! PostgreSQL and TimescaleDB native facts (`PostgresFact`).

use crate::facts::EngineFact;
use crate::operations::FreezeAge;
use crate::telemetry::*;
use crate::{MeasurementScope, Observation, ObservationBody, SnapshotDraft as Snapshot, source_id};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Closed catalog of PostgreSQL and TimescaleDB facts across live scans, captures, and warehouse storage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum PostgresFact {
    SourceQuestion(PostgresQuestion),
    ReadableSecondaryRecoveryScope,
    SettingsRead(Box<PostgresSettingsRead>),
    MultixactFreezeAge(FreezeAge),
    TimescaleJobs { snapshot: Box<TimescaleJobsSnapshot>, read_complete: bool },
    LogFailures(Box<PostgresLogFailuresSnapshot>),
    MaintenanceProgressRead(Box<MaintenanceProgressSnapshot>),
    PostgresTransactionMetadata(Box<PostgresTransactionMetadata>),
    PostgresLog(Box<PostgresLogFailureObservation>),
    TimescaleJobState(Box<TimescaleJobState>),
    TimescaleJobRun(Box<TimescaleJobRun>),
    TimescaleContinuousAggregate(Box<TimescaleContinuousAggregate>),
    Retention(Box<RetentionObservation>),
    RetentionCoverage(RetentionCoverage),
    ReadableSecondaryRecovery(Box<PostgresReadableSecondaryRecoveryPoint>),
    CurrentRequestWork(Box<PostgresCopyWorkObservation>),
    MaintenanceProgress(Box<PostgresMaintenanceProgressObservation>),
    BlockingMaintenanceProgress(Box<PostgresMaintenanceProgressObservation>),
    TimescaleJobsScope { metadata: Box<TimescaleJobsMetadata> },
}

impl PostgresFact {
    pub(super) fn focused_analysis(&self) -> Option<crate::telemetry::FocusedAnalysis> {
        None
    }

    pub(super) fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion> {
        match self {
            Self::SourceQuestion(question) => Some(SourceReadQuestion::Postgres(*question)),
            Self::ReadableSecondaryRecoveryScope => Some(SourceReadQuestion::ReadableSecondaryRecovery),
            _ => None,
        }
    }

    pub(crate) fn recovery_reader(
        &self,
        source: &CollectionDescription,
    ) -> Option<(FocusedRequestMembership, &ActivityObservation)> {
        match self {
            Self::ReadableSecondaryRecovery(point) if postgres_recovery_fits_source(point, source) => {
                Some((point.membership, &point.focus.original))
            }
            _ => None,
        }
    }

    pub(crate) fn is_jobs_scope(&self) -> bool {
        matches!(self, Self::TimescaleJobsScope { .. })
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

    pub(crate) fn as_multixact(&self) -> Option<&FreezeAge> {
        match self {
            Self::MultixactFreezeAge(age) => Some(age),
            _ => None,
        }
    }

    pub(crate) fn as_file_health(&self) -> Option<&crate::operations::SqliteFileHealth> {
        None
    }

    pub(crate) fn is_valid_sample(&self) -> bool {
        match self {
            Self::PostgresTransactionMetadata(obs) => obs.is_valid(),
            Self::PostgresLog(obs) => obs.is_valid(),
            Self::TimescaleJobState(point) => point.is_valid(),
            Self::TimescaleJobRun(point) => point.is_valid(),
            Self::TimescaleContinuousAggregate(point) => point.is_valid(),
            Self::Retention(retainer) => retainer.is_valid(),
            Self::RetentionCoverage(coverage) => coverage.is_valid(),
            Self::ReadableSecondaryRecovery(point) => point.is_valid(),
            Self::CurrentRequestWork(point) => point.is_valid(),
            Self::MaintenanceProgress(point) => point.is_valid(),
            _ => false,
        }
    }

    pub(crate) fn matches_sample_key(&self, key: &str) -> bool {
        let expected = match self {
            Self::PostgresTransactionMetadata(obs) => obs.key(),
            Self::PostgresLog(obs) => obs.key(),
            Self::TimescaleJobState(point) => point.key(),
            Self::TimescaleJobRun(point) => point.key(),
            Self::TimescaleContinuousAggregate(point) => point.key(),
            Self::Retention(retainer) => retainer.key(),
            Self::RetentionCoverage(coverage) => coverage.key(),
            Self::ReadableSecondaryRecovery(point) => postgres_recovery_key(point),
            Self::CurrentRequestWork(point) => point.key(),
            Self::MaintenanceProgress(point) => point.key(),
            _ => return false,
        };
        expected.is_ok_and(|expected| expected == key)
    }

    pub(crate) fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::PostgresTransactionMetadata(_) => source == POSTGRES_TRANSACTION_METADATA_SOURCE,
            Self::PostgresLog(_) => true,
            Self::TimescaleJobState(_) => source == TIMESCALE_JOBS_SOURCE,
            Self::TimescaleJobRun(_) => source == TIMESCALE_JOB_RUNS_SOURCE,
            Self::TimescaleContinuousAggregate(_) => source == TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
            Self::Retention(retainer) => retainer.source == source,
            Self::RetentionCoverage(_) => source == RetentionCoverage::SOURCE,
            Self::ReadableSecondaryRecovery(_) => source == source_id::READABLE_SECONDARY_RECOVERY,
            Self::CurrentRequestWork(point) => point.is_valid(),
            Self::MaintenanceProgress(point) => point.is_valid(),
            _ => false,
        }
    }

    pub(crate) fn redact_sample(&mut self, grammar: &crate::dialect::GrammarProfile) {
        match self {
            Self::PostgresLog(obs) => obs.redact(),
            Self::PostgresTransactionMetadata(obs) => redact_transaction_metadata(obs, grammar),
            Self::ReadableSecondaryRecovery(point) => redact_postgres_recovery(point, grammar),
            Self::CurrentRequestWork(obs) => obs.redact(),
            _ => {}
        }
    }

    pub(crate) fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>> {
        match self {
            Self::PostgresTransactionMetadata(value) => value
                .caches
                .iter()
                .enumerate()
                .map(|(index, cache)| DefinitionReference {
                    kind: DefinitionContentKind::Sql,
                    pointer: format!("{prefix}/caches/{index}/actor/statement").into(),
                    payload: &cache.actor.statement,
                })
                .collect(),
            Self::PostgresLog(value) => vec![DefinitionReference {
                kind: DefinitionContentKind::Sql,
                pointer: format!("{prefix}/statement").into(),
                payload: &value.statement,
            }],
            Self::ReadableSecondaryRecovery(value) => vec![DefinitionReference {
                kind: DefinitionContentKind::Sql,
                pointer: format!("{prefix}/focus/original/statement").into(),
                payload: &value.focus.original.statement,
            }],
            Self::CurrentRequestWork(value) => vec![DefinitionReference {
                kind: DefinitionContentKind::Sql,
                pointer: format!("{prefix}/statement").into(),
                payload: &value.statement,
            }],
            _ => Vec::new(),
        }
    }

    pub(crate) fn default_sample_scope(&self) -> MeasurementScope {
        match self {
            Self::PostgresLog(_) => MeasurementScope::Server,
            _ => MeasurementScope::Database,
        }
    }

    pub(crate) fn jobs_from_source(
        &self,
        source: &CollectionDescription,
        observations: Vec<Observation>,
        read_complete: bool,
    ) -> crate::Result<Self> {
        match self {
            Self::TimescaleJobsScope { .. } => {
                let snapshot = timescale_jobs_from_source(source, observations)?;
                if !snapshot.is_valid_read(read_complete) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Ok(Self::TimescaleJobs { snapshot: Box::new(snapshot), read_complete })
            }
            _ => Err(CollectionStop::InvalidPage.error()),
        }
    }

    pub(crate) fn is_valid_jobs_read(&self) -> bool {
        match self {
            Self::TimescaleJobs { snapshot, read_complete } => snapshot.is_valid_read(*read_complete),
            _ => false,
        }
    }

    pub(crate) fn jobs_context(&self) -> Option<&NativeReadContext> {
        match self {
            Self::TimescaleJobs { snapshot, .. } => Some(&snapshot.context),
            _ => None,
        }
    }

    pub(crate) fn is_valid_native_failures_read(&self) -> bool {
        match self {
            Self::LogFailures(s) => s.is_valid(),
            _ => false,
        }
    }

    pub(crate) fn native_failures_count(&self) -> Option<usize> {
        match self {
            Self::LogFailures(s) => Some(s.observations.len()),
            _ => None,
        }
    }

    pub(crate) fn is_operational_health(&self) -> bool {
        matches!(self, Self::MultixactFreezeAge(_))
    }

    pub(crate) fn is_jobs_fact(&self) -> bool {
        matches!(self, Self::TimescaleJobs { .. })
    }

    pub(crate) fn is_native_failures_fact(&self) -> bool {
        matches!(self, Self::LogFailures(_))
    }

    pub(crate) fn maintenance_progress(&self) -> Option<&MaintenanceProgressSnapshot> {
        match self {
            Self::MaintenanceProgressRead(v) => Some(v.as_ref()),
            _ => None,
        }
    }

    pub(crate) fn maintenance_progress_mut(&mut self) -> Option<&mut MaintenanceProgressSnapshot> {
        match self {
            Self::MaintenanceProgressRead(v) => Some(v.as_mut()),
            _ => None,
        }
    }

    pub(crate) fn render_messages(&mut self) {}

    pub(crate) fn clear_recorded_text(&mut self) {}

    pub(crate) fn singleton_envelope(&self) -> Option<(&str, MeasurementScope)> {
        match self {
            Self::SettingsRead(_) => Some((source_id::SETTINGS, MeasurementScope::Database)),
            Self::TimescaleJobs { .. } => Some((TIMESCALE_JOBS_SOURCE, MeasurementScope::Database)),
            Self::LogFailures(v) => Some((v.source.as_str(), MeasurementScope::Server)),
            Self::MaintenanceProgressRead(v) => Some((v.source.as_str(), MeasurementScope::Database)),
            _ => None,
        }
    }

    pub(crate) fn is_sample_history_scope(&self, _header: &SampleHistoryHeader) -> bool {
        false
    }

    pub(crate) fn is_valid_sample_header(&self, _header: &SampleHistoryHeader) -> bool {
        false
    }

    pub(crate) fn sample_covers_request(&self, _header: &SampleHistoryHeader) -> bool {
        false
    }

    pub(crate) fn is_valid_sample_scope(&self, _source: &CollectionDescription, _header: &SampleHistoryHeader) -> bool {
        false
    }

    pub(crate) fn sample_coverage_state(&self, _header: &SampleHistoryHeader) -> crate::Result<crate::SourceState> {
        Err(CollectionStop::InvalidPage.error())
    }

    pub(crate) fn accepts_resource_sample(
        &self,
        _source: &CollectionDescription,
        _header: &SampleHistoryHeader,
        _row: &ResourceMeasurement,
    ) -> bool {
        false
    }

    pub(crate) fn is_valid_focused_blocking_scope(
        &self,
        snapshot: &ActivitySnapshotDescription,
        result: &ActivityBlockingFocusResult,
    ) -> bool {
        match self {
            Self::BlockingMaintenanceProgress(point) => {
                result.binding == FocusedRequestBinding::Matched
                    && result.membership == FocusedRequestMembership::Observed
                    && result.request_end == BlockingRequestState::SameStatement
                    && maintenance_matches_waiter(point, &result.focus)
                    && ObservationBounds::new(&snapshot.at, &snapshot.observed_until)
                        .is_some_and(|bounds| bounds.contains(&point.observed_at))
            }
            _ => false,
        }
    }

    pub(crate) fn is_valid_activity_source_read_header(
        &self,
        _snapshot: &ActivitySnapshotDescription,
        _header: &SourceReadHeader,
    ) -> bool {
        false
    }

    pub(crate) fn is_valid_activity_source_read_source(
        &self,
        _source: &CollectionDescription,
        _snapshot: &ActivitySnapshotDescription,
        _header: &SourceReadHeader,
    ) -> bool {
        false
    }

    pub(crate) fn accepts_activity_row(&self, _row: &ActivityObservation) -> bool {
        false
    }

    pub(crate) fn snapshot_collection(&self, snapshot: &StateSnapshotDescription) -> TelemetryCollection {
        match self {
            Self::TimescaleJobsScope { .. } => TelemetryCollection::Snapshot(SnapshotDataset::Jobs),
            _ => TelemetryCollection::Snapshot(snapshot.dataset),
        }
    }

    pub(crate) fn activity_blocking_result(&self) -> Option<&crate::telemetry::ActivityBlockingFocusResult> {
        None
    }

    pub(crate) fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus> {
        None
    }

    pub(crate) fn scope_diagnostic_focus(&self) -> Option<DiagnosticFocus> {
        None
    }

    pub(crate) fn scope_focus_key(&self) -> crate::Result<Option<String>> {
        Ok(None)
    }

    pub(crate) fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription) -> bool {
        match self {
            Self::TimescaleJobsScope { metadata } => timescale_metadata_matches_snapshot(metadata, snapshot),
            _ => false,
        }
    }

    pub(crate) fn scope_database_writable(&self) -> Option<bool> {
        match self {
            Self::TimescaleJobsScope { metadata } => metadata.database_writable,
            _ => None,
        }
    }

    pub(crate) fn investigation_database_writable(&self, _is_shared_target: bool) -> Option<Option<bool>> {
        None
    }

    pub(crate) fn scope_partition_is_consistent(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> bool {
        match self {
            Self::TimescaleJobsScope { metadata } => timescale_metadata_matches_source(metadata, source, snapshot),
            _ => false,
        }
    }

    pub(crate) fn matches_selection_scope(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        request: &CollectionRequest,
    ) -> bool {
        match (self, &request.selection) {
            (
                Self::TimescaleJobsScope { metadata },
                CollectionSelection::Snapshot {
                    dataset: SnapshotDataset::Jobs,
                    source: None,
                    focus: None,
                    target: None,
                    partition: None,
                },
            ) => {
                timescale_metadata_matches_source(metadata, source, snapshot)
                    && snapshot.records <= request.budget.max_snapshot_rows
            }
            _ => false,
        }
    }

    pub(crate) fn selection_recipe_kind(&self, _dataset: SnapshotDataset) -> Option<FocusedRecipeKind> {
        None
    }

    pub(crate) fn is_valid_snapshot_selection(&self, _subject: &CollectionSubject, _dataset: SnapshotDataset) -> bool {
        false
    }

    pub(crate) fn selection_activity_focus(&self) -> Option<&ActivityRequestFocus> {
        None
    }

    pub(crate) fn selection_requires_authenticated_parent(&self) -> bool {
        false
    }

    pub(crate) fn selection_diagnostic_focus(&self, _dataset: SnapshotDataset) -> Option<DiagnosticFocus> {
        None
    }

    pub(crate) fn is_recorded_execution_selection(&self, _dataset: SnapshotDataset) -> bool {
        false
    }

    pub(crate) fn matches_recorded_execution_scope(&self, _dataset: SnapshotDataset, _scope: &DiagnosticScope) -> bool {
        false
    }

    pub(crate) fn accepts_scoped_operational_row(
        &self,
        _source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        row: &Observation,
    ) -> crate::Result<Option<bool>> {
        match self {
            Self::TimescaleJobsScope { metadata } => Ok(Some(timescale_metadata_accepts(metadata, snapshot, row))),
            _ => Ok(None),
        }
    }

    pub(crate) fn fits_focused_request_memory_source(
        &self,
        _source: &CollectionDescription,
        _result: &ActivityRequestMemoryFocusResult,
    ) -> bool {
        false
    }

    pub(crate) fn fits_restricted_source_read(
        &self,
        source: &CollectionDescription,
        dataset: SnapshotDataset,
        _execution: &NativeReadContext,
    ) -> bool {
        match (dataset, self) {
            (SnapshotDataset::ReadableSecondaryRecovery, Self::ReadableSecondaryRecovery(point)) => {
                postgres_recovery_fits_source(point, source)
            }
            (
                SnapshotDataset::Postgres(PostgresDataset::TransactionMetadata),
                Self::PostgresTransactionMetadata(point),
            ) => transaction_metadata_fits_source(point, source),
            _ => false,
        }
    }

    pub(crate) fn is_change_capture_sample(&self) -> bool {
        false
    }

    pub(crate) fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::TimescaleJobState(_)
            | Self::TimescaleJobRun(_)
            | Self::TimescaleContinuousAggregate(_)
            | Self::CurrentRequestWork(_)
            | Self::MaintenanceProgress(_) => false,
            Self::ReadableSecondaryRecovery(point) => postgres_recovery_fits_source(point, source),
            Self::PostgresTransactionMetadata(point) => transaction_metadata_fits_source(point, source),
            _ => true,
        }
    }

    pub(crate) fn fits_readable_secondary_recovery_request(
        &self,
        request: &ActivityRequestFocus,
        source: &CollectionDescription,
    ) -> bool {
        match self {
            Self::ReadableSecondaryRecovery(point) => {
                point.focus.as_ref() == request && postgres_recovery_fits_source(point, source)
            }
            _ => false,
        }
    }

    pub(crate) fn matches_readable_secondary_recovery_answer(&self, answer: &ReadableSecondaryRecoveryAnswer) -> bool {
        match self {
            Self::ReadableSecondaryRecovery(point) => postgres_recovery_matches_answer(point, answer),
            _ => false,
        }
    }

    pub(crate) fn withdraw_for_sharing(&mut self) -> crate::redact::FactShareDisposition {
        crate::redact::postgres::withdraw_for_sharing(self)
    }

    pub(crate) fn redact_for_sharing(
        &mut self,
        obs_source: &mut crate::SourceId,
        _sources: &mut [crate::SourceOutcome],
    ) -> crate::redact::FactShareDisposition {
        crate::redact::postgres::redact_for_sharing(self, obs_source)
    }

    pub(crate) fn is_withheld_replication_fact(&self) -> bool {
        false
    }

    pub(crate) fn redact_replication_for_sharing(&mut self) -> crate::Result<()> {
        Err(CollectionStop::InvalidPage.error())
    }

    pub(super) fn current_request_statement(&self) -> Option<&crate::telemetry::DefinitionPayload> {
        if let Self::CurrentRequestWork(point) = self { Some(&point.statement) } else { None }
    }

    pub(crate) fn fits_current_request_work_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::CurrentRequestWork(point) => postgres_copy_fits_source(point, source),
            _ => false,
        }
    }

    pub(crate) fn matches_current_request_work_snapshot(
        &self,
        profile: CurrentRequestWorkProfile,
        context: &NativeReadContext,
        result: &FocusedRequestResult,
    ) -> bool {
        match self {
            Self::CurrentRequestWork(point) => {
                profile == CurrentRequestWorkProfile::PostgresCopy
                    && postgres_copy_matches_result(point, context, result)
            }
            _ => false,
        }
    }

    pub(crate) fn is_maintenance_progress_sample(&self) -> bool {
        matches!(self, Self::MaintenanceProgress(_))
    }

    pub(crate) fn fits_maintenance_progress_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::MaintenanceProgress(point) => {
                maintenance_fits_source(source, |context, result| postgres_maintenance_matches(point, context, result))
            }
            _ => false,
        }
    }

    pub(crate) fn matches_maintenance_progress_snapshot(
        &self,
        context: &NativeReadContext,
        result: &FocusedRequestResult,
    ) -> bool {
        match self {
            Self::MaintenanceProgress(point) => postgres_maintenance_matches(point, context, result),
            _ => false,
        }
    }

    pub(crate) fn redact_maintenance_statement(&mut self, redact_fn: fn(&mut NativeIdentity)) {
        if let Self::MaintenanceProgress(point) = self
            && let Some(statement) = &mut point.statement
        {
            redact_fn(statement);
        }
    }

    pub(crate) fn tuning_key(&self) -> String {
        String::new()
    }

    pub(crate) fn tuning_attribution_is_complete(&self) -> bool {
        false
    }

    pub(crate) fn is_valid_tuning_fact(&self) -> bool {
        false
    }

    pub fn focused_blocking_with_maintenance_progress(
        snapshot: ActivitySnapshotDescription,
        result: impl Into<Box<ActivityBlockingFocusResult>>,
        progress: Option<Box<PostgresMaintenanceProgressObservation>>,
    ) -> SourceObservation {
        focused_blocking_with_maintenance_progress(snapshot, result, progress)
    }

    pub fn blocking_maintenance_progress(
        observation: &SourceObservation,
    ) -> Option<&PostgresMaintenanceProgressObservation> {
        blocking_maintenance_progress(observation)
    }

    pub(crate) fn redact_tuning(&mut self, _grammar: &crate::dialect::GrammarProfile) {}
}

pub(super) fn native_failures_from_observations(
    source: String,
    observed_from: String,
    observed_until: String,
    resource: Option<SharedResourceIdentity>,
    observations: &[Observation],
) -> crate::Result<PostgresFact> {
    let invalid = || CollectionStop::InvalidPage.error();
    let mut rows = observations
        .iter()
        .map(|obs| match &obs.body {
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::PostgresLog(row))) => Ok(row.as_ref().clone()),
            _ => Err(invalid()),
        })
        .collect::<crate::Result<Vec<_>>>()?;
    rows.sort_by_key(|row| row.position);
    let snapshot = PostgresLogFailuresSnapshot { source, observed_from, observed_until, resource, observations: rows };
    snapshot.is_valid().then(|| PostgresFact::LogFailures(Box::new(snapshot))).ok_or_else(invalid)
}

fn set_singleton(
    snapshot: &mut Snapshot,
    source: &str,
    scope: MeasurementScope,
    matches_variant: impl Fn(&PostgresFact) -> bool,
    fact: Option<PostgresFact>,
) {
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Postgres(f)) if matches_variant(f)));
    if let Some(fact) = fact {
        snapshot.observations.push(Observation::new(
            source,
            scope,
            ObservationBody::Engine(EngineFact::Postgres(fact)),
        ));
    }
}

pub(crate) fn recorded_settings_read(read: PostgresSettingsRead) -> Observation {
    Observation::database(
        source_id::SETTINGS,
        ObservationBody::Engine(PostgresFact::SettingsRead(Box::new(read)).into()),
    )
}

pub fn settings_read(snapshot: &Snapshot) -> Option<&PostgresSettingsRead> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::SettingsRead(v))) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn settings_read_mut(snapshot: &mut Snapshot) -> Option<&mut PostgresSettingsRead> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::SettingsRead(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_settings_read(snapshot: &mut Snapshot, value: Option<Box<PostgresSettingsRead>>) {
    set_singleton(
        snapshot,
        source_id::SETTINGS,
        MeasurementScope::Database,
        |f| matches!(f, PostgresFact::SettingsRead(_)),
        value.map(PostgresFact::SettingsRead),
    );
}

pub fn multixacts(snapshot: &Snapshot) -> impl Iterator<Item = &FreezeAge> {
    snapshot.observations.iter().filter_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(age))) => Some(age),
        _ => None,
    })
}

pub fn push_multixact(snapshot: &mut Snapshot, age: FreezeAge) {
    snapshot.observations.push(Observation::database(
        source_id::MULTIXACTS,
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(age))),
    ));
}

pub fn set_multixacts(snapshot: &mut Snapshot, ages: Vec<FreezeAge>) {
    snapshot.observations.retain(|obs| {
        !matches!(&obs.body, ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(_))))
    });
    for age in ages {
        push_multixact(snapshot, age);
    }
}

pub fn timescale_jobs(snapshot: &Snapshot) -> Option<(&TimescaleJobsSnapshot, bool)> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobs { snapshot, read_complete })) => {
            Some((snapshot.as_ref(), *read_complete))
        }
        _ => None,
    })
}

pub fn set_timescale_jobs(snapshot: &mut Snapshot, value: Option<(Box<TimescaleJobsSnapshot>, bool)>) {
    set_singleton(
        snapshot,
        TIMESCALE_JOBS_SOURCE,
        MeasurementScope::Database,
        |f| matches!(f, PostgresFact::TimescaleJobs { .. }),
        value.map(|(snapshot, read_complete)| PostgresFact::TimescaleJobs { snapshot, read_complete }),
    );
}

pub fn take_timescale_jobs(snapshot: &mut Snapshot) -> Option<(Box<TimescaleJobsSnapshot>, bool)> {
    let idx = snapshot.observations.iter().position(|obs| {
        matches!(&obs.body, ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobs { .. })))
    })?;
    match snapshot.observations.remove(idx).body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::TimescaleJobs { snapshot, read_complete })) => {
            Some((snapshot, read_complete))
        }
        _ => None,
    }
}

pub fn log_failures(snapshot: &Snapshot) -> Option<&PostgresLogFailuresSnapshot> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::LogFailures(v))) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn log_failures_mut(snapshot: &mut Snapshot) -> Option<&mut PostgresLogFailuresSnapshot> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::LogFailures(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_log_failures(snapshot: &mut Snapshot, value: Option<PostgresLogFailuresSnapshot>) {
    let source = value.as_ref().map_or(source_id::NATIVE_FAILURES, |v| v.source.as_str()).to_owned();
    set_singleton(
        snapshot,
        &source,
        MeasurementScope::Server,
        |f| matches!(f, PostgresFact::LogFailures(_)),
        value.map(|v| PostgresFact::LogFailures(Box::new(v))),
    );
}

pub fn maintenance_progress_read(snapshot: &Snapshot) -> Option<&MaintenanceProgressSnapshot> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MaintenanceProgressRead(v))) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn maintenance_progress_read_mut(snapshot: &mut Snapshot) -> Option<&mut MaintenanceProgressSnapshot> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MaintenanceProgressRead(v))) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_maintenance_progress_read(snapshot: &mut Snapshot, value: Option<MaintenanceProgressSnapshot>) {
    let source = value.as_ref().map_or("maintenance_progress", |v| v.source.as_str()).to_owned();
    set_singleton(
        snapshot,
        &source,
        MeasurementScope::Database,
        |f| matches!(f, PostgresFact::MaintenanceProgressRead(_)),
        value.map(|v| PostgresFact::MaintenanceProgressRead(Box::new(v))),
    );
}

pub fn focused_blocking_with_maintenance_progress(
    snapshot: ActivitySnapshotDescription,
    result: impl Into<Box<ActivityBlockingFocusResult>>,
    progress: Option<Box<PostgresMaintenanceProgressObservation>>,
) -> SourceObservation {
    SourceObservation::focused_blocking(
        snapshot,
        result,
        progress.map(|point| EngineFact::Postgres(PostgresFact::BlockingMaintenanceProgress(point))),
    )
}

pub fn blocking_maintenance_progress(
    observation: &SourceObservation,
) -> Option<&PostgresMaintenanceProgressObservation> {
    observation.maintenance_progress_in_blocking()
}

impl SourceObservation {
    pub(crate) fn maintenance_progress_in_blocking(&self) -> Option<&PostgresMaintenanceProgressObservation> {
        match self {
            SourceObservation::Activity {
                header: Some(ActivityCaptureHeader::FocusedBlocking { .. }),
                scope: Some(EngineFact::Postgres(PostgresFact::BlockingMaintenanceProgress(point))),
                ..
            } => Some(point),
            _ => None,
        }
    }
}

pub(super) fn snapshot_question_scope(question: crate::telemetry::SourceReadQuestion) -> Option<super::EngineFact> {
    match question {
        SourceReadQuestion::Postgres(q) => Some(PostgresFact::SourceQuestion(q).into()),
        SourceReadQuestion::ReadableSecondaryRecovery => Some(PostgresFact::ReadableSecondaryRecoveryScope.into()),
        _ => None,
    }
}

mod report_projection;
