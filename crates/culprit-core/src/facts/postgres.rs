//! PostgreSQL and TimescaleDB native facts (`PostgresFact`).

use crate::facts::EngineFact;
use crate::operations::FreezeAge;
use crate::telemetry::*;
use crate::{MeasurementScope, Observation, ObservationBody, SnapshotDraft as Snapshot, source_id};
use culprit_postgres_knowledge::request_work::copy::PostgresCopyWorkObservation;

/// Compose the owner's native tags with the host's checked activity and receipt carriers.
pub type PostgresFact = culprit_postgres_knowledge::facts::PostgresFact<
    SettingObservation,
    Observation,
    FocusedRequestResult,
    ActivityObservation,
    ActivityRequestFocus,
    NativeCounterSet,
    NativeReplicationSample,
>;

impl From<PostgresMaintenanceProgressObservation> for EngineFact {
    fn from(point: PostgresMaintenanceProgressObservation) -> Self {
        PostgresFact::MaintenanceProgress(Box::new(point)).into()
    }
}

impl From<PostgresCopyWorkObservation> for EngineFact {
    fn from(point: PostgresCopyWorkObservation) -> Self {
        PostgresFact::CurrentRequestWork(Box::new(point)).into()
    }
}

impl From<RetentionObservation> for EngineFact {
    fn from(row: RetentionObservation) -> Self {
        PostgresFact::Retention(Box::new(row)).into()
    }
}

/// Connects the owner's facts to host captures, receipts, and public report envelopes.
pub(super) trait PostgresRecords {
    fn project_observation(&self, source: &SourceObservation) -> crate::Result<serde_json::Value>;
    fn prepare_publication(&self, row: &mut serde_json::Value) -> crate::Result<()>;
    fn failure_context(&self) -> Option<(u32, DefinitionPayload, Option<ActivityClient>)>;

    fn accepts_scoped_operational_row(
        &self,
        _source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        row: &Observation,
    ) -> crate::Result<Option<bool>>;
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion>;
    fn cleanup_observation(&self) -> Option<crate::facts::CleanupObservation<'_>>;
    fn current_request_statement(&self) -> Option<&crate::telemetry::DefinitionPayload>;
    fn definition_fields<'a>(&'a self, prefix: &str) -> Vec<DefinitionReference<'a>>;
    fn fits_current_request_work_source(&self, source: &CollectionDescription) -> bool;
    fn fits_maintenance_progress_source(&self, source: &CollectionDescription) -> bool;
    fn fits_readable_secondary_recovery_request(
        &self,
        request: &ActivityRequestFocus,
        source: &CollectionDescription,
    ) -> bool;
    fn fits_restricted_source_read(
        &self,
        source: &CollectionDescription,
        dataset: SnapshotDataset,
        _execution: &NativeReadContext,
    ) -> bool;
    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool;
    fn is_valid_focused_blocking_scope(
        &self,
        snapshot: &ActivitySnapshotDescription,
        result: &ActivityBlockingFocusResult,
    ) -> bool;
    fn jobs_context(&self) -> Option<&NativeReadContext>;
    fn jobs_from_source(
        &self,
        source: &CollectionDescription,
        observations: Vec<Observation>,
        read_complete: bool,
    ) -> crate::Result<PostgresFact>;
    fn maintenance_point(&self) -> Option<&PostgresMaintenanceProgressObservation>;
    fn maintenance_progress_entry(&self) -> culprit_model::Result<crate::MaintenanceProgressEntry>;
    fn matches_current_request_work_snapshot(
        &self,
        profile: CurrentRequestWorkProfile,
        context: &NativeReadContext,
        result: &FocusedRequestResult,
    ) -> bool;
    fn matches_maintenance_progress_snapshot(&self, context: &NativeReadContext, result: &FocusedRequestResult)
    -> bool;
    fn matches_readable_secondary_recovery_answer(&self, answer: &ReadableSecondaryRecoveryAnswer) -> bool;
    fn matches_sample_key(&self, key: &str) -> bool;
    fn matches_selection_scope(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        request: &CollectionRequest,
    ) -> bool;
    fn native_failure_descriptor(&self)
    -> Option<crate::analysis::views::native_failures::NativeFailureDescriptor<'_>>;
    fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)>;
    fn recovery_reader<'a>(
        &'a self,
        source: &CollectionDescription,
    ) -> Option<(FocusedRequestMembership, &'a ActivityObservation)>;
    fn redact_for_sharing(
        &mut self,
        obs_source: &mut crate::SourceId,
        _sources: &mut [crate::SourceOutcome],
        lookup: &culprit_model::StampLookup<'_>,
    ) -> crate::redact::FactShareDisposition;
    fn redact_maintenance_statement(&mut self, redact_fn: &dyn Fn(&mut NativeIdentity));
    fn maintenance_statement(&self) -> Option<&NativeIdentity>;
    fn visit_sensitive(&self, visit: &mut dyn FnMut(culprit_model::SensitiveKind, &str));
    fn redact_sample(&mut self, grammar: &crate::dialect::GrammarProfile);
    fn request_work_entry(&self) -> culprit_model::Result<crate::CurrentRequestWorkEntry>;
    fn scope_database_writable(&self) -> Option<bool>;
    fn scope_partition_is_consistent(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> bool;
    fn secondary_recovery_context(
        &self,
        answer: &ReadableSecondaryRecoveryAnswer,
        report: &mut ReadableSecondaryRecoveryReport,
    ) -> culprit_model::Result<BlockingRequestState>;
    fn singleton_envelope(&self) -> Option<(&str, MeasurementScope)>;
    fn snapshot_collection(&self, snapshot: &StateSnapshotDescription) -> TelemetryCollection;
    fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription) -> bool;
    fn withdraw_for_sharing(&mut self) -> crate::redact::FactShareDisposition;
}

impl PostgresRecords for PostgresFact {
    fn project_observation(&self, source: &SourceObservation) -> crate::Result<serde_json::Value> {
        crate::telemetry::publication::project_postgres_observation(self, source)
    }

    fn prepare_publication(&self, row: &mut serde_json::Value) -> crate::Result<()> {
        crate::telemetry::publication::prepare_postgres_publication(self, row)
    }

    fn failure_context(&self) -> Option<(u32, DefinitionPayload, Option<ActivityClient>)> {
        match self {
            PostgresFact::PostgresLog(row) => Some((row.position, row.statement.clone(), None)),
            _ => None,
        }
    }

    fn accepts_scoped_operational_row(
        &self,
        _source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        row: &Observation,
    ) -> crate::Result<Option<bool>> {
        match self {
            PostgresFact::TimescaleJobsScope { metadata } => {
                Ok(Some(timescale_metadata_accepts(metadata, snapshot, row)))
            }
            _ => Ok(None),
        }
    }

    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion> {
        match self {
            PostgresFact::SourceQuestion(question) => Some(SourceReadQuestion::Postgres(*question)),
            PostgresFact::ReadableSecondaryRecoveryScope => Some(SourceReadQuestion::ReadableSecondaryRecovery),
            _ => None,
        }
    }

    fn cleanup_observation(&self) -> Option<crate::facts::CleanupObservation<'_>> {
        use crate::facts::CleanupObservation;
        match self {
            PostgresFact::Retention(row) => Some(CleanupObservation::Holder(row)),
            PostgresFact::RetentionCoverage(row) => Some(CleanupObservation::Coverage(row)),
            _ => None,
        }
    }

    fn current_request_statement(&self) -> Option<&crate::telemetry::DefinitionPayload> {
        if let PostgresFact::CurrentRequestWork(point) = self { Some(&point.statement) } else { None }
    }

    fn definition_fields<'a>(&'a self, prefix: &str) -> Vec<DefinitionReference<'a>> {
        match self {
            PostgresFact::PostgresTransactionMetadata(value) => value
                .caches
                .iter()
                .enumerate()
                .map(|(index, cache)| DefinitionReference {
                    kind: DefinitionContentKind::Sql,
                    pointer: format!("{prefix}/caches/{index}/actor/statement").into(),
                    payload: &cache.actor.statement,
                })
                .collect(),
            PostgresFact::PostgresLog(value) => vec![DefinitionReference {
                kind: DefinitionContentKind::Sql,
                pointer: format!("{prefix}/statement").into(),
                payload: &value.statement,
            }],
            PostgresFact::ReadableSecondaryRecovery(value) => vec![DefinitionReference {
                kind: DefinitionContentKind::Sql,
                pointer: format!("{prefix}/focus/original/statement").into(),
                payload: &value.focus.original.statement,
            }],
            PostgresFact::CurrentRequestWork(value) => vec![DefinitionReference {
                kind: DefinitionContentKind::Sql,
                pointer: format!("{prefix}/statement").into(),
                payload: &value.statement,
            }],
            _ => Vec::new(),
        }
    }

    fn fits_current_request_work_source(&self, source: &CollectionDescription) -> bool {
        match self {
            PostgresFact::CurrentRequestWork(point) => postgres_copy_fits_source(point, source),
            _ => false,
        }
    }

    fn fits_maintenance_progress_source(&self, source: &CollectionDescription) -> bool {
        match self {
            PostgresFact::MaintenanceProgress(point) => {
                maintenance_fits_source(source, |context, result| postgres_maintenance_matches(point, context, result))
            }
            _ => false,
        }
    }

    fn fits_readable_secondary_recovery_request(
        &self,
        request: &ActivityRequestFocus,
        source: &CollectionDescription,
    ) -> bool {
        match self {
            PostgresFact::ReadableSecondaryRecovery(point) => {
                point.focus.as_ref() == request && postgres_recovery_fits_source(point, source)
            }
            _ => false,
        }
    }

    fn fits_restricted_source_read(
        &self,
        source: &CollectionDescription,
        dataset: SnapshotDataset,
        _execution: &NativeReadContext,
    ) -> bool {
        match (dataset, self) {
            (SnapshotDataset::ReadableSecondaryRecovery, PostgresFact::ReadableSecondaryRecovery(point)) => {
                postgres_recovery_fits_source(point, source)
            }
            (
                SnapshotDataset::Postgres(PostgresDataset::TransactionMetadata),
                PostgresFact::PostgresTransactionMetadata(point),
            ) => transaction_metadata_fits_source(point, source),
            _ => false,
        }
    }

    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool {
        match self {
            PostgresFact::TimescaleJobState(_)
            | PostgresFact::TimescaleJobRun(_)
            | PostgresFact::TimescaleContinuousAggregate(_)
            | PostgresFact::CurrentRequestWork(_)
            | PostgresFact::MaintenanceProgress(_) => false,
            PostgresFact::ReadableSecondaryRecovery(point) => postgres_recovery_fits_source(point, source),
            PostgresFact::PostgresTransactionMetadata(point) => transaction_metadata_fits_source(point, source),
            _ => true,
        }
    }

    fn is_valid_focused_blocking_scope(
        &self,
        snapshot: &ActivitySnapshotDescription,
        result: &ActivityBlockingFocusResult,
    ) -> bool {
        match self {
            PostgresFact::BlockingMaintenanceProgress(point) => {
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

    fn jobs_context(&self) -> Option<&NativeReadContext> {
        match self {
            PostgresFact::TimescaleJobs { snapshot, .. } => Some(&snapshot.context),
            _ => None,
        }
    }

    fn jobs_from_source(
        &self,
        source: &CollectionDescription,
        observations: Vec<Observation>,
        read_complete: bool,
    ) -> crate::Result<PostgresFact> {
        match self {
            PostgresFact::TimescaleJobsScope { .. } => {
                let snapshot = timescale_jobs_from_source(source, observations)?;
                if !snapshot.is_valid_read(read_complete) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Ok(PostgresFact::TimescaleJobs { snapshot: Box::new(snapshot), read_complete })
            }
            _ => Err(CollectionStop::InvalidPage.error()),
        }
    }

    fn maintenance_point(&self) -> Option<&PostgresMaintenanceProgressObservation> {
        match self {
            PostgresFact::MaintenanceProgress(row) => Some(row),
            _ => None,
        }
    }

    fn maintenance_progress_entry(&self) -> culprit_model::Result<crate::MaintenanceProgressEntry> {
        use culprit_model::{Error, locate_error, t};
        let row = self
            .maintenance_point()
            .ok_or_else(|| locate_error!(Error::invalid(t!("view.maintenance_progress.invalid"))))?;
        crate::analysis::maintenance_progress::entry_from_postgres(row)
    }

    fn matches_current_request_work_snapshot(
        &self,
        profile: CurrentRequestWorkProfile,
        context: &NativeReadContext,
        result: &FocusedRequestResult,
    ) -> bool {
        match self {
            PostgresFact::CurrentRequestWork(point) => {
                profile == CurrentRequestWorkProfile::PostgresCopy
                    && postgres_copy_matches_result(point, context, result)
            }
            _ => false,
        }
    }

    fn matches_maintenance_progress_snapshot(
        &self,
        context: &NativeReadContext,
        result: &FocusedRequestResult,
    ) -> bool {
        match self {
            PostgresFact::MaintenanceProgress(point) => postgres_maintenance_matches(point, context, result),
            _ => false,
        }
    }

    fn matches_readable_secondary_recovery_answer(&self, answer: &ReadableSecondaryRecoveryAnswer) -> bool {
        match self {
            PostgresFact::ReadableSecondaryRecovery(point) => postgres_recovery_matches_answer(point, answer),
            _ => false,
        }
    }

    fn matches_sample_key(&self, key: &str) -> bool {
        let expected = match self {
            PostgresFact::PostgresTransactionMetadata(obs) => obs.key(),
            PostgresFact::PostgresLog(obs) => obs.key(),
            PostgresFact::TimescaleJobState(point) => point.key(),
            PostgresFact::TimescaleJobRun(point) => point.key(),
            PostgresFact::TimescaleContinuousAggregate(point) => point.key(),
            PostgresFact::Retention(retainer) => retainer.key(),
            PostgresFact::RetentionCoverage(coverage) => coverage.key(),
            PostgresFact::ReadableSecondaryRecovery(point) => postgres_recovery_key(point),
            PostgresFact::CurrentRequestWork(point) => point.key(),
            PostgresFact::MaintenanceProgress(point) => point.key(),
            _ => return false,
        };
        expected.is_ok_and(|expected| expected == key)
    }

    fn matches_selection_scope(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        request: &CollectionRequest,
    ) -> bool {
        match (self, &request.selection) {
            (
                PostgresFact::TimescaleJobsScope { metadata },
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

    fn native_failure_descriptor(
        &self,
    ) -> Option<crate::analysis::views::native_failures::NativeFailureDescriptor<'_>> {
        use crate::analysis::views::native_failures::{NativeFailureDescriptor, explanation_entry};
        let PostgresFact::LogFailures(evidence) = self else { return None };
        Some(NativeFailureDescriptor {
            source: &evidence.source,
            has_resource: evidence.resource.is_some(),
            is_valid: evidence.is_valid(),
            engine_limitations: culprit_postgres_knowledge::native_failures::limitations(
                !evidence.observations.is_empty(),
                evidence.observations.iter().any(|row| row.timestamp_utc.is_none()),
            ),
            entries: evidence
                .observations
                .iter()
                .map(|row| {
                    let (title, explanation, investigation) = culprit_postgres_knowledge::native_failures::explanation(
                        row.kind(),
                        row.deadlock.as_ref().map(|graph| graph.pattern),
                    );
                    explanation_entry(row.position, title, explanation, investigation)
                })
                .collect(),
        })
    }

    fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)> {
        match self {
            PostgresFact::TimescaleJobs { snapshot, read_complete } => Some((snapshot.as_ref(), *read_complete)),
            _ => None,
        }
    }

    fn recovery_reader<'a>(
        &'a self,
        source: &CollectionDescription,
    ) -> Option<(FocusedRequestMembership, &'a ActivityObservation)> {
        match self {
            PostgresFact::ReadableSecondaryRecovery(point) if postgres_recovery_fits_source(point, source) => {
                Some((point.membership, &point.focus.original))
            }
            _ => None,
        }
    }

    fn redact_for_sharing(
        &mut self,
        obs_source: &mut crate::SourceId,
        _sources: &mut [crate::SourceOutcome],
        lookup: &culprit_model::StampLookup<'_>,
    ) -> crate::redact::FactShareDisposition {
        crate::redact::postgres::redact_for_sharing(self, obs_source, lookup)
    }

    fn redact_maintenance_statement(&mut self, redact_fn: &dyn Fn(&mut NativeIdentity)) {
        if let PostgresFact::MaintenanceProgress(point) = self
            && let Some(statement) = &mut point.statement
        {
            redact_fn(statement);
        }
    }

    fn maintenance_statement(&self) -> Option<&NativeIdentity> {
        match self {
            PostgresFact::MaintenanceProgress(point) => point.statement.as_ref(),
            _ => None,
        }
    }

    fn visit_sensitive(&self, visit: &mut dyn FnMut(culprit_model::SensitiveKind, &str)) {
        match self {
            PostgresFact::TimescaleJobs { snapshot, .. } => {
                crate::redact::postgres::jobs::visit_timescale_jobs(snapshot, visit);
            }
            PostgresFact::LogFailures(evidence) => {
                if let Some(resource) = &evidence.resource {
                    crate::redact::visit::visit_resource_identity(resource, visit);
                }
            }
            _ => {}
        }
    }

    fn redact_sample(&mut self, grammar: &crate::dialect::GrammarProfile) {
        match self {
            PostgresFact::PostgresLog(obs) => obs.redact(),
            PostgresFact::PostgresTransactionMetadata(obs) => redact_transaction_metadata(obs, grammar),
            PostgresFact::ReadableSecondaryRecovery(point) => redact_postgres_recovery(point, grammar),
            PostgresFact::CurrentRequestWork(obs) => obs.redact(),
            _ => {}
        }
    }

    fn request_work_entry(&self) -> culprit_model::Result<crate::CurrentRequestWorkEntry> {
        use crate::analysis::current_request_work::build_entry;
        use culprit_model::{Error, locate_error, t};
        use culprit_postgres_knowledge::request_work as copy;
        let PostgresFact::CurrentRequestWork(row) = self else {
            return Err(locate_error!(Error::invalid(t!("view.current_request_work.invalid"))));
        };
        Ok(build_entry(
            row.key()?,
            row.observed_at.clone(),
            row.actor.clone(),
            row.database.clone(),
            row.scope,
            row.statement_identity.clone(),
            row.statement.clone(),
            None,
            copy::details(&row.progress),
        ))
    }

    fn scope_database_writable(&self) -> Option<bool> {
        match self {
            PostgresFact::TimescaleJobsScope { metadata } => metadata.database_writable,
            _ => None,
        }
    }

    fn scope_partition_is_consistent(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> bool {
        match self {
            PostgresFact::TimescaleJobsScope { metadata } => {
                timescale_metadata_matches_source(metadata, source, snapshot)
            }
            _ => false,
        }
    }

    fn secondary_recovery_context(
        &self,
        answer: &ReadableSecondaryRecoveryAnswer,
        report: &mut ReadableSecondaryRecoveryReport,
    ) -> culprit_model::Result<BlockingRequestState> {
        use culprit_model::locate_error;
        let PostgresFact::ReadableSecondaryRecovery(point) = self else {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        };

        if !postgres_recovery_matches_answer(point, answer) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        report.readers = postgres_recovery_readers(point);
        report.conflict_changes = point.conflict_changes()?;
        if point.before.is_some() && point.after.is_some() {
            use culprit_postgres_knowledge::secondary_recovery as view;
            report.summary = view::summary();
            report.investigation = view::investigation();
            report.limitations.extend(view::limitations(&report.conflict_changes));
        }

        Ok(point.request_end)
    }

    fn singleton_envelope(&self) -> Option<(&str, MeasurementScope)> {
        match self {
            PostgresFact::SettingsRead(_) => Some((source_id::SETTINGS, MeasurementScope::Database)),
            PostgresFact::TimescaleJobs { .. } => Some((TIMESCALE_JOBS_SOURCE, MeasurementScope::Database)),
            PostgresFact::LogFailures(v) => Some((v.source.as_str(), MeasurementScope::Server)),
            PostgresFact::MaintenanceProgressRead(v) => Some((v.source.as_str(), MeasurementScope::Database)),
            _ => None,
        }
    }

    fn snapshot_collection(&self, snapshot: &StateSnapshotDescription) -> TelemetryCollection {
        match self {
            PostgresFact::TimescaleJobsScope { .. } => TelemetryCollection::Snapshot(SnapshotDataset::Jobs),
            _ => TelemetryCollection::Snapshot(snapshot.dataset),
        }
    }

    fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription) -> bool {
        match self {
            PostgresFact::TimescaleJobsScope { metadata } => timescale_metadata_matches_snapshot(metadata, snapshot),
            _ => false,
        }
    }

    fn withdraw_for_sharing(&mut self) -> crate::redact::FactShareDisposition {
        crate::redact::postgres::withdraw_for_sharing(self)
    }
}

#[cfg(any(test, feature = "test-support"))]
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

impl From<PostgresSettingsRead> for Observation {
    fn from(read: PostgresSettingsRead) -> Self {
        Observation::database(
            source_id::SETTINGS,
            ObservationBody::Engine(PostgresFact::SettingsRead(Box::new(read)).into()),
        )
    }
}

pub fn settings_read(snapshot: &Snapshot) -> Option<&PostgresSettingsRead> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::SettingsRead(v))) => Some(v.as_ref()),
        _ => None,
    })
}

#[cfg(any(test, feature = "test-support"))]
pub fn settings_read_mut(snapshot: &mut Snapshot) -> Option<&mut PostgresSettingsRead> {
    snapshot.observations.iter_mut().find_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::SettingsRead(v))) => Some(v.as_mut()),
        _ => None,
    })
}

#[cfg(any(test, feature = "test-support"))]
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

#[cfg(any(test, feature = "test-support"))]
pub fn push_multixact(snapshot: &mut Snapshot, age: FreezeAge) {
    snapshot.observations.push(Observation::database(
        source_id::MULTIXACTS,
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(age))),
    ));
}

#[cfg(any(test, feature = "test-support"))]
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

#[cfg(any(test, feature = "test-support"))]
pub fn set_timescale_jobs(snapshot: &mut Snapshot, value: Option<(Box<TimescaleJobsSnapshot>, bool)>) {
    set_singleton(
        snapshot,
        TIMESCALE_JOBS_SOURCE,
        MeasurementScope::Database,
        |f| matches!(f, PostgresFact::TimescaleJobs { .. }),
        value.map(|(snapshot, read_complete)| PostgresFact::TimescaleJobs { snapshot, read_complete }),
    );
}

pub fn log_failures(snapshot: &Snapshot) -> Option<&PostgresLogFailuresSnapshot> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::LogFailures(v))) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn maintenance_progress_read(snapshot: &Snapshot) -> Option<&MaintenanceProgressSnapshot> {
    snapshot.observations.iter().find_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MaintenanceProgressRead(v))) => Some(v.as_ref()),
        _ => None,
    })
}

#[cfg(any(test, feature = "test-support"))]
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

impl From<crate::telemetry::PostgresQuestion> for EngineFact {
    fn from(question: crate::telemetry::PostgresQuestion) -> Self {
        PostgresFact::SourceQuestion(question).into()
    }
}

impl EngineFact {
    pub(super) fn postgres_secondary_recovery_scope() -> Self {
        PostgresFact::ReadableSecondaryRecoveryScope.into()
    }
}

impl EngineFact {
    pub(super) fn postgres_failure_point(&self) -> Option<&PostgresLogFailureObservation> {
        let Self::Postgres(PostgresFact::PostgresLog(row)) = self else { return None };
        Some(row.as_ref())
    }
}

impl From<PostgresLogFailuresSnapshot> for EngineFact {
    fn from(snapshot: PostgresLogFailuresSnapshot) -> Self {
        PostgresFact::LogFailures(Box::new(snapshot)).into()
    }
}

/// Attach a plan finalized by its native owner to the host report.
pub fn bind_plan(
    plan: culprit_model::plan::PlanWire<culprit_postgres_portable::plan::OwnerFacts>,
) -> crate::Result<crate::Plan> {
    if plan.engine_id() != &culprit_postgres_portable::ID {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    let (portable, _) = plan.into_parts();
    crate::Plan::new(portable)
}

mod progress;
pub use progress::project_postgres_progress;

/// Attach the native settings originals to their completed or unqualified read.
pub fn bind_settings_read(
    read: culprit_postgres_knowledge::settings::cohort::PostgresSettingsRead<
        culprit_postgres_knowledge::family::settings::SettingRow,
    >,
) -> crate::Result<crate::telemetry::PostgresSettingsRead> {
    let observations = read
        .observations
        .into_iter()
        .map(|row| crate::telemetry::SettingObservation::from_family_setting(row, None))
        .collect::<crate::Result<_>>()?;
    Ok(crate::telemetry::PostgresSettingsRead {
        settings_context: read.settings_context,
        observations,
        population_complete: read.population_complete,
        acquisition: read.acquisition,
    })
}

pub fn bind_replication_point(
    point: culprit_postgres_knowledge::replication::ReplicationPoint,
) -> crate::telemetry::ReplicationObservation {
    crate::telemetry::ReplicationObservation {
        source: point.source,
        fact: crate::telemetry::ReplicationFact::Native(Box::new(point.sample)),
    }
}
pub fn bind_replication_read(
    read: culprit_postgres_knowledge::replication::ReplicationRead,
) -> crate::Result<crate::telemetry::ReplicationSnapshot> {
    let snapshot = crate::telemetry::ReplicationSnapshot {
        context: read.context.into(),
        sources: read.sources,
        observations: read.observations.into_iter().map(bind_replication_point).collect(),
    };
    snapshot.is_valid().then_some(snapshot).ok_or_else(|| culprit_protocol::CollectionStop::InvalidPage.error())
}

pub fn bind_catalog_change(change: culprit_postgres_knowledge::scan::CatalogChange) -> crate::ChangeEvent {
    crate::ChangeEvent::from_catalog_change(change.into_event())
}

pub fn bind_database_outcomes(
    read: culprit_postgres_knowledge::connection_outcomes::DatabaseOutcomes,
) -> crate::ConnectionOutcomeSnapshot {
    crate::ConnectionOutcomeSnapshot {
        target: read.target,
        context: read.context,
        sources: vec![read.source],
        observations: read.observation.into_iter().collect(),
    }
}

pub fn bind_timescale_job_read(
    read: culprit_postgres_knowledge::timescale::jobs::acquisition::JobRead,
    byte_limit: usize,
) -> crate::Result<crate::telemetry::TimescaleJobsSnapshot> {
    use culprit_model::plan::{JsonSizeError, json_size};
    use culprit_postgres_knowledge::timescale::jobs::{
        acquisition::JobValue,
        evidence::{TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE},
    };
    let observations = read
        .observations
        .into_iter()
        .map(|row| {
            let (key, value) = row.into_parts();
            let (source, fact) = match value {
                JobValue::State(point) => (TIMESCALE_JOBS_SOURCE, super::PostgresFact::TimescaleJobState(point)),
                JobValue::Run(point) => (TIMESCALE_JOB_RUNS_SOURCE, super::PostgresFact::TimescaleJobRun(point)),
                JobValue::Aggregate(point) => {
                    (TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, super::PostgresFact::TimescaleContinuousAggregate(point))
                }
            };
            crate::Observation::engine_sample(source, key, fact.into())
        })
        .collect();
    let snapshot = crate::telemetry::TimescaleJobsSnapshot {
        observations,
        context: read.context,
        metadata: read.metadata,
        sources: read.sources,
    };
    if !snapshot.is_valid() {
        return Err(culprit_protocol::CollectionStop::InvalidPage.error());
    }
    json_size(&snapshot, byte_limit).map_err(|error| match error {
        JsonSizeError::LimitExceeded => culprit_protocol::CollectionStop::ByteLimit.error(),
        JsonSizeError::Serialization => culprit_protocol::CollectionStop::InvalidPage.error(),
    })?;
    Ok(snapshot)
}

pub fn bind_backend_lock(
    lock: culprit_protocol::activity::LockWait<culprit_postgres_knowledge::relation_locks::PostgresLockPoint>,
) -> crate::LockWait {
    lock.map_native(|point| crate::blocking::NativeLockEvidence::Postgres(Box::new(point)))
}

pub fn bind_backend_cache(
    cache: culprit_postgres_knowledge::transaction_metadata::PostgresSubtransactionCache<
        culprit_postgres_knowledge::backend_activity::BackendPoint,
    >,
) -> crate::telemetry::PostgresSubtransactionCache {
    crate::telemetry::PostgresSubtransactionCache {
        actor: crate::telemetry::family_activity::bind_locked_point(cache.actor),
        backend_id: cache.backend_id,
        transaction_started_at: cache.transaction_started_at,
        cached_subxids: cache.cached_subxids,
        overflowed: cache.overflowed,
    }
}

pub fn bind_sessions(
    owner: culprit_model::ResolvedEngine,
    read: culprit_postgres_knowledge::backend_activity::LiveSessions,
) -> crate::LiveState {
    let waits = read
        .active_waits()
        .into_iter()
        .map(|wait| crate::WaitStat {
            mechanism: None,
            category: wait.category,
            wait_type: wait.wait_type,
            wait_ms: None,
            tasks: Some(wait.tasks),
        })
        .collect();
    let locks = read.locks.into_iter().map(bind_backend_lock).collect::<Vec<_>>();
    let blocking = crate::blocking::analyze_in(owner.spec(), &read.sessions, &locks, &read.unqualified_owners);
    crate::LiveState {
        taken_at: read.taken_at,
        sessions: read.sessions,
        waits,
        blocking,
        session_actions: read.session_actions,
        session_action_route: None,
        session_actions_note: None,
        notes: vec![],
        session_census: None,
        activity_census: None,
    }
}

impl super::MaintenanceLimitations for PostgresFact {
    fn collect_limitations<'a>(facts: impl IntoIterator<Item = &'a Self>, limitations: &mut Vec<String>)
    where
        Self: 'a,
    {
        Self::collect_maintenance_limitations(facts, limitations);
    }
}
