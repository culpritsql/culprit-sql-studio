//! PostgreSQL and TimescaleDB native facts (`PostgresFact`).

use crate::facts::NativeSlot;
use crate::facts::required::RequiredAnswers;
use crate::facts::singleton::{is_maintenance, snapshot_field};
use crate::redact::SourceLabels;
use crate::telemetry::NativeDataset;
use crate::telemetry::publication::PreparedNative;
use culprit_model::MeasurementScope;
use culprit_model::Result;
use culprit_model::{DatabaseIdentity, GrammarProfile, SensitiveKind, StampLookup};
use culprit_postgres_knowledge::settings::cohort::PostgresSettingsRead;
use culprit_postgres_knowledge::{
    maintenance_progress::PostgresMaintenanceProgressObservation, retention::RetentionObservation,
};
use culprit_protocol::{DefinitionFields, ObservedSourceId, redact::FactShareDisposition};
use std::mem::discriminant;

use culprit_postgres_knowledge::native_failures::log::{PostgresLogFailureObservation, PostgresLogFailuresSnapshot};

use culprit_postgres_portable::capture::PostgresDataset;

use culprit_model::{native_counters::NativeCounterSet, replication::NativeReplicationSample};
use culprit_protocol::ActivitySnapshotDescription;

use crate::facts::EngineFact;
use crate::telemetry::*;
use crate::{Observation, ObservationBody, SnapshotDraft as Snapshot};
use culprit_postgres_knowledge::maintenance::FreezeAge;
use culprit_postgres_knowledge::request_work::copy::PostgresCopyWorkObservation;
use culprit_postgres_knowledge::retention::cleanup::{CleanupRow, holder_database};

/// Compose the owner's native tags with the host's checked activity and receipt carriers.
pub type PostgresFact = culprit_postgres_knowledge::facts::PostgresFact<
    Observation,
    FocusedRequestResult,
    ActivityObservation,
    ActivityRequestFocus,
    NativeCounterSet,
    NativeReplicationSample,
>;

impl From<PostgresFact> for EngineFact {
    fn from(fact: PostgresFact) -> Self {
        Self::Postgres(fact)
    }
}

impl EngineFact {
    pub fn as_multixact(&self) -> Option<&FreezeAge> {
        let Self::Postgres(fact) = self else { return None };
        fact.as_multixact()
    }
}

impl Observation {
    pub(crate) fn retention_row(&self) -> Option<CleanupRow<'_>> {
        let ObservationBody::Engine(EngineFact::Postgres(fact)) = &self.body else { return None };
        let source = &self.source;
        let key = &self.key;
        match fact {
            PostgresFact::RetentionCoverage(coverage) => Some(CleanupRow::Coverage { source, key, coverage }),
            PostgresFact::Retention(holder) => Some(CleanupRow::Holder { source, key, holder }),
            _ => None,
        }
    }
}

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

impl RequiredAnswers for PostgresFact {
    fn snapshot_slot(&self) -> Option<(NativeSlot, (&str, MeasurementScope))> {
        Some((NativeSlot::Postgres(discriminant(self)), self.singleton_envelope()?))
    }

    fn redact_sample(&mut self, grammar: &GrammarProfile) {
        self.redact_sample(
            |actor| actor.redact_for_grammar(grammar),
            |request| request.original.redact_for_grammar(grammar),
        );
    }

    fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        self.record_definitions(fields);
    }

    fn prepare_publication(&self, row: &mut PreparedNative) -> Result<()> {
        crate::telemetry::publication::prepare_postgres_publication(self, row)
    }

    fn withdraw_for_sharing(&mut self, _: &StampLookup<'_>) -> FactShareDisposition {
        self.withdraw_for_sharing()
    }

    fn redact_for_sharing(
        &mut self,
        _: &GrammarProfile,
        _: &DatabaseIdentity,
        source: &mut ObservedSourceId,
        labels: &mut SourceLabels<'_, '_>,
        lookup: &StampLookup<'_>,
    ) -> FactShareDisposition {
        self.redact_for_sharing(source, lookup, |raw| labels.name(raw))
    }

    fn visit_sensitive(&self, visit: &mut dyn FnMut(SensitiveKind, &str)) {
        self.visit_sensitive(visit);
    }
}

/// Connects the owner's facts to host captures, receipts, and public report envelopes.
pub(super) trait PostgresRecords {
    fn accepts_scoped_operational_row(
        &self,
        _source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        row: &Observation,
    ) -> culprit_model::error::Result<Option<bool>>;
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion>;
    fn cleanup_observation(&self) -> Option<crate::facts::CleanupObservation<'_>>;
    fn fits_restricted_source_read(&self, source: &CollectionDescription, dataset: SnapshotDataset) -> bool;
    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool;
    fn is_valid_focused_blocking_scope(
        &self,
        snapshot: &ActivitySnapshotDescription,
        result: &ActivityBlockingFocusResult,
    ) -> bool;
    fn matches_selection_scope(&self, source: &CollectionDescription, snapshot: &StateSnapshotDescription) -> bool;
    fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)>;
    fn scope_database_writable(&self) -> Option<bool>;
    fn scope_partition_is_consistent(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> bool;
    fn snapshot_collection(&self, snapshot: &StateSnapshotDescription) -> TelemetryCollection;
    fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription) -> bool;
    fn project_unowned_failures(&mut self, disclosure: culprit_model::AdviceDisclosure) -> bool;
}

impl PostgresRecords for PostgresFact {
    fn accepts_scoped_operational_row(
        &self,
        _source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
        row: &Observation,
    ) -> culprit_model::error::Result<Option<bool>> {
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

    fn fits_restricted_source_read(&self, source: &CollectionDescription, dataset: SnapshotDataset) -> bool {
        match (dataset, self) {
            (SnapshotDataset::ReadableSecondaryRecovery, PostgresFact::ReadableSecondaryRecovery(point)) => {
                point.verified_window().is_some_and(|window| source.matches_recovery(&window))
            }
            (
                SnapshotDataset::Native(NativeDataset::Postgres(PostgresDataset::TransactionMetadata)),
                PostgresFact::PostgresTransactionMetadata(point),
            ) => transaction_metadata_fits_source(point, source),
            _ => false,
        }
    }

    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool {
        matches!(self, PostgresFact::Retention(_) | PostgresFact::RetentionCoverage(_))
            && source
                .observation
                .snapshot_dataset()
                .is_some_and(|dataset| holder_database(&source.target, &source.partition, &dataset).is_some())
    }

    fn is_valid_focused_blocking_scope(
        &self,
        snapshot: &ActivitySnapshotDescription,
        result: &ActivityBlockingFocusResult,
    ) -> bool {
        match self {
            PostgresFact::BlockingMaintenanceProgress(point) => {
                result.focus.statement_identity.as_ref().is_some_and(|statement| {
                    point.matches_focused_blocking_waiter(
                        &snapshot.at,
                        &snapshot.observed_until,
                        result.binding,
                        result.membership,
                        result.request_end,
                        &result.focus.target.engine(),
                        &result.focus.original.key,
                        statement,
                        SessionNativeContext::client_database_oid(&result.focus.original),
                    )
                })
            }
            _ => false,
        }
    }

    fn matches_selection_scope(&self, source: &CollectionDescription, snapshot: &StateSnapshotDescription) -> bool {
        matches!(self, PostgresFact::TimescaleJobsScope { metadata }
            if snapshot.dataset == SnapshotDataset::Jobs && timescale_metadata_matches_source(metadata, source, snapshot))
    }

    fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)> {
        match self {
            PostgresFact::TimescaleJobs { snapshot, read_complete } => Some((snapshot.as_ref(), *read_complete)),
            _ => None,
        }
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

    fn project_unowned_failures(&mut self, disclosure: culprit_model::AdviceDisclosure) -> bool {
        let PostgresFact::LogFailures(input) = self else {
            return false;
        };
        if input.resource.is_some() {
            return false;
        }
        if !disclosure.allows_original() {
            input.redact_for_sharing();
        }
        true
    }
}

impl From<PostgresSettingsRead> for Observation {
    fn from(read: PostgresSettingsRead) -> Self {
        Observation::database(
            culprit_model::coverage::sources::SETTINGS,
            ObservationBody::Engine(PostgresFact::SettingsRead(Box::new(read)).into()),
        )
    }
}

snapshot_field!(Postgres, PostgresFact::SettingsRead(PostgresSettingsRead) => settings_read,
    edit #[cfg(test)] settings_read_mut,
    set #[cfg(test)] set_settings_read(Box<PostgresSettingsRead>)
);

pub fn multixacts(snapshot: &Snapshot) -> impl Iterator<Item = &FreezeAge> {
    snapshot.observations.iter().filter_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(age))) => Some(age),
        _ => None,
    })
}

#[cfg(test)]
pub fn push_multixact(snapshot: &mut Snapshot, age: FreezeAge) {
    snapshot.observations.push(Observation::database(
        crate::source_id::MULTIXACTS,
        ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(age))),
    ));
}

#[cfg(test)]
pub fn set_multixacts(snapshot: &mut Snapshot, ages: Vec<FreezeAge>) {
    snapshot.observations.retain(|obs| {
        !matches!(&obs.body, ObservationBody::Engine(EngineFact::Postgres(PostgresFact::MultixactFreezeAge(_))))
    });
    for age in ages {
        push_multixact(snapshot, age);
    }
}

pub fn timescale_jobs(snapshot: &Snapshot) -> Option<(&TimescaleJobsSnapshot, bool)> {
    match snapshot.jobs_fact().ok()?? {
        EngineFact::Postgres(PostgresFact::TimescaleJobs { snapshot, read_complete }) => {
            Some((snapshot.as_ref(), *read_complete))
        }
        _ => None,
    }
}

#[cfg(test)]
pub fn set_timescale_jobs(
    snapshot: &mut Snapshot,
    value: Option<(Box<TimescaleJobsSnapshot>, bool)>,
) -> culprit_model::Result<()> {
    snapshot.replace_singleton(
        EngineFact::is_jobs_fact,
        value.map(|(snapshot, read_complete)| PostgresFact::TimescaleJobs { snapshot, read_complete }),
    )
}

snapshot_field!(Postgres, PostgresFact::LogFailures(PostgresLogFailuresSnapshot) => log_failures,
    via EngineFact::is_native_failures_fact
);

snapshot_field!(Postgres, PostgresFact::MaintenanceProgressRead(MaintenanceProgressSnapshot) => maintenance_progress_read,
    via is_maintenance,
    set #[cfg(test)] set_maintenance_progress_read(MaintenanceProgressSnapshot)
);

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

impl CollectionDescription {
    pub fn maintenance_progress_in_blocking(&self) -> Option<&PostgresMaintenanceProgressObservation> {
        match &self.observation {
            SourceObservation::Activity {
                header: Some(ActivityCaptureHeader::FocusedBlocking { .. }),
                scope: Some(EngineFact::Postgres(PostgresFact::BlockingMaintenanceProgress(point))),
                ..
            } => Some(point),
            _ => None,
        }
    }
}

impl From<culprit_postgres_portable::capture::PostgresQuestion> for EngineFact {
    fn from(question: culprit_postgres_portable::capture::PostgresQuestion) -> Self {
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
) -> culprit_model::error::Result<culprit_portable_roster::BuiltinPlan> {
    if plan.engine_id() != &culprit_postgres_portable::ID {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    let (portable, _) = plan.into_parts();
    culprit_portable_roster::BuiltinPlan::new(portable)
}

mod progress;
pub use progress::project_postgres_progress;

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
) -> culprit_model::error::Result<crate::telemetry::ReplicationSnapshot> {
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
) -> culprit_model::error::Result<crate::telemetry::TimescaleJobsSnapshot> {
    use culprit_model::serialization::{JsonSizeError, json_size};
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

pub fn bind_sessions(
    owner: culprit_model::Engine,
    read: culprit_postgres_knowledge::backend_activity::LiveSessions,
) -> crate::LiveState {
    let waits = read.wait_stats();
    let locks = read.locks.into_iter().map(bind_backend_lock).collect::<Vec<_>>();
    let blocking = crate::blocking::analyze_in(owner.spec(), &read.sessions, &locks, &read.unresolved_owners);
    crate::LiveState {
        idle_in_transaction: Vec::new(),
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

impl From<crate::telemetry::PostgresReadableSecondaryRecoveryPoint> for EngineFact {
    fn from(point: crate::telemetry::PostgresReadableSecondaryRecoveryPoint) -> Self {
        PostgresFact::ReadableSecondaryRecovery(Box::new(point)).into()
    }
}

pub use culprit_postgres_knowledge::native_failures::structured_logs::{
    DecodedOfflineLogBatch, PostgresLogFailureObservation as OfflinePostgresLogObservation, PostgresLogFormat,
    decode_offline_batch as decode_offline_postgres_logs,
};

/// Build and validate an unowned PostgreSQL offline log-failures fact without exposing `EngineFact` variant assembly.
pub fn unowned_log_failures_fact(
    observations: Vec<PostgresLogFailureObservation>,
    source: String,
    observed_from: String,
    observed_until: String,
) -> Option<EngineFact> {
    let fact =
        EngineFact::Postgres(PostgresFact::LogFailures(Box::new(culprit_model::native_failures::NativeFailureBatch {
            source,
            observed_from,
            observed_until,
            resource: None,
            observations,
        })));
    fact.is_valid_native_failures_read().then_some(fact)
}

/// Decode one file-feed page of PostgreSQL structured logs into operational telemetry records (`Issue 5`).
pub fn decode_postgres_log_feed_page(
    format: PostgresLogFormat,
    bytes: &[u8],
    eof: bool,
    limits: culprit_model::plan::NativeLogLimits,
    epoch_rfc3339: &str,
    row_source: &str,
) -> culprit_model::error::Result<(Vec<TelemetryRecord>, usize)> {
    let (observations, consumed) = culprit_postgres_knowledge::native_failures::structured_logs::decode_feed_page(
        format,
        bytes,
        eof,
        limits,
        epoch_rfc3339,
    )?;
    let mut records = Vec::with_capacity(observations.len());
    for row in observations {
        let key = row.key()?;
        records.push(TelemetryRecord::Operational(Observation::sample(
            row_source,
            key,
            ObservationBody::Engine(EngineFact::Postgres(PostgresFact::PostgresLog(Box::new(row)))),
        )));
    }
    Ok((records, consumed))
}
