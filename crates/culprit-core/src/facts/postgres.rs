//! PostgreSQL and TimescaleDB native facts (`PostgresFact`).

use crate::facts::required::RequiredAnswers;
use crate::facts::singleton::{is_maintenance, snapshot_field};
use crate::redact::SourceLabels;
use crate::telemetry::publication::PreparedNative;
use culprit_model::MeasurementScope;
use culprit_model::Result;
use culprit_model::{DatabaseIdentity, GrammarProfile, NativeIdentity, redact::HiddenValues};
use culprit_postgres_knowledge::settings::cohort::PostgresSettingsRead;
use culprit_postgres_knowledge::{
    maintenance_progress::PostgresMaintenanceProgressObservation, retention::RetentionObservation,
};
use culprit_protocol::{DefinitionFields, ObservedSourceId, redact::FactShareDisposition};

use culprit_postgres_knowledge::native_failures::log::{PostgresLogFailureObservation, PostgresLogFailuresSnapshot};

use culprit_postgres_portable::capture::PostgresLogFormat;

use culprit_model::{native_counters::NativeCounterSet, replication::NativeReplicationSample};
use culprit_protocol::ActivitySnapshotDescription;

use crate::facts::EngineFact;
use crate::telemetry::*;
use crate::{Observation, ObservationBody, SnapshotDraft as Snapshot};
use culprit_postgres_knowledge::maintenance::FreezeAge;
use culprit_postgres_knowledge::request_work::copy::PostgresCopyWorkObservation;
use culprit_postgres_knowledge::retention::cleanup::{CleanupRow, RetentionRow};

/// Compose the owner's native tags with the host's checked activity and receipt carriers.
pub type PostgresFact = culprit_postgres_knowledge::facts::PostgresFact<
    Observation,
    FocusedRequestResult,
    ActivityObservation,
    ActivityRequestFocus,
    NativeCounterSet,
    NativeReplicationSample,
>;

impl EngineFact {
    pub fn as_multixact(&self) -> Option<&FreezeAge> {
        let Self::Postgres(fact) = self else { return None };
        fact.as_multixact()
    }
}

impl RetentionRow for Observation {
    fn retention_row(&self) -> Option<CleanupRow<'_>> {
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
    fn snapshot_slot(&self) -> Option<(Option<&'static str>, (&str, MeasurementScope))> {
        Some((None, self.singleton_envelope()?))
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

    fn withdraw_for_sharing(&mut self, _: &mut HiddenValues) -> FactShareDisposition {
        self.snapshot_disposition()
    }

    fn redact_for_sharing(
        &mut self,
        _: &GrammarProfile,
        _: &DatabaseIdentity,
        source: &mut ObservedSourceId,
        _: &mut SourceLabels,
    ) -> FactShareDisposition {
        self.redact_for_sharing(source)
    }

    fn redact_maintenance_statement(&mut self, redact: &dyn Fn(&mut NativeIdentity)) {
        self.redact_maintenance_statement(redact);
    }
}

/// Connects the owner's facts to host captures, receipts, and public report envelopes.
pub(super) trait PostgresRecords {
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion>;
    fn cleanup_observation(&self) -> Option<crate::facts::CleanupObservation<'_>>;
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
        culprit_postgres_knowledge::scan_sources::MULTIXACTS.name,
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

impl From<crate::telemetry::PostgresReadableSecondaryRecoveryPoint> for EngineFact {
    fn from(point: crate::telemetry::PostgresReadableSecondaryRecoveryPoint) -> Self {
        PostgresFact::ReadableSecondaryRecovery(Box::new(point)).into()
    }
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
