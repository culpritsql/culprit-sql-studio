//! A retained recovery row binds a native endpoint pair to one authenticated request.
use super::{
    ActivityObservation, ActivityRequestFocus, CollectionDescription, Deserialize, ReadableSecondaryRecoveryAnswer,
    Result, Serialize, SnapshotCaptureHeader, SnapshotDataset, SourceObservation, SourceReadFocus, SourceReadQuestion,
    StateSnapshotDescription, TS, TelemetryRecord, focused_request_original_scope_matches,
};
use crate::facts::{EngineFact, MssqlFact, PostgresFact};
use culprit_model::{
    coverage::StateSourceCoverage, error_detail::CollectionStop, i18n::ReportText, identity::FocusedRequestMembership,
    native_counters::NativeCounterSet, replication::NativeReplicationSample, time::SourceContinuity,
};
use culprit_postgres_knowledge::secondary_recovery::{self as postgres, RecoveryConflictChange};
use culprit_protocol::{
    NativeReadContext, SourcePartition,
    secondary_recovery::{RecoveryFocus, RecoveryReaderEvidence, RecoveryRequest, RecoveryWindow},
};

pub type PostgresRecoveryEndpoint = postgres::PostgresRecoveryEndpoint<NativeCounterSet, NativeReplicationSample>;
pub type PostgresReadableSecondaryRecoveryPoint =
    postgres::PostgresReadableSecondaryRecoveryPoint<ActivityRequestFocus, NativeCounterSet, NativeReplicationSample>;
pub type MssqlReadableSecondaryRecoveryPoint =
    culprit_mssql::replication::recovery::MssqlReadableSecondaryRecoveryPoint<ActivityRequestFocus>;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct ReadableSecondaryRecoveryReport {
    pub source_state: culprit_model::coverage::SourceState,
    pub summary: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
    pub readers: Vec<RecoveryReaderEvidence>,
    pub conflict_changes: Vec<RecoveryConflictChange>,
    pub limitations: Vec<ReportText>,
}

impl RecoveryFocus for ActivityRequestFocus {
    fn original_recovery_request(&self, context: &NativeReadContext) -> Option<RecoveryRequest<'_>> {
        focused_request_original_scope_matches(self, context).then_some(RecoveryRequest {
            parent: &self.parent,
            key: &self.original.key,
            statement: &self.statement_identity,
            observed_at: &self.original_observed_at,
            database_writable: self.database_writable,
        })
    }
}

impl From<PostgresReadableSecondaryRecoveryPoint> for EngineFact {
    fn from(point: PostgresReadableSecondaryRecoveryPoint) -> Self {
        PostgresFact::ReadableSecondaryRecovery(Box::new(point)).into()
    }
}

impl From<MssqlReadableSecondaryRecoveryPoint> for EngineFact {
    fn from(point: MssqlReadableSecondaryRecoveryPoint) -> Self {
        MssqlFact::ReadableSecondaryRecovery(Box::new(point)).into()
    }
}

impl EngineFact {
    fn recovery_window(&self) -> Option<RecoveryWindow<'_, ActivityRequestFocus>> {
        match self {
            Self::Postgres(PostgresFact::ReadableSecondaryRecovery(point)) => point.verified_window(),
            Self::Mssql(MssqlFact::ReadableSecondaryRecovery(point)) => point.verified_window(),
            _ => None,
        }
    }

    pub fn recovery_reader(
        &self,
        source: &CollectionDescription,
    ) -> Option<(FocusedRequestMembership, &ActivityObservation)> {
        let window = self.recovery_window()?;
        source.matches_recovery(&window).then_some((window.membership(), &window.focus().original))
    }

    pub(crate) fn fits_readable_secondary_recovery_request(
        &self,
        request: &ActivityRequestFocus,
        source: &CollectionDescription,
    ) -> bool {
        self.recovery_window().is_some_and(|window| window.focus() == request && source.matches_recovery(&window))
    }

    pub(crate) fn matches_readable_secondary_recovery_answer(&self, answer: &ReadableSecondaryRecoveryAnswer) -> bool {
        self.recovery_window().is_some_and(|window| answer.matches_window(&window))
    }
}

impl CollectionDescription {
    pub fn matches_recovery(&self, window: &RecoveryWindow<'_, ActivityRequestFocus>) -> bool {
        let context = window.context();
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(header)),
            scope: Some(_),
        } = &self.observation
        else {
            return false;
        };
        self.observation.source_read_question() == Some(SourceReadQuestion::ReadableSecondaryRecovery)
            && header.execution.as_ref() == context
            && snapshot.dataset == SnapshotDataset::ReadableSecondaryRecovery
            && snapshot.records == 1
            && super::same_time(&snapshot.observed_from, &context.observed_from)
            && super::same_time(&snapshot.observed_until, &context.observed_until)
            && self.partition == SourcePartition::Target
            && self.target == context.target
            && self.source == culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE
    }
}

pub fn recovery_source_read(
    point: impl Into<EngineFact>,
    focus: &SourceReadFocus,
) -> Result<(CollectionDescription, TelemetryRecord)> {
    let fact = point.into();
    let window = fact.recovery_window().ok_or_else(|| CollectionStop::InvalidPage.error())?;
    if focus.readable_secondary_request() != Some(window.focus()) {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    let context = window.context();
    let source = culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE.to_owned();
    // Selected endpoints are not an exhaustive process population or an absence/recovery verdict.
    let coverage = StateSourceCoverage::observed(source.clone(), 1, false);
    let description = CollectionDescription {
        target: context.target.clone(),
        partition: SourcePartition::Target,
        source: source.clone(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::source_read(
            StateSnapshotDescription {
                dataset: SnapshotDataset::ReadableSecondaryRecovery,
                observed_from: context.observed_from.clone(),
                observed_until: context.observed_until.clone(),
                records: 1,
                sources: vec![coverage],
            },
            SourceReadQuestion::ReadableSecondaryRecovery,
            focus.key()?,
            Box::new(context.clone()),
        ),
    };
    if !description.matches_recovery(&window) {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    let record = TelemetryRecord::Operational(crate::Observation::engine_sample(source, window.key()?, fact));
    Ok((description, record))
}

pub(in crate::telemetry) fn supports_readable_secondary_recovery(engine: culprit_model::EngineId) -> bool {
    SourceReadQuestion::ReadableSecondaryRecovery.snapshot_scope(engine).is_some()
}
