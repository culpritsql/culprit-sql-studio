//! Bind the native recovery point to the host's original activity and authenticated source.
use super::{
    ActivityRequestFocus, CollectionDescription, NativeActivityIdentity, NativeReadContext, ObservationBounds,
    RecoveryReaderEvidence, RecoveryReaderRole, Result, SourceReadFocus, TelemetryRecord, dedup_readers,
    into_recovery_source_read, recovery_envelope_bounds, recovery_fits_source, recovery_point_key,
};
use crate::telemetry::{
    CounterNature, CounterUnit, MeasurementValue, NativeCounterSet, NativeReplicationSample,
    ReadableSecondaryRecoveryAnswer,
};
use culprit_model::NativeIdentity;

use culprit_postgres_knowledge::secondary_recovery::{
    self as native, RecoveryFocus, RecoveryPointScope, RecoveryReplay, ReplayFacts,
};
pub use culprit_postgres_knowledge::secondary_recovery::{
    MAX_RECOVERY_PROCESSES, MAX_RECOVERY_RELATION_EDGES, PostgresRecoveryConflictKind, PostgresRecoveryProcess,
    PostgresRecoveryRelationEdge,
};

pub type PostgresRecoveryEndpoint = native::PostgresRecoveryEndpoint<NativeCounterSet, NativeReplicationSample>;
pub type PostgresReadableSecondaryRecoveryPoint =
    native::PostgresReadableSecondaryRecoveryPoint<ActivityRequestFocus, NativeCounterSet, NativeReplicationSample>;

impl RecoveryReplay for NativeReplicationSample {
    fn facts(&self) -> Option<ReplayFacts<'_>> {
        self.is_valid().then_some(ReplayFacts {
            identity: &self.measurements.identity,
            properties: &self.measurements.properties,
            scope: self.measurements.scope,
        })
    }
}

impl RecoveryFocus for ActivityRequestFocus {
    fn checked_recovery_bounds(
        &self,
        context: &NativeReadContext,
        scope: RecoveryPointScope<'_>,
    ) -> Option<(ObservationBounds, bool)> {
        recovery_envelope_bounds(
            context,
            self,
            scope.observed_at,
            scope.checked_until,
            scope.binding,
            scope.membership,
            scope.request_end,
        )
    }
    fn session(&self) -> &NativeActivityIdentity {
        &self.original.key.session
    }
}

pub(crate) fn postgres_recovery_readers(point: &PostgresReadableSecondaryRecoveryPoint) -> Vec<RecoveryReaderEvidence> {
    dedup_readers(
        point
            .native_blocking_readers()
            .into_iter()
            .map(|reader| RecoveryReaderEvidence {
                session: reader.session,
                observed_from: reader.observed_from,
                observed_until: reader.observed_until,
                role: RecoveryReaderRole::GrantedRelationHolder,
            })
            .collect(),
    )
}

pub(crate) fn postgres_recovery_matches_answer(
    point: &PostgresReadableSecondaryRecoveryPoint,
    answer: &ReadableSecondaryRecoveryAnswer,
) -> bool {
    answer.matches_point_fields(point.is_valid(), &point.context, &point.focus, postgres_recovery_key(point))
}

pub fn postgres_recovery_key(point: &PostgresReadableSecondaryRecoveryPoint) -> Result<String> {
    recovery_point_key(point.is_valid(), &point.context, &point.focus, &point.observed_at)
}

pub fn postgres_recovery_fits_source(
    point: &PostgresReadableSecondaryRecoveryPoint,
    source: &CollectionDescription,
) -> bool {
    recovery_fits_source(point.is_valid(), &point.context, source)
}

pub fn postgres_recovery_source_read(
    point: PostgresReadableSecondaryRecoveryPoint,
    focus: &SourceReadFocus,
) -> Result<(CollectionDescription, TelemetryRecord)> {
    let valid = point.is_valid();
    let context = point.context.clone();
    let point_focus = point.focus.clone();
    let key = postgres_recovery_key(&point);
    into_recovery_source_read(
        valid,
        &context,
        &point_focus,
        focus,
        key,
        crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::ReadableSecondaryRecovery(Box::new(point))),
    )
}

pub(crate) fn redact_postgres_recovery(
    point: &mut PostgresReadableSecondaryRecoveryPoint,
    grammar: &crate::dialect::GrammarProfile,
) {
    point.focus.original.redact_for_grammar(grammar);
}
