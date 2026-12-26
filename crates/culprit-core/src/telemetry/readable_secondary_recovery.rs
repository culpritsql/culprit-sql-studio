//! A retained recovery row binds a native endpoint pair to one authenticated request.
use super::{
    ActivityRequestFocus, CollectionDescription, ReadableSecondaryRecoveryAnswer, Result, SourceObservation,
    SourceReadFocus, SourceReadQuestion, TelemetryRecord,
};
use crate::{
    NativeRecoveryConflict,
    facts::{EngineFact, ask},
};
use culprit_model::{
    coverage::{StateSourceCoverage, UnreadCount},
    error_detail::CollectionStop,
    native_counters::NativeCounterSet,
    replication::NativeReplicationSample,
};
use culprit_postgres_knowledge::secondary_recovery as postgres;
use culprit_protocol::secondary_recovery::{RecoveryWindow, SecondaryRecoveryPoint};

pub type PostgresRecoveryEndpoint = postgres::PostgresRecoveryEndpoint<NativeCounterSet, NativeReplicationSample>;
pub type PostgresReadableSecondaryRecoveryPoint =
    SecondaryRecoveryPoint<ActivityRequestFocus, PostgresRecoveryEndpoint>;
pub type MssqlReadableSecondaryRecoveryPoint =
    SecondaryRecoveryPoint<ActivityRequestFocus, culprit_mssql::replication::recovery::MssqlRecoveryEndpoint>;

pub type ReadableSecondaryRecoveryReport =
    culprit_protocol::secondary_recovery::ReadableSecondaryRecoveryReport<NativeRecoveryConflict>;

impl EngineFact {
    fn recovery_window(&self) -> Option<RecoveryWindow<'_, ActivityRequestFocus>> {
        ask!(recovery, self, |fact| fact.recovery_window(), None)
    }

    pub fn recovery_reader(&self, source: &CollectionDescription) -> Option<RecoveryWindow<'_, ActivityRequestFocus>> {
        let window = self.recovery_window()?;
        source.matches_recovery(&window).then_some(window)
    }

    pub(crate) fn fits_readable_secondary_recovery_request(
        &self,
        request: &ActivityRequestFocus,
        source: &CollectionDescription,
    ) -> bool {
        self.recovery_window().is_some_and(|window| window.focus() == request && source.matches_recovery(&window))
    }

    pub(crate) fn matches_readable_secondary_recovery_answer(&self, answer: &ReadableSecondaryRecoveryAnswer) -> bool {
        self.recovery_window()
            .is_some_and(|window| answer.matches_window(&window, supports_readable_secondary_recovery))
    }
}

impl CollectionDescription {
    pub fn matches_recovery(&self, window: &RecoveryWindow<'_, ActivityRequestFocus>) -> bool {
        SourceObservation::bound_read_point(self, SourceReadQuestion::ReadableSecondaryRecovery)
            .is_some_and(|(execution, _)| self.target == execution.target && execution == window.context())
    }
}

pub fn recovery_source_read(
    point: impl Into<EngineFact>,
    focus: &SourceReadFocus,
    unread_counts: Vec<UnreadCount>,
) -> Result<(CollectionDescription, TelemetryRecord)> {
    let fact = point.into();
    let window = fact.recovery_window().ok_or_else(|| CollectionStop::InvalidPage.error())?;
    if focus.readable_secondary_request() != Some(window.focus()) {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    let context = window.context();
    let source = culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE.to_owned();
    // Selected endpoints are not an exhaustive process population or an absence/recovery verdict.
    let coverage = StateSourceCoverage::observed(source.clone(), 1, false).with_unread_counts(unread_counts);
    let description =
        focus.snapshot_description(SourceReadQuestion::ReadableSecondaryRecovery, context.clone(), coverage)?;
    if !description.matches_recovery(&window) {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    let record = TelemetryRecord::Operational(crate::Observation::engine_sample(source, window.key()?, fact));
    Ok((description, record))
}

pub(in crate::telemetry) fn supports_readable_secondary_recovery(engine: culprit_model::EngineId) -> bool {
    SourceReadQuestion::ReadableSecondaryRecovery.snapshot_scope(engine).is_some()
}

#[cfg(test)]
mod tests;
