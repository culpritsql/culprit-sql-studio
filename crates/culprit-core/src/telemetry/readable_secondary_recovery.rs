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
    coverage::{StateSourceCoverage, WhyPartial},
    error_detail::CollectionStop,
};
use culprit_protocol::{NativeReadContext, secondary_recovery::RecoveryWindow};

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

#[cfg_attr(
    not(engine_answers = "every"),
    expect(unreachable_code, unused_variables, reason = "EngineFact is uninhabited in a host without native engines.")
)]
pub fn recovery_source_read(
    point: impl Into<EngineFact>,
    focus: &SourceReadFocus,
    with_gaps: impl FnOnce(StateSourceCoverage) -> StateSourceCoverage,
) -> Result<(CollectionDescription, TelemetryRecord)> {
    let fact = point.into();
    let window = fact.recovery_window().ok_or_else(|| CollectionStop::InvalidPage.error())?;
    if focus.readable_secondary_request() != Some(window.focus()) {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    let context = window.context();
    let source = culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE.to_owned();
    // Selected endpoints are not an exhaustive process population or an absence/recovery verdict.
    let coverage = with_gaps(StateSourceCoverage::partial(source.clone(), 1, WhyPartial::OnlyAsked));
    let description =
        focus.snapshot_description(SourceReadQuestion::ReadableSecondaryRecovery, context.clone(), coverage)?;
    if !description.matches_recovery(&window) {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    let record = TelemetryRecord::Operational(crate::Observation::engine_sample(source, window.key()?, fact));
    Ok((description, record))
}

/// The database takes no writes, and it's no secondary. The answer says that there is no replay, and has no row. It can
/// still be a copy that gets restores.
pub fn no_recovery_to_read(
    context: NativeReadContext,
    focus: &SourceReadFocus,
    gets_restores: Option<bool>,
) -> Result<CollectionDescription> {
    let source = culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE.to_owned();
    let coverage = StateSourceCoverage::not_applicable(source).with_restores(gets_restores);
    focus.snapshot_description(SourceReadQuestion::ReadableSecondaryRecovery, context, coverage)
}

pub(in crate::telemetry) fn supports_readable_secondary_recovery(engine: culprit_model::EngineId) -> bool {
    SourceReadQuestion::ReadableSecondaryRecovery.snapshot_scope(engine).is_some()
}

#[cfg(test)]
mod tests;
