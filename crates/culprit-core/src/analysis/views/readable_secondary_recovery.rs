//! The capture binds the native observation to the exact previously recorded recovery answer.
use crate::telemetry::{ReadableSecondaryRecoveryAnswer, ReadableSecondaryRecoveryReport};
use culprit_checks::views::secondary_recovery;
use culprit_model::{Result, error_detail::CollectionStop, locate_error};

pub fn explain(
    answer: &ReadableSecondaryRecoveryAnswer,
    observation: Option<&crate::Observation>,
) -> Result<ReadableSecondaryRecoveryReport> {
    if !crate::telemetry::source_read::recovery_answer_is_valid(answer) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let mut report = secondary_recovery::baseline(answer.source_state, answer.gets_restores);
    let Some(observation) = observation else { return Ok(report) };
    if !observation.is_valid()
        || !crate::telemetry::source_read::recovery_answer_matches_observation(answer, observation)
    {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let fact = observation.body.engine_fact().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    let request_end = fact.secondary_recovery_context(&mut report)?;
    secondary_recovery::qualify(&mut report, request_end);
    Ok(report)
}
