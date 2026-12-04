//! Pure interpretation of authenticated native recovery context. Long-running reads and aggregate deltas are not causes.
use culprit_core::telemetry::*;
use culprit_model::{Result, locate_error};

pub fn explain(
    answer: &ReadableSecondaryRecoveryAnswer,
    observation: Option<&culprit_core::Observation>,
) -> Result<ReadableSecondaryRecoveryReport> {
    if !answer.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let mut report = ReadableSecondaryRecoveryReport {
        source_state: answer.source_state,
        summary: culprit_core::t!("view.secondary_recovery.unavailable"),
        investigation: culprit_core::t!("view.secondary_recovery.action_unknown"),
        verify: culprit_core::t!("view.secondary_recovery.verify"),
        readers: vec![],
        conflict_changes: vec![],
        limitations: vec![
            culprit_core::t!("view.secondary_recovery.limit.cause"),
            culprit_core::t!("view.secondary_recovery.limit.sql"),
            culprit_core::t!("view.secondary_recovery.limit.endpoints"),
        ],
    };
    if answer.source_state == culprit_core::SourceState::Partial {
        report.limitations.push(culprit_core::t!("view.secondary_recovery.limit.partial"));
    }
    let Some(observation) = observation else { return Ok(report) };
    if !observation.is_valid() || !answer.matches_observation(observation) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let request_end = if let Some(result) =
        crate::views::postgres::readable_secondary_recovery::try_apply(answer, &observation.body, &mut report)
    {
        result?
    } else if let Some(result) =
        crate::views::mssql::readable_secondary_recovery::try_apply(answer, &observation.body, &mut report)
    {
        result?
    } else {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    };
    if request_end != BlockingRequestState::SameStatement {
        report.limitations.push(culprit_core::t!("view.secondary_recovery.limit.request"));
    }
    if report.readers.is_empty() {
        report.limitations.push(culprit_core::t!("view.secondary_recovery.limit.owner"));
    }
    Ok(report)
}

pub(super) fn answer_reasons(answer: &ReadableSecondaryRecoveryAnswer) -> Vec<String> {
    vec![
        culprit_core::t!("view.secondary_recovery.question"),
        if answer.observation.is_some() {
            culprit_core::t!("view.secondary_recovery.retained")
        } else {
            culprit_core::t!("view.secondary_recovery.unavailable")
        },
        culprit_core::t!("view.secondary_recovery.limit.cause"),
    ]
}
