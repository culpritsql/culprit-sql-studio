//! Pure interpretation of authenticated native recovery context. Long-running reads and aggregate deltas are not causes.

use crate::telemetry::*;
use culprit_model::i18n::ReportText;
use culprit_model::{Result, locate_error};
use culprit_model::{error_detail::CollectionStop, identity::BlockingRequestState};
use culprit_model::{i18n::Message, message};

pub fn explain(
    answer: &ReadableSecondaryRecoveryAnswer,
    observation: Option<&crate::Observation>,
) -> Result<ReadableSecondaryRecoveryReport> {
    if !answer.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let mut report = ReadableSecondaryRecoveryReport {
        source_state: answer.source_state,
        summary: ReportText::from(message!("view.secondary_recovery.unavailable")),
        investigation: ReportText::from(message!("view.secondary_recovery.action_unknown")),
        verify: ReportText::from(message!("view.secondary_recovery.verify")),
        readers: vec![],
        conflict_changes: vec![],
        limitations: vec![
            ReportText::from(message!("view.secondary_recovery.limit.cause")),
            ReportText::from(message!("view.secondary_recovery.limit.sql")),
            ReportText::from(message!("view.secondary_recovery.limit.endpoints")),
        ],
    };
    if answer.source_state == culprit_model::coverage::SourceState::Partial {
        report.limitations.push(ReportText::from(message!("view.secondary_recovery.limit.partial")));
    }
    let Some(observation) = observation else { return Ok(report) };
    if !observation.is_valid() || !answer.matches_observation(observation) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let request_end = observation.secondary_recovery_context(answer, &mut report)?;
    if request_end != BlockingRequestState::SameStatement {
        report.limitations.push(ReportText::from(message!("view.secondary_recovery.limit.request")));
    }
    if report.readers.is_empty() {
        report.limitations.push(ReportText::from(message!("view.secondary_recovery.limit.owner")));
    }
    Ok(report)
}

pub(crate) fn answer_reasons(answer: &ReadableSecondaryRecoveryAnswer) -> Vec<Message> {
    vec![
        message!("view.secondary_recovery.question"),
        if answer.observation.is_some() {
            message!("view.secondary_recovery.retained")
        } else {
            message!("view.secondary_recovery.unavailable")
        },
        message!("view.secondary_recovery.limit.cause"),
    ]
}
