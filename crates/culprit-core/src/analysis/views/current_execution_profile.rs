//! Bind the saved answer to its original execution point, then publish the same analysis to both consumers.

use crate::telemetry::{
    CurrentExecutionProfileAnswer, CurrentExecutionProfileReport, MssqlCurrentExecutionProfilePoint,
};
use culprit_model::{
    Result,
    error_detail::CollectionStop,
    i18n::{Message, ReportText},
    locate_error,
};

pub fn explain(
    answer: &CurrentExecutionProfileAnswer,
    point: &MssqlCurrentExecutionProfilePoint,
) -> Result<CurrentExecutionProfileReport> {
    Ok(explain_recorded(answer, point)?.0)
}

/// The report, plus the paragraph whose render is `summary` joined with `mechanisms`.
pub fn explain_recorded(
    answer: &CurrentExecutionProfileAnswer,
    point: &MssqlCurrentExecutionProfilePoint,
) -> Result<(CurrentExecutionProfileReport, Message)> {
    if !answer.is_valid()
        || point.context != answer.result_context
        || point.observed_at != answer.observed_at
        || point.checked_until != answer.checked_until
        || point.binding != answer.binding
        || point.membership != answer.membership
        || answer.profiles != point.profiles.availability()
    {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let explanation = answer.evidence.explain(point, answer.source_state)?;
    let report = CurrentExecutionProfileReport {
        context: point.context.clone(),
        source_state: answer.source_state,
        evidence: answer.evidence.clone(),
        parallel_context: explanation.parallel_context,
        summary: explanation.summary.render(),
        mechanisms: explanation.mechanisms.iter().map(Message::render).collect(),
        investigation: explanation.investigation,
        verify: explanation.verify,
        limitations: explanation.limitations.into_iter().map(ReportText::from).collect(),
    };
    let paragraph = Message::paragraph(std::iter::once(explanation.summary).chain(explanation.mechanisms).collect());
    Ok((report, paragraph))
}
