//! Bind the saved answer to its original execution point, then publish the same analysis to both consumers.

use crate::telemetry::{CurrentExecutionProfileReport, MssqlCurrentExecutionProfilePoint};
use culprit_model::{
    Result,
    i18n::{Message, ReportText},
};
use culprit_mssql::source_read::execution_profile::CurrentExecutionProfileAnswer;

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
    let explanation = answer.explain(point)?;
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
