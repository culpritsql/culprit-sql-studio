mod output_grant;
mod query_compilation;
mod relational_inputs;

use super::super::mssql::task_space_report;
use super::{AnswerCapture, Explanation, MssqlAnswer, Result, Roster, invalid};
use crate::facts::{EngineFact, MssqlFact};
use crate::retained_synthesis::checks_synthesis::explanations::mssql::participants::bind_request;
use crate::retained_synthesis::retained_access::RetainedAccess;
use culprit_model::locate_error;
use culprit_mssql::source_read::temporary::TemporaryResourceAnswer;
use culprit_protocol::DiagnosticEvidenceRef;

fn temporary(
    result: &AnswerCapture<'_>,
    answer: &TemporaryResourceAnswer,
    roster: &Roster,
    explanation: &mut Explanation,
) -> Result<()> {
    let original = result.projection();
    let access = RetainedAccess::resolve(roster, original.source().target.engine())?;
    let report = task_space_report(original, access)?;
    let mut tasks = Vec::new();
    for reference in &answer.checked_task_contexts {
        let Some(position) = result.position(reference)? else { continue };
        let point = super::super::operational_point(original, position)?;
        let task = point.body.task_allocation().ok_or_else(|| locate_error!(invalid()))?;
        tasks.push((position, task));
    }
    let incident = answer.retained_explanation(report, tasks)?;
    explanation.merge_followup(
        incident.try_map_queries(|(position, participant)| bind_request(original, position, participant))?,
    );
    Ok(())
}

fn reopened_point<'a>(result: &AnswerCapture<'a>, reference: &DiagnosticEvidenceRef) -> Result<Option<&'a MssqlFact>> {
    let Some(row) = result.record(reference)? else { return Ok(None) };
    let Some(EngineFact::Mssql(fact)) = row.operational().and_then(|row| row.body.engine_fact()) else {
        return Err(locate_error!(invalid()));
    };
    Ok(Some(fact))
}

impl MssqlAnswer {
    pub(super) fn append_retained(
        &self,
        focus: &super::SourceReadFocus,
        result: &AnswerCapture<'_>,
        roster: &Roster,
        followup: &mut Explanation,
    ) -> Result<()> {
        match self {
            MssqlAnswer::TemporaryResources(answer) => temporary(result, answer, roster, followup),
            MssqlAnswer::QueryCompilation(answer) => query_compilation::append(result, answer, roster, followup),
            MssqlAnswer::WorkerStarvation(answer) => match reopened_point(result, &answer.point)? {
                Some(MssqlFact::MssqlWorkerStarvation(point)) => {
                    followup.merge_followup(answer.retained_explanation(point)?);
                    Ok(())
                }
                None => Ok(()),
                _ => Err(locate_error!(invalid())),
            },
            MssqlAnswer::RelationalInputs(answer) => relational_inputs::append(result, answer, roster, followup),
            MssqlAnswer::CurrentExecutionProfile(answer) => match reopened_point(result, &answer.observation)? {
                Some(MssqlFact::MssqlCurrentExecutionProfile(point)) => {
                    followup.merge_followup(answer.retained_explanation(point)?);
                    Ok(())
                }
                None => Ok(()),
                _ => Err(locate_error!(invalid())),
            },
            MssqlAnswer::OutputGrantRetention(answer) => output_grant::append(focus, result, answer, roster, followup),
        }
    }
}
