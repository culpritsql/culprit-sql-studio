mod execution_profiles;
mod output_grant;
mod query_compilation;
mod relational_inputs;
mod workers;

use super::super::mssql::task_space_report;
use super::{
    AnswerCapture, Explanation, MssqlAnswer, NativeProjection, OriginalProjection, Result, Roster, SourceReadFocus,
    invalid, response_rows,
};
use crate::retained_synthesis::checks_synthesis::causal_actors::mssql::bind_request;
use crate::retained_synthesis::{remap_integrity, retained_access::RetainedAccess};
use culprit_model::locate_error;
use culprit_mssql::source_read::temporary::TemporaryResourceAnswer;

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
    let incident = answer.retained_explanation(*report, tasks)?;
    explanation.merge_followup(
        incident.try_map_queries(|(position, participant)| bind_request(original, position, participant))?,
    );
    Ok(())
}

impl MssqlAnswer {
    /// Some native decisions can be checked against the response even if the trigger
    /// or part of the result roster was not reopened.
    pub(super) fn verify_reopened_selection(
        &self,
        focus: &SourceReadFocus,
        result: &dyn OriginalProjection<NativeProjection>,
    ) -> Result<()> {
        match self {
            Self::QueryCompilation(answer) => {
                if let Some(rows) = response_rows(result, focus)? {
                    query_compilation::verify_selection(answer, result.source(), &rows)?;
                }
            }
            Self::OutputGrantRetention(answer) => {
                if let Some(rows) = response_rows(result, focus)? {
                    output_grant::verify_selection(answer, focus, result.source(), &rows)?;
                }
            }
            Self::TemporaryResources(answer) => {
                if let Some(rows) = response_rows(result, focus)? {
                    let snapshot = result.source().observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
                    let tasks = rows
                        .entries()
                        .map(|(receipt, row)| {
                            let point = row.record.operational().ok_or_else(|| locate_error!(invalid()))?;
                            Ok((receipt, point.body.task_allocation().ok_or_else(|| locate_error!(invalid()))?))
                        })
                        .collect::<Result<Vec<_>>>()?;
                    answer
                        .verify_selection(snapshot.records, rows.is_complete(), &tasks)
                        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
                }
            }
            Self::WorkerStarvation(_) | Self::CurrentExecutionProfile(_) | Self::RelationalInputs(_) => {}
        }
        Ok(())
    }

    pub(super) fn append_retained(
        &self,
        result: &AnswerCapture<'_>,
        roster: &Roster,
        followup: &mut Explanation,
    ) -> Result<()> {
        match self {
            MssqlAnswer::TemporaryResources(answer) => temporary(result, answer, roster, followup),
            MssqlAnswer::QueryCompilation(answer) => query_compilation::append(result, answer, roster, followup),
            MssqlAnswer::WorkerStarvation(answer) => workers::append(result, answer, followup),
            MssqlAnswer::RelationalInputs(answer) => relational_inputs::append(result, answer, roster, followup),
            MssqlAnswer::CurrentExecutionProfile(answer) => execution_profiles::append(result, answer, followup),
            MssqlAnswer::OutputGrantRetention(answer) => output_grant::append(result, answer, roster, followup),
        }
    }
}
