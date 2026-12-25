mod output_grant;
mod query_compilation;

use super::{AnswerCapture, Explanation, MssqlAnswer, Result, Roster, TelemetryRecord, invalid};
use crate::facts::{EngineFact, MssqlFact};
use crate::retained_synthesis::{RetainedAccess, operational_reports::SingleSource};
use culprit_model::locate_error;
use culprit_mssql::source_read::relational_input::RelationalInputSelection;
use culprit_mssql::source_read::temporary::TemporaryResourceAnswer;
use culprit_protocol::DiagnosticEvidenceRef;

fn temporary(result: &AnswerCapture<'_>, answer: &TemporaryResourceAnswer, roster: &Roster) -> Result<Explanation> {
    let original = result.projection();
    let access = RetainedAccess::resolve(roster, original.source().target.engine())?;
    let report = SingleSource::original(original, access.owner(), access.roster())?.task_space()?;
    let mut tasks = Vec::new();
    for reference in &answer.checked_task_contexts {
        let Some(row) = result.record(reference)? else { continue };
        let task =
            row.operational().and_then(|point| point.body.task_allocation()).ok_or_else(|| locate_error!(invalid()))?;
        tasks.push((reference, task));
    }
    answer.retained_explanation(report, &tasks)
}

fn reopened_point<'a>(result: &AnswerCapture<'a>, reference: &DiagnosticEvidenceRef) -> Result<Option<&'a MssqlFact>> {
    let Some(row) = result.record(reference)? else { return Ok(None) };
    let Some(EngineFact::Mssql(fact)) = row.operational().and_then(|row| row.body.engine_fact()) else {
        return Err(locate_error!(invalid()));
    };
    Ok(Some(fact))
}

/// An answer that carries its rows itself is explained only while each of them can still be read.
fn while_readable<'r>(
    result: &AnswerCapture<'_>,
    rows: impl IntoIterator<Item = &'r DiagnosticEvidenceRef>,
    explain: impl FnOnce() -> Explanation,
) -> Result<Explanation> {
    for row in rows {
        if result.record(row)?.is_none() {
            return Ok(Explanation::default());
        }
    }
    Ok(explain())
}

impl MssqlAnswer {
    pub(super) fn retained_explanation(
        &self,
        focus: &super::SourceReadFocus,
        result: &AnswerCapture<'_>,
        roster: &Roster,
    ) -> Result<Explanation> {
        match self {
            MssqlAnswer::TemporaryResources(answer) => temporary(result, answer, roster),
            MssqlAnswer::QueryCompilation(answer) => query_compilation::explain(result, answer, roster),
            MssqlAnswer::RecentCompilations(answer) => {
                while_readable(result, answer.result_rows(), || answer.retained_explanation())
            }
            MssqlAnswer::LogRate(answer) => {
                while_readable(result, answer.result_rows(), || answer.retained_explanation())
            }
            MssqlAnswer::WorkerStarvation(answer) => match reopened_point(result, &answer.point)? {
                Some(MssqlFact::MssqlWorkerStarvation(point)) => answer.retained_explanation(point),
                None => Ok(Explanation::default()),
                _ => Err(locate_error!(invalid())),
            },
            MssqlAnswer::RelationalInputs(answer) => {
                let RelationalInputSelection::Observed { observation, .. } = &answer.selection else {
                    return Ok(Explanation::default());
                };
                match result.record(observation)? {
                    Some(TelemetryRecord::ObjectDefinition(row)) => {
                        crate::telemetry::catalog::BoundPlan::retained_plan_incident(
                            row,
                            result.projection().source(),
                            answer,
                            roster,
                        )
                    }
                    None => Ok(Explanation::default()),
                    _ => Err(locate_error!(invalid())),
                }
            }
            MssqlAnswer::CurrentExecutionProfile(answer) => match reopened_point(result, &answer.observation)? {
                Some(MssqlFact::MssqlCurrentExecutionProfile(point)) => answer.retained_explanation(point),
                None => Ok(Explanation::default()),
                _ => Err(locate_error!(invalid())),
            },
            MssqlAnswer::OutputGrantRetention(answer) => output_grant::explain(focus, result, answer, roster),
        }
    }
}
