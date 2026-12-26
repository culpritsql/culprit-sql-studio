mod output_grant;
mod query_compilation;

use super::{
    AnswerCapture, Explanation, IncidentJournal, Result, Roster, TelemetryRecord, invalid, locate_error, own_fact_of,
    row_of, while_readable,
};
use crate::facts::{MssqlFact, native_fact};
use crate::retained_synthesis::{RetainedAccess, operational_reports::task_space};
use crate::telemetry::MssqlPrerequisite;
use culprit_mssql::source_read::MssqlAnswer;
use culprit_mssql::source_read::relational_input::RelationalInputSelection;
use culprit_mssql::source_read::temporary::TemporaryResourceAnswer;
use culprit_protocol::own_explanations::{ExplainsAnswers, Reopened};

fn temporary(result: AnswerCapture<'_>, answer: &TemporaryResourceAnswer, roster: &Roster) -> Result<Explanation> {
    let original = result.projection();
    let report = task_space(original, RetainedAccess::resolve(roster, original.source().target.engine())?)?;
    let mut tasks = Vec::new();
    for reference in &answer.checked_task_contexts {
        if let Some(task) = row_of(result, reference, crate::ObservationBody::task_allocation)? {
            tasks.push((reference, task));
        }
    }
    answer.retained_explanation(report, &tasks)
}

impl ExplainsAnswers<IncidentJournal> for MssqlFact {
    fn explain(
        answer: &MssqlAnswer,
        reopened: &Reopened<'_, IncidentJournal, MssqlPrerequisite, MssqlAnswer>,
    ) -> Result<Explanation> {
        let (result, roster) = (reopened.read, reopened.roster);
        match answer {
            MssqlAnswer::TemporaryResources(answer) => temporary(result, answer, roster),
            MssqlAnswer::QueryCompilation(answer) => query_compilation::explain(result, answer, roster),
            MssqlAnswer::RecentCompilations(answer) => {
                while_readable(result, answer.result_rows(), || answer.retained_explanation())
            }
            MssqlAnswer::LogRate(answer) => {
                while_readable(result, answer.result_rows(), || answer.retained_explanation())
            }
            MssqlAnswer::WorkerStarvation(answer) => {
                row_of(result, &answer.point, |body| native_fact!(body, Mssql(MssqlFact::MssqlWorkerStarvation)))?
                    .map_or_else(|| Ok(Explanation::default()), |point| answer.retained_explanation(point))
            }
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
            MssqlAnswer::CurrentExecutionProfile(answer) => row_of(result, &answer.observation, |body| {
                native_fact!(body, Mssql(MssqlFact::MssqlCurrentExecutionProfile))
            })?
            .map_or_else(|| Ok(Explanation::default()), |point| answer.retained_explanation(point)),
            MssqlAnswer::OutputGrantRetention(answer) => output_grant::explain(reopened.proof, result, answer, roster),
            MssqlAnswer::StatementDefinitions(answer) => answer.explained_from(|row| own_fact_of(result, row)),
        }
    }
}
