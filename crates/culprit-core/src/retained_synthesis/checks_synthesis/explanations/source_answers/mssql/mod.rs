mod output_grant;
mod query_compilation;

use super::{
    AnswerCapture, ExplainedAnswer, Explanation, Result, Roster, TelemetryRecord, VerifiedAnswer, invalid, reopened,
    while_readable,
};
use crate::facts::native_fact;
use crate::retained_synthesis::{RetainedAccess, operational_reports::SingleSource};
use culprit_model::locate_error;
use culprit_mssql::source_read::MssqlAnswer;
use culprit_mssql::source_read::relational_input::RelationalInputSelection;
use culprit_mssql::source_read::temporary::TemporaryResourceAnswer;

fn temporary(result: &AnswerCapture<'_>, answer: &TemporaryResourceAnswer, roster: &Roster) -> Result<Explanation> {
    let original = result.projection();
    let access = RetainedAccess::resolve(roster, original.source().target.engine())?;
    let report = SingleSource::original(original, access.owner(), access.roster())?.task_space()?;
    let mut tasks = Vec::new();
    for reference in &answer.checked_task_contexts {
        if let Some(task) = reopened(result, reference, crate::ObservationBody::task_allocation)? {
            tasks.push((reference, task));
        }
    }
    answer.retained_explanation(report, &tasks)
}

impl ExplainedAnswer for MssqlAnswer {
    fn explain(&self, &VerifiedAnswer { focus, result, roster, .. }: &VerifiedAnswer<'_, '_>) -> Result<Explanation> {
        match self {
            Self::TemporaryResources(answer) => temporary(result, answer, roster),
            Self::QueryCompilation(answer) => query_compilation::explain(result, answer, roster),
            Self::RecentCompilations(answer) => {
                while_readable(result, answer.result_rows(), || answer.retained_explanation())
            }
            Self::LogRate(answer) => while_readable(result, answer.result_rows(), || answer.retained_explanation()),
            Self::WorkerStarvation(answer) => {
                reopened(result, &answer.point, |body| native_fact!(body, Mssql(MssqlFact::MssqlWorkerStarvation)))?
                    .map_or_else(|| Ok(Explanation::default()), |point| answer.retained_explanation(point))
            }
            Self::RelationalInputs(answer) => {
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
            Self::CurrentExecutionProfile(answer) => reopened(result, &answer.observation, |body| {
                native_fact!(body, Mssql(MssqlFact::MssqlCurrentExecutionProfile))
            })?
            .map_or_else(|| Ok(Explanation::default()), |point| answer.retained_explanation(point)),
            Self::OutputGrantRetention(answer) => output_grant::explain(focus, result, answer, roster),
            Self::StatementDefinitions(_) => Ok(Explanation::default()),
        }
    }
}
