use crate::retained_synthesis::checks_synthesis::IncidentReferences;
mod execution_profiles;
mod output_grant;
mod query_compilation;
mod relational_inputs;
mod workers;

use super::super::mssql::task_space_report;
use super::{Explanation, MssqlAnswer, Result, Roster, TelemetryRecord, invalid};
use crate::retained_synthesis::checks_synthesis::causal_actors::mssql::bind_request;
use crate::retained_synthesis::retained_access::RetainedAccess;
use culprit_model::locate_error;
use culprit_mssql::source_read::temporary::TemporaryResourceAnswer;

fn temporary(
    originals: &IncidentReferences<'_>,
    answer: &TemporaryResourceAnswer,
    roster: &Roster,
    explanation: &mut Explanation,
) -> Result<()> {
    if !answer.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let Some(original) = originals.capture(&answer.result)? else { return Ok(()) };
    // The logical data namespace is distinct from this source-owned native execution.
    if original.source().observation.execution_context() != Some(&answer.result_context) {
        return Err(locate_error!(invalid()));
    }
    let access = RetainedAccess::resolve(roster, original.source().target.engine())?;
    let report = task_space_report(original, access)?;
    let mut tasks = Vec::new();
    for reference in &answer.checked_task_contexts {
        let Some((selected, position)) = originals.resolve(reference)? else { continue };
        if selected.original() != original.original() {
            return Err(locate_error!(invalid()));
        }
        let TelemetryRecord::Operational(point) = &selected.records()[position].row().record else {
            return Err(locate_error!(invalid()));
        };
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
    pub(super) fn append_retained(
        &self,
        originals: &IncidentReferences<'_>,
        roster: &Roster,
        followup: &mut Explanation,
    ) -> Result<()> {
        match self {
            MssqlAnswer::TemporaryResources(answer) => temporary(originals, answer, roster, followup),
            MssqlAnswer::QueryCompilation(answer) => query_compilation::append(originals, answer, roster, followup),
            MssqlAnswer::WorkerStarvation(answer) => workers::append(originals, answer, followup),
            MssqlAnswer::RelationalInputs(answer) => relational_inputs::append(originals, answer, roster, followup),
            MssqlAnswer::CurrentExecutionProfile(answer) => execution_profiles::append(originals, answer, followup),
            MssqlAnswer::OutputGrantRetention(answer) => output_grant::append(originals, answer, roster, followup),
        }
    }
}
