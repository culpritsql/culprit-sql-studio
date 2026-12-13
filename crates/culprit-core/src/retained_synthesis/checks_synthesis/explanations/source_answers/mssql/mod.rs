use crate::retained_synthesis::checks_synthesis::IncidentReferences;
mod execution_profiles;
mod output_grant;
mod query_compilation;
mod relational_inputs;
mod workers;

use super::super::mssql::{task_space_report, task_space_request};
use super::{Explanation, MssqlAnswer, Result, Roster, TelemetryRecord, invalid};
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
    for reference in &answer.checked_task_contexts {
        let Some((selected, position)) = originals.resolve(reference)? else { continue };
        if selected.original() != original.original() {
            return Err(locate_error!(invalid()));
        }
        let TelemetryRecord::Operational(point) = &selected.records()[position].row().record else {
            return Err(locate_error!(invalid()));
        };
        let entry = report
            .entries
            .iter()
            .find(|entry| entry.observation_key == point.key)
            .ok_or_else(|| locate_error!(invalid()))?;
        // The answer's checked-context claim must still match the shared interpreter over the full raw roster.
        let candidate = task_space_request(selected, position, entry)?.ok_or_else(|| locate_error!(invalid()))?;
        explanation.candidates.push(candidate);
    }
    let native = answer.retained_explanation(&report);
    if native.mechanism.is_some() {
        explanation.mechanism = native.mechanism;
    }
    if native.action.is_some() {
        explanation.action = native.action;
    }
    for limitation in report.limitations {
        explanation.add_limitation(limitation.into_message());
    }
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
