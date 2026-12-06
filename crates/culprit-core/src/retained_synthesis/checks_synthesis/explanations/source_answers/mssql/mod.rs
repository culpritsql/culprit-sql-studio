use crate::evidence::NativeProjection;
mod execution_profiles;
mod output_grant;
mod query_compilation;
mod relational_inputs;
mod workers;

use super::super::mssql::{task_space_report, task_space_request};
use super::{
    Explanation, MssqlAnswer, OriginalProjection, Result, Roster, SourceState, TelemetryRecord, invalid, resolve,
};
use crate::retained_synthesis::retained_access::RetainedAccess;
use crate::telemetry::TemporaryResourceAnswer;
use culprit_model::locate_error;

fn temporary(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    answer: &TemporaryResourceAnswer,
    roster: &Roster,
    explanation: &mut Explanation,
) -> Result<()> {
    if !answer.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let Some(original) = originals.iter().copied().find(|original| original.capture() == &answer.result.capture) else {
        return Ok(());
    };
    if original.original() != &answer.result
        // SourceRead keeps its logical data namespace separate from this source-owned native execution.
        || original.source().observation.execution_context() != Some(&answer.result_context)
    {
        return Err(locate_error!(invalid()));
    }
    let access = RetainedAccess::resolve(roster, original.source().target.engine())?;
    let report = task_space_report(original, access)?;
    for reference in &answer.checked_task_contexts {
        let Some((selected, position)) = resolve(originals, reference)? else { continue };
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
    let mut mechanisms = Vec::new();
    let mut actions = Vec::new();
    for entry in report
        .entries
        .iter()
        .filter(|entry| {
            matches!(
                entry.activity,
                crate::TaskAllocationActivity::UserObjects
                    | crate::TaskAllocationActivity::InternalObjects
                    | crate::TaskAllocationActivity::Mixed
            ) || entry.current_request.is_some()
        })
        .take(8)
    {
        if !mechanisms.contains(&entry.explanation) {
            mechanisms.push(entry.explanation.clone());
        }
        if !actions.contains(&entry.investigation) {
            actions.push(entry.investigation.clone());
        }
    }
    if mechanisms.is_empty() && report.entries.is_empty() && answer.source_state != SourceState::Collected {
        mechanisms.push(report.summary.clone());
    }
    if !mechanisms.is_empty() {
        explanation.mechanism = Some(mechanisms.join("\n\n"));
    }
    if !actions.is_empty() {
        explanation.action = Some(actions.join("\n\n"));
    }
    for limitation in report.limitations {
        if !explanation.limitations.contains(&limitation) {
            explanation.limitations.push(limitation);
        }
    }
    Ok(())
}

impl MssqlAnswer {
    pub(super) fn append_retained(
        &self,
        originals: &[&dyn OriginalProjection<NativeProjection>],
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
