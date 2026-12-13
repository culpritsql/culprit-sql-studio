//! A held reservation is explained once by the memory interpreter; it does not establish a client/network culprit.
use super::super::{Explanation, OriginalProjection, Result, Roster, TelemetryRecord, invalid};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::checks_synthesis::explanations::source;
use crate::retained_synthesis::checks_synthesis::queries;
use culprit_mssql::source_read::output_grant::OutputGrantRetentionAnswer;

use culprit_model::engine_access::EngineAccess;
use culprit_model::locate_error;
use culprit_mssql::request_work::memory::ExecutionGrantState;
use culprit_mssql_portable::reports::memory::OutputGrantRetentionStatus;
pub fn append(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    answer: &OutputGrantRetentionAnswer,
    roster: &Roster,
    explanation: &mut Explanation,
) -> Result<()> {
    let mut matching = originals.iter().copied().filter(|original| original.original() == &answer.result);
    let Some(original) = matching.next() else {
        explanation.limitations.push(culprit_model::message!("view.output_grant_retention.limit.read"));
        return Ok(());
    };
    if matching.next().is_some() {
        return Err(locate_error!(invalid()));
    }
    let read = crate::retained_synthesis::original_projection::operational_read(original)?;
    let coverage = source(&read, &read.description.source)?;
    let engine = EngineAccess::admitted(roster.require(&read.description.target.engine())?);
    let report = culprit_core::analysis::output_grant_retention::explain(answer, &read, Some(&coverage), engine)?;
    explanation.mechanism = Some(report.summary.into_message());
    explanation.action = Some(report.investigation.into_message());
    explanation.verify = Some(report.verify.into_message());
    explanation.add_limits(report.limitations);
    if report.status != OutputGrantRetentionStatus::Observed {
        return Ok(());
    }
    let Some(subject_key) = &report.subject_key else { return Err(locate_error!(invalid())) };
    let resources = report
        .memory
        .admission_resources
        .iter()
        .filter(|resource| resource.participants.iter().any(|participant| &participant.observation_key == subject_key))
        .collect::<Vec<_>>();
    for (position, row) in original.records().iter().enumerate() {
        let TelemetryRecord::Operational(observation) = &row.row().record else { return Err(locate_error!(invalid())) };
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::ExecutionGrant(
            grant,
        ))) = &observation.body
        else {
            return Err(locate_error!(invalid()));
        };
        if &observation.key == subject_key
            || grant.state != ExecutionGrantState::Granted
            || !grant
                .granted_kibibytes
                .as_deref()
                .is_some_and(|value| value.parse::<u64>().is_ok_and(|value| value > 0))
            || !resources.iter().any(|resource| {
                resource.participants.iter().any(|participant| participant.observation_key == observation.key)
            })
        {
            continue;
        }
        let Some(entry) = report.memory.entries.iter().find(|entry| entry.observation_key == observation.key) else {
            continue;
        };
        let Some(actor) = grant.request.as_ref().filter(|actor| entry.qualified_request.as_ref() == Some(&actor.key))
        else {
            continue;
        };
        explanation.candidates.push(queries::from_qualified_request(actor, original.reference(position)?));
    }
    // These are concurrent reservations, not causal actors for the original request's output wait.
    explanation.candidates =
        super::super::super::super::incidents::distinct(std::mem::take(&mut explanation.candidates))?;
    Ok(())
}
