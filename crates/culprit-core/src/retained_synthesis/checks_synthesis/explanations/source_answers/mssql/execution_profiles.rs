//! Matched current-execution context belongs to the affected/candidate request. It never becomes a culprit.
use super::super::{Explanation, OriginalProjection, Result, TelemetryRecord, invalid, resolve};
use crate::evidence::NativeProjection;
use crate::retained_synthesis::checks_synthesis::queries;
use culprit_mssql::source_read::execution_profile::CurrentExecutionProfileAnswer;

use crate::{DerivedIncidentQuery, DerivedQueryIdentity};
use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};
use culprit_model::locate_error;
pub fn append(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    answer: &CurrentExecutionProfileAnswer,
    explanation: &mut Explanation,
) -> Result<()> {
    let Some((original, position)) = resolve(originals, &answer.observation)? else { return Ok(()) };
    if original.original() != &answer.result
        || original.source().observation.execution_context() != Some(&answer.result_context)
    {
        return Err(locate_error!(invalid()));
    }
    let TelemetryRecord::Operational(crate::Observation {
        body:
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlCurrentExecutionProfile(point),
            )),
        ..
    }) = &original.records()[position].row().record
    else {
        return Err(locate_error!(invalid()));
    };
    let (report, mechanism) = culprit_core::analysis::current_execution_profile::explain_recorded(answer, point)?;
    explanation.mechanism = Some(mechanism);
    explanation.action = Some(report.investigation.into_message());
    explanation.verify = Some(report.verify.into_message());
    explanation.add_limits(report.limitations);
    if point.binding == FocusedRequestBinding::Matched && point.membership == FocusedRequestMembership::Observed {
        let candidate = DerivedIncidentQuery {
            causal_role: None,
            identity: Some(DerivedQueryIdentity::Activity {
                actor: point.focus.original.key.clone(),
                statement: Some(point.focus.statement_identity.clone()),
            }),
            sql: point.statement.clone(),
            // Caller remains the database-reported label on the earlier exact original, at that clock.
            caller: queries::qualified_caller(&point.focus.original, &answer.basis),
            evidence: vec![answer.basis.clone(), answer.observation.clone()],
        };
        explanation.affected.push(candidate.clone());
        explanation.candidates.push(candidate);
    }
    Ok(())
}
