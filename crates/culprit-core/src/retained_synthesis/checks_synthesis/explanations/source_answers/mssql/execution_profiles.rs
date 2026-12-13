//! Matched current-execution context belongs to the affected/candidate request. It never becomes a culprit.
use super::super::{Explanation, Result, TelemetryRecord, invalid};
use super::AnswerCapture;
use culprit_mssql::source_read::execution_profile::CurrentExecutionProfileAnswer;

use crate::{DerivedCaller, DerivedIncidentQuery, DerivedQueryIdentity};
use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};
use culprit_model::locate_error;
pub fn append(
    result: &AnswerCapture<'_>,
    answer: &CurrentExecutionProfileAnswer,
    explanation: &mut Explanation,
) -> Result<()> {
    let Some(record) = result.record(&answer.observation)? else { return Ok(()) };
    let TelemetryRecord::Operational(crate::Observation {
        body:
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlCurrentExecutionProfile(point),
            )),
        ..
    }) = record
    else {
        return Err(locate_error!(invalid()));
    };
    let (report, mechanism) = answer.explain_recorded(point)?;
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
            caller: DerivedCaller::from_qualified_request(&point.focus.original, &answer.basis),
            evidence: vec![answer.basis.clone(), answer.observation.clone()],
        };
        explanation.affected.push(candidate.clone());
        explanation.candidates.push(candidate);
    }
    Ok(())
}
