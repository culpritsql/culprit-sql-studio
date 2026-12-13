//! Bind the qualified worker participants to the authenticated shared member and original point.
use super::super::{Explanation, Result, TelemetryRecord, invalid};
use crate::DerivedQueryIdentity;
use crate::retained_synthesis::checks_synthesis::IncidentReferences;
use crate::retained_synthesis::checks_synthesis::causal_actors::actor;
use crate::retained_synthesis::checks_synthesis::queries;
use culprit_model::derived_diagnosis::DerivedCausalRoleKind;
use culprit_model::locate_error;
use culprit_mssql::source_read::workers::WorkerStarvationAnswer;
use culprit_mssql::source_read::workers::incident::WorkerParticipant;
use culprit_protocol::synthesis_output_budget::incident_queries::deduplicate;

pub fn append(
    originals: &IncidentReferences<'_>,
    answer: &WorkerStarvationAnswer,
    explanation: &mut Explanation,
) -> Result<()> {
    let Some((original, position)) = originals.resolve(&answer.point)? else { return Ok(()) };
    if original.original() != &answer.result
        || original.source().observation.execution_context() != Some(&answer.result_context)
    {
        return Err(locate_error!(invalid()));
    }
    let TelemetryRecord::Operational(crate::Observation {
        body:
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlWorkerStarvation(
                point,
            ))),
        ..
    }) = &original.records()[position].row().record
    else {
        return Err(locate_error!(invalid()));
    };
    let incident = answer.retained_explanation(point)?;
    let member_id = answer.worker_scope.telemetry_id()?;
    let identity = |request: &crate::telemetry::ActivityObservation, statement| DerivedQueryIdentity::SharedActivity {
        member_id: member_id.clone(),
        member_kind: answer.worker_scope.kind,
        actor: request.key.clone(),
        statement,
        database: request.database.clone(),
    };
    let mut resolved = incident.try_map_queries(|participant| match participant {
        WorkerParticipant::Current(request) => {
            let mut query = queries::from_qualified_request(request, answer.point.clone());
            query.identity = Some(identity(request, request.statement_identity.clone()));
            Ok(query)
        }
        WorkerParticipant::Assigned(request) => actor(
            original,
            position,
            identity(request, None),
            DerivedCausalRoleKind::AssignedWorkerContributor,
            queries::qualified_caller(request, &answer.point),
        ),
        WorkerParticipant::Blocking { owner, caller } => actor(
            original,
            position,
            DerivedQueryIdentity::NativeWaitOwner(owner.clone()),
            DerivedCausalRoleKind::NativeBlockingOwner,
            caller.and_then(|request| queries::qualified_caller(request, &answer.point)),
        ),
    })?;
    deduplicate(&mut resolved.affected)?;
    deduplicate(&mut resolved.culprits)?;
    explanation.merge_followup(resolved);
    Ok(())
}
