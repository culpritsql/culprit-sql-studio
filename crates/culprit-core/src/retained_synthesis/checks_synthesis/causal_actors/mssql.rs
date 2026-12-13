//! Bind already qualified native statements and roles to their canonical host receipt.
use super::{
    ActivityObservation, DerivedIncidentQuery, DerivedQueryIdentity, OriginalProjection, Result, actor, queries,
};
use crate::evidence::NativeProjection;
use culprit_mssql::request_work::participant::RequestParticipant;
use culprit_protocol::{
    derived_diagnosis::explanation::IncidentExplanation, synthesis_output_budget::incident_queries::deduplicate,
};

pub(in crate::retained_synthesis::checks_synthesis) fn bind(
    incident: IncidentExplanation<RequestParticipant<'_, ActivityObservation>>,
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
) -> Result<IncidentExplanation<DerivedIncidentQuery>> {
    let mut resolved = incident.try_map_queries(|participant| bind_request(original, position, participant))?;
    deduplicate(&mut resolved.candidates)?;
    deduplicate(&mut resolved.culprits)?;
    Ok(resolved)
}

pub(in crate::retained_synthesis::checks_synthesis) fn bind_request(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    participant: RequestParticipant<'_, ActivityObservation>,
) -> Result<DerivedIncidentQuery> {
    let reference = culprit_evidence::original_projection::references::reference_at(original, position)?;
    match participant {
        RequestParticipant::Statement { request, sql } => {
            Ok(queries::from_qualified_statement(request, sql, reference))
        }
        RequestParticipant::Actor { request, role } => {
            let caller = queries::qualified_caller(request, &reference);
            actor(
                reference,
                DerivedQueryIdentity::Activity { actor: request.key.clone(), statement: None },
                role,
                caller,
            )
        }
    }
}
