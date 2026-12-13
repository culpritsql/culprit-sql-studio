//! A reservation and the statement currently running on its request are independent claims.
//! Only peers from the selected participant's qualified admission resource can contribute.
use super::{ExecutionGrantObservation, ExecutionGrantState, participants::invalid};
use crate::request_work::participant::{RequestObservation, RequestParticipant};
use culprit_model::{
    Result,
    derived_diagnosis::DerivedCausalRoleKind,
    reports::memory_participants::{MemoryParticipantMechanism, MemoryParticipantsReport},
};
use culprit_protocol::derived_diagnosis::explanation::IncidentExplanation;
use std::collections::BTreeMap;

type ReservationIncident<'a, Request> = IncidentExplanation<(usize, RequestParticipant<'a, Request>)>;

/// The host supplies the original positions, independent of the report's display ordering.
pub fn reservations<'a, Request: RequestObservation + 'a>(
    report: MemoryParticipantsReport,
    affected: &str,
    rows: impl IntoIterator<Item = (usize, &'a ExecutionGrantObservation<Request>)>,
) -> Result<ReservationIncident<'a, Request>> {
    let selected = report.entries.iter().find(|entry| entry.observation_key == affected);
    let mut incident = selected
        .map(|entry| IncidentExplanation::words(&entry.explanation, &entry.investigation, &entry.verify))
        .unwrap_or_default();
    incident.add_limits(report.limitations);
    let Some(resource) = selected.and_then(|entry| entry.grant_admission.as_ref()) else { return Ok(incident) };
    let peers = report
        .entries
        .iter()
        .filter(|entry| entry.observation_key != affected && entry.grant_admission.as_ref() == Some(resource))
        .map(|entry| (&entry.observation_identity, entry))
        .collect::<BTreeMap<_, _>>();
    for (position, grant) in rows {
        if grant.state != ExecutionGrantState::Granted {
            continue;
        }
        let Some(peer) = peers.get(&grant.identity) else { continue };
        if peer.observation_key != grant.key()? || grant.resource.as_ref() != Some(resource) {
            return Err(invalid());
        }
        let request = grant
            .request
            .as_ref()
            .filter(|request| peer.qualified_request.as_ref() == Some(request.key()))
            .ok_or_else(invalid)?;
        if peer.mechanism == Some(MemoryParticipantMechanism::ReservationDuringClientOutputWait) {
            incident.culprits.push((
                position,
                RequestParticipant::Actor { request, role: DerivedCausalRoleKind::AdmissionReservationContributor },
            ));
        }
        if let Some(sql) = grant.observed_statement() {
            incident.candidates.push((position, RequestParticipant::Statement { request, sql: sql.clone() }));
        }
    }
    Ok(incident)
}
