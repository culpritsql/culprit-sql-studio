//! A reservation and the statement currently running on its request are independent claims.
//! Only peers from the selected participant's qualified admission resource can contribute.
use super::{ExecutionGrantObservation, participants::invalid};
use crate::request_work::participant::{RequestObservation, RequestParticipant};
use culprit_model::{
    Result,
    derived_diagnosis::DerivedCausalRoleKind,
    reports::memory_participants::{
        MemoryParticipantExplanation, MemoryParticipantMechanism, MemoryParticipantsReport,
    },
};
use culprit_mssql_portable::reports::memory::{OutputGrantRetentionReport, OutputGrantRetentionStatus};
use culprit_protocol::derived_diagnosis::explanation::IncidentExplanation;
use std::collections::BTreeMap;

pub type ReservationIncident<'a, Request> = IncidentExplanation<(usize, RequestParticipant<'a, Request>)>;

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
    if let Some(selected) = selected {
        append_peers(&mut incident, &report, selected, rows, Symptom::MemoryAdmission)?;
    }
    incident.add_limits(report.limitations);
    Ok(incident)
}

/// A concurrent reservation may be inspected, but is not a cause of the
/// original request waiting for its client to consume results.
pub fn output_wait<'a, Request: RequestObservation + 'a>(
    report: OutputGrantRetentionReport,
    rows: impl IntoIterator<Item = (usize, &'a ExecutionGrantObservation<Request>)>,
) -> Result<ReservationIncident<'a, Request>> {
    let mut incident = IncidentExplanation::words(&report.summary, &report.investigation, &report.verify);
    incident.add_limits(report.limitations);
    if report.status == OutputGrantRetentionStatus::Observed {
        let key = report.subject_key.as_deref().ok_or_else(invalid)?;
        let subject = report.memory.entries.iter().find(|entry| entry.observation_key == key).ok_or_else(invalid)?;
        append_peers(&mut incident, &report.memory, subject, rows, Symptom::ClientOutput)?;
    }
    Ok(incident)
}

enum Symptom {
    MemoryAdmission,
    ClientOutput,
}

fn append_peers<'a, Request: RequestObservation + 'a>(
    incident: &mut ReservationIncident<'a, Request>,
    report: &MemoryParticipantsReport,
    affected: &MemoryParticipantExplanation,
    rows: impl IntoIterator<Item = (usize, &'a ExecutionGrantObservation<Request>)>,
    symptom: Symptom,
) -> Result<()> {
    let Some(resource) = affected.grant_admission.as_ref() else { return Ok(()) };
    let peers = report
        .entries
        .iter()
        .filter(|entry| {
            entry.observation_key != affected.observation_key && entry.grant_admission.as_ref() == Some(resource)
        })
        .map(|entry| (&entry.observation_identity, entry))
        .collect::<BTreeMap<_, _>>();
    for (position, grant) in rows {
        if !grant.has_positive_reservation() {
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
        if matches!(symptom, Symptom::MemoryAdmission)
            && peer.mechanism == Some(MemoryParticipantMechanism::ReservationDuringClientOutputWait)
        {
            incident.culprits.push((
                position,
                RequestParticipant::Actor { request, role: DerivedCausalRoleKind::AdmissionReservationContributor },
            ));
        }
        if let Some(sql) = grant.observed_statement() {
            incident.candidates.push((position, RequestParticipant::Statement { request, sql: sql.clone() }));
        }
    }
    Ok(())
}
