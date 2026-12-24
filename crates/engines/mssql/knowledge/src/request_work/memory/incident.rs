//! A reservation and the statement currently running on its request are independent claims.
//! Only peers from the selected participant's qualified admission resource can contribute.
use super::{participants::invalid, receipts::RecordedGrant, report::RequestMemoryEvidence};
use crate::request_work::participant::RequestParticipant;
use culprit_model::{
    Result, StateSourceCoverage,
    coverage::read_outcome,
    derived_diagnosis::DerivedCausalRoleKind,
    engine_access::EngineAccess,
    reports::memory_participants::{
        MemoryParticipantExplanation, MemoryParticipantMechanism, MemoryParticipantsReport,
    },
};
use culprit_mssql_portable::reports::memory::{OutputGrantRetentionReport, OutputGrantRetentionStatus};
use culprit_protocol::{
    NativeReadContext,
    activity::{ActivityLock, NativeSessionDetails, RequestPoint},
    derived_diagnosis::{CachedStatementEvidence, DerivedIncidentQuery, explanation::IncidentExplanation},
};
use std::collections::BTreeMap;

pub(crate) fn report<N: NativeSessionDetails, L: ActivityLock>(
    context: &NativeReadContext,
    coverage: &StateSourceCoverage,
    complete: bool,
    rows: &[RecordedGrant<'_, RequestPoint<N, L>>],
    engine: EngineAccess,
) -> Result<MemoryParticipantsReport> {
    let source = read_outcome(coverage, rows.len(), complete)?;
    let observations = rows.iter().map(|(_, grant)| *grant).collect::<Vec<_>>();
    RequestMemoryEvidence { context, observations: &observations }.explain_capture(&source, engine)
}

pub fn reservations<N: NativeSessionDetails + Clone, L: ActivityLock, Cached: CachedStatementEvidence>(
    affected: &str,
    context: &NativeReadContext,
    coverage: &StateSourceCoverage,
    complete: bool,
    rows: &[RecordedGrant<'_, RequestPoint<N, L>>],
    engine: EngineAccess,
) -> Result<IncidentExplanation<DerivedIncidentQuery<N, Cached>>> {
    let report = report(context, coverage, complete, rows, engine)?;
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
pub(crate) fn output_wait<N: NativeSessionDetails + Clone, L: ActivityLock, Cached: CachedStatementEvidence>(
    report: OutputGrantRetentionReport,
    rows: &[RecordedGrant<'_, RequestPoint<N, L>>],
) -> Result<IncidentExplanation<DerivedIncidentQuery<N, Cached>>> {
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

fn append_peers<N: NativeSessionDetails + Clone, L: ActivityLock, Cached: CachedStatementEvidence>(
    incident: &mut IncidentExplanation<DerivedIncidentQuery<N, Cached>>,
    report: &MemoryParticipantsReport,
    affected: &MemoryParticipantExplanation,
    rows: &[RecordedGrant<'_, RequestPoint<N, L>>],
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
    for &(receipt, grant) in rows {
        if !grant.has_positive_reservation() {
            continue;
        }
        let Some(peer) = peers.get(&grant.identity) else { continue };
        if !grant.matches_receipt(receipt)?
            || peer.observation_key != grant.key()?
            || grant.resource.as_ref() != Some(resource)
        {
            return Err(invalid());
        }
        let request = grant
            .request
            .as_ref()
            .filter(|request| peer.qualified_request.as_ref() == Some(&request.key))
            .ok_or_else(invalid)?;
        if matches!(symptom, Symptom::MemoryAdmission)
            && peer.mechanism == Some(MemoryParticipantMechanism::ReservationDuringClientOutputWait)
        {
            incident.culprits.push(
                RequestParticipant::Actor { request, role: DerivedCausalRoleKind::AdmissionReservationContributor }
                    .bind(receipt)?,
            );
        }
        if let Some(sql) = grant.observed_statement() {
            incident.candidates.push(RequestParticipant::Statement { request, sql: sql.clone() }.bind(receipt)?);
        }
    }
    // Each admitted row can contribute once in each role, and carries its own receipt.
    Ok(())
}

#[cfg(test)]
mod tests;
