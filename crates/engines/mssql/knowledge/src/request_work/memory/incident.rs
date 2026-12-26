//! A reservation and the statement currently running on its request are independent claims.
//! Only peers from the selected participant's qualified admission resource can contribute.
use super::{
    ExecutionGrantObservation, choice, participants::invalid, receipts::RecordedGrant, report::RequestMemoryEvidence,
};
use culprit_model::{
    Counter, Result, StateSourceCoverage,
    coverage::read_outcome,
    derived_diagnosis::{DerivedClaimKind, DerivedParticipantRole as Role},
    engine_access::EngineAccess,
    i18n::ReportText,
    reports::memory_participants::{
        MemoryParticipantExplanation, MemoryParticipantMechanism, MemoryParticipantsReport,
    },
};
use culprit_mssql_portable::reports::memory::{OutputGrantRetentionReport, OutputGrantRetentionStatus};
use culprit_protocol::{
    NativeReadContext,
    activity::{ActivityLock, NativeSessionDetails, RequestPoint},
    derived_diagnosis::{
        explanation::IncidentExplanation,
        participants::{DerivedHolding, DerivedParticipant, DerivedStatementSupport, HeldAmount, HeldUnit},
    },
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
    let mut report = RequestMemoryEvidence { context, observations: &observations }.explain_capture(&source, engine)?;
    report.limitations.splice(..0, choice::left_out(coverage).map(ReportText::from));
    Ok(report)
}

pub fn reservations<N: NativeSessionDetails, L: ActivityLock>(
    affected: &str,
    context: &NativeReadContext,
    coverage: &StateSourceCoverage,
    complete: bool,
    rows: &[RecordedGrant<'_, RequestPoint<N, L>>],
    engine: EngineAccess,
) -> Result<IncidentExplanation> {
    let report = report(context, coverage, complete, rows, engine)?;
    let selected = report.entries.iter().find(|entry| entry.observation_key == affected);
    let mut incident = selected
        .map(|entry| {
            IncidentExplanation::words(
                DerivedClaimKind::Observed,
                &entry.explanation,
                &entry.investigation,
                &entry.verify,
            )
        })
        .unwrap_or_default();
    if let Some(selected) = selected {
        append_peers(&mut incident, &report, selected, rows, Symptom::MemoryAdmission)?;
    }
    incident.add_limits(report.limitations);
    Ok(incident)
}

/// A concurrent reservation may be inspected, but is not a cause of the
/// original request waiting for its client to consume results.
pub(crate) fn output_wait<N: NativeSessionDetails, L: ActivityLock>(
    report: OutputGrantRetentionReport,
    rows: &[RecordedGrant<'_, RequestPoint<N, L>>],
) -> Result<IncidentExplanation> {
    let mut incident =
        IncidentExplanation::words(DerivedClaimKind::Observed, &report.summary, &report.investigation, &report.verify);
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

fn append_peers<N: NativeSessionDetails, L: ActivityLock>(
    incident: &mut IncidentExplanation,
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
        let seen = |roles: &[Role]| {
            let roles = roles.iter().copied();
            DerivedParticipant::from_activity(request, roles, &grant.observed_at, None, receipt.clone())
        };
        let holds = |roles| seen(roles).holding(reserved(grant));
        let peer = match symptom {
            // It has memory, and the original request waits for its client.
            Symptom::ClientOutput => seen(&[Role::Context]),
            Symptom::MemoryAdmission => {
                // Its client doesn't read, so nothing it does will give the memory back.
                let keeps = peer.mechanism == Some(MemoryParticipantMechanism::ReservationDuringClientOutputWait);
                let peer = holds(if keeps { &[Role::Contributor, Role::Holder] } else { &[Role::Contributor] });
                match grant.observed_statement() {
                    Some(_) => peer.supported(&DerivedStatementSupport::HeldScarceResource),
                    None => peer,
                }
            }
        };
        incident.participants.add(peer)?;
    }
    Ok(())
}

/// What the server reserved for the request, of all the memory that its semaphore had given out or could still give.
fn reserved<R>(grant: &ExecutionGrantObservation<R>) -> DerivedHolding {
    let bytes = |kibibytes: u64| Counter::new(kibibytes.saturating_mul(1024));
    let Some(amount) = grant.granted_kibibytes else { return DerivedHolding::NotMeasured };
    let total = grant.resource_observation.as_ref().and_then(|whole| {
        let free: i64 = whole.available_kibibytes.as_deref()?.parse().ok()?;
        whole.granted_kibibytes?.get().checked_add_signed(free)
    });
    DerivedHolding::Measured(HeldAmount::new(bytes(amount.get()), total.map(bytes), HeldUnit::Bytes))
}

#[cfg(test)]
mod tests;
