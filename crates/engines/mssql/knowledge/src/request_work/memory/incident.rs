//! A reservation and the statement currently running on its request are independent claims.
//! Only peers from the selected participant's qualified admission resource can contribute.
use super::{
    ExecutionGrantObservation, choice, participants::invalid, queue::memory_queue, receipts::RecordedGrant,
    report::RequestMemoryEvidence,
};
use culprit_check_kit::query_memory::{Having, Reservation};
use culprit_model::{
    Counter, NativeIdentity, Result, StateSourceCoverage,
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
    activity::{ActivityLock, NativeSessionDetails, QueryMemory, RequestPoint},
    derived_diagnosis::{
        explanation::IncidentExplanation,
        participants::{DerivedParticipant, DerivedWhen},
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
    engine.require_owner(context.target.engine())?;
    let source = read_outcome(coverage, rows.len(), complete)?;
    let observations = rows.iter().map(|(_, grant)| *grant).collect::<Vec<_>>();
    let mut report = RequestMemoryEvidence { context, observations: &observations }.explain_capture(&source)?;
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
        append_peers(&mut incident, &report, selected, rows, Symptom::MemoryAdmission { coverage })?;
    }
    incident.add_limits(report.limitations);
    Ok(incident)
}

pub fn explain_recorded<Source: crate::facts::snapshot::OwnSource>(
    description: &Source,
    affected: &str,
    coverage: &StateSourceCoverage,
    complete: bool,
    entries: &[(culprit_protocol::DiagnosticEvidenceRef, &Source::Row)],
    engine: EngineAccess,
) -> Result<IncidentExplanation> {
    let context = super::recorded_context(description)?;
    let grants = super::receipts::recorded_grants(entries)?;
    reservations(affected, &context, coverage, complete, &grants, engine)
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

enum Symptom<'a> {
    MemoryAdmission { coverage: &'a StateSourceCoverage },
    ClientOutput,
}

fn append_peers<N: NativeSessionDetails, L: ActivityLock>(
    incident: &mut IncidentExplanation,
    report: &MemoryParticipantsReport,
    affected: &MemoryParticipantExplanation,
    rows: &[RecordedGrant<'_, RequestPoint<N, L>>],
    symptom: Symptom<'_>,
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
    let mut having = Vec::new();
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
        incident.participants.add(match symptom {
            // It has memory, and the original request waits for its client.
            Symptom::ClientOutput => seen(&[Role::Context]),
            Symptom::MemoryAdmission { .. } => {
                let sends = peer.mechanism == Some(MemoryParticipantMechanism::ReservationDuringClientOutputWait);
                let had = reservation(grant, resource)
                    .ok_or_else(invalid)?
                    .waiting_for_client(sends)
                    .of_shown_statement(grant.observed_statement().is_some());
                let peer = had.show_on(seen(had.roles()));
                having.push(had);
                peer
            }
        })?;
    }
    if let (Symptom::MemoryAdmission { coverage }, Some((_, first))) = (symptom, rows.first()) {
        let having = Having {
            when: DerivedWhen::look(&first.observed_at),
            awaited: resource,
            listed: having.iter().collect(),
            left_out: Vec::new(),
            gap: coverage.query_memory.as_ref(),
        };
        having.count_in(&mut incident.participants);
    }
    Ok(())
}

/// What the server reserved for the request, of all the memory that its semaphore had given out or could still give.
fn reservation<R>(grant: &ExecutionGrantObservation<R>, awaited: &NativeIdentity) -> Option<Reservation> {
    let bytes = |kibibytes: u64| Counter::new(kibibytes.saturating_mul(1024));
    let total = grant.resource_observation.as_ref().and_then(|whole| {
        let free: i64 = whole.available_kibibytes.as_deref()?.parse().ok()?;
        whole.granted_kibibytes?.get().checked_add_signed(free)
    });
    let queue = grant.resource.clone().map(memory_queue);
    let query = QueryMemory { queue, reserved_bytes: bytes(grant.granted_kibibytes?.get()) };
    Reservation::of(awaited, &[query], total.map(bytes))
}

#[cfg(test)]
mod tests;
