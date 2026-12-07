//! Bind execution-reservation observations to the owner's pure request-memory interpreter.
use crate::{
    MaintenanceClassification, MaintenanceKind, MemoryGrantAdmission, MemoryParticipantExplanation,
    MemoryParticipantMechanism, MemoryParticipantReference, MemoryParticipantsReport, SourceOutcome,
    maintenance::classify_maintenance_for_grammar,
    telemetry::{ExecutionGrantObservation, NativeReadContext},
};
use culprit_model::Result;
use culprit_mssql::request_work::memory::{
    participants::{ReservationMechanism, qualified_participants},
    report::{RequestMemoryAdmission, RequestMemoryEntry, RequestMemoryPresentation, render_participants},
};

pub struct RequestMemoryEvidence<'a> {
    pub context: &'a NativeReadContext,
    pub observations: &'a [&'a ExecutionGrantObservation],
}

/// Scan and archived evidence use the same bounded native observations. Unknown request ownership remains unknown;
/// reserved, used and peak memory are never interchangeable or summed into an inferred database demand.
pub fn explain_in(
    evidence: RequestMemoryEvidence<'_>,
    source: Option<&SourceOutcome>,
    engine: crate::EngineAccess,
) -> Result<MemoryParticipantsReport> {
    engine.require_owner(evidence.context.target.engine())?;
    let profile = engine.profile();
    let cases = qualified_participants(
        evidence.context,
        evidence.observations,
        source,
        |request| request.wait.as_ref()?.native_type.as_deref(),
        |request| request.has_session_generation_authority_for_profile(profile),
    )?;
    let grammar = engine.grammar();
    let presentation = render_participants(evidence.context, evidence.observations, cases, source, |request| {
        classify_maintenance_for_grammar(grammar, request)
            == MaintenanceClassification::Maintenance { kind: MaintenanceKind::IndexRebuild }
    });
    Ok(into_report(presentation))
}

fn into_report(presentation: RequestMemoryPresentation) -> MemoryParticipantsReport {
    MemoryParticipantsReport {
        source_state: presentation.source_state,
        source_reason: presentation.source_reason,
        title: presentation.title,
        summary: presentation.summary,
        limitations: presentation.limitations,
        entries: presentation.entries.into_iter().map(into_entry).collect(),
        admission_resources: presentation.admission_resources.into_iter().map(into_admission).collect(),
    }
}

fn into_entry(entry: RequestMemoryEntry) -> MemoryParticipantExplanation {
    MemoryParticipantExplanation {
        observation_key: entry.observation_key,
        observation_identity: entry.observation_identity,
        mechanism: entry.mechanism.map(|ReservationMechanism::DuringClientOutputWait| {
            MemoryParticipantMechanism::ReservationDuringClientOutputWait
        }),
        qualified_request: entry.qualified_request,
        title: entry.title,
        explanation: entry.explanation,
        investigation: entry.investigation,
        verify: entry.verify,
        grant_admission: entry.grant_admission,
    }
}

fn into_admission(admission: RequestMemoryAdmission) -> MemoryGrantAdmission {
    MemoryGrantAdmission {
        resource: admission.resource,
        participants: admission
            .participants
            .into_iter()
            .map(|participant| MemoryParticipantReference {
                observation_key: participant.observation_key,
                observation_identity: participant.observation_identity,
            })
            .collect(),
    }
}

#[cfg(test)]
pub(crate) mod tests;
