//! Thin Core wrapper binding SQL Server execution-grant participants to `MemoryParticipantMechanism`.
use crate::{
    MemoryParticipantMechanism, SourceOutcome,
    telemetry::{
        ActivityKey, ActivityObservation, DefinitionPayload, ExecutionGrantObservation, NativeIdentity,
        NativeReadContext,
    },
};
use culprit_model::Result;
use culprit_mssql::request_work::memory::participants::ReservationMechanism;

pub(crate) struct Participant<'a>(
    culprit_mssql::request_work::memory::participants::Participant<'a, ActivityObservation>,
);

impl<'a> Participant<'a> {
    pub(crate) fn observation(&self) -> &'a ExecutionGrantObservation {
        self.0.observation()
    }
    pub(crate) fn key(&self) -> &str {
        self.0.key()
    }
    pub(crate) fn request(&self) -> Option<&'a ActivityObservation> {
        self.0.request()
    }
    pub(crate) fn current_statement(&self) -> Option<&'a DefinitionPayload> {
        self.0.current_statement()
    }
    pub(crate) fn mechanism(&self) -> Option<MemoryParticipantMechanism> {
        self.0.mechanism().map(|ReservationMechanism::DuringClientOutputWait| {
            MemoryParticipantMechanism::ReservationDuringClientOutputWait
        })
    }
    pub(crate) fn resource(&self) -> Option<&'a NativeIdentity> {
        self.0.resource()
    }
    pub(crate) fn qualified_request(&self) -> Option<&'a ActivityKey> {
        self.0.qualified_request()
    }
}

pub(crate) fn qualified_participants_in<'a>(
    context: &NativeReadContext,
    observations: &[&'a ExecutionGrantObservation],
    source: Option<&SourceOutcome>,
    engine: crate::EngineAccess,
) -> Result<Vec<Participant<'a>>> {
    engine.require_owner(context.target.engine())?;
    let profile = engine.profile();
    culprit_mssql::request_work::memory::participants::qualified_participants(
        context,
        observations,
        source,
        |request| request.wait.as_ref()?.native_type.as_deref(),
        |request| request.has_session_generation_authority_for_profile(profile),
    )
    .map(|rows| rows.into_iter().map(Participant).collect())
}
