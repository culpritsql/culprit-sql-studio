//! Thin Core wrapper binding SQL Server execution-grant participants to `MemoryParticipantMechanism`.
use crate::{
    MemoryParticipantMechanism, SourceOutcome,
    telemetry::{
        ActivityKey, ActivityObservation, DefinitionPayload, ExecutionGrantObservation, NativeIdentity,
        NativeReadContext,
    },
};
use culprit_model::Result;
pub use culprit_mssql::request_work::memory::participants::{
    AdmissionRelation, AdmissionShortfall, ReservationMechanism, has_shared_admission_scope,
};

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
    pub(crate) fn has_shared_admission_scope(&self) -> bool {
        self.0.has_shared_admission_scope()
    }
    pub(crate) fn admission_relation(&self) -> Option<AdmissionRelation<'a>> {
        self.0.admission_relation()
    }
}

pub(crate) fn qualified_participants_in<'a>(
    context: &NativeReadContext,
    observations: &[&'a ExecutionGrantObservation],
    source: Option<&SourceOutcome>,
    engine: crate::EngineAccess,
) -> Result<Vec<Participant<'a>>> {
    engine.require_owner(context.target.engine())?;
    let owner = engine.resolved();
    culprit_mssql::request_work::memory::participants::qualified_participants(
        context,
        observations,
        source,
        |request| request.wait.as_ref()?.native_type.as_deref(),
        |wait| crate::native_spec(owner).native_wait_mechanism(wait),
    )
    .map(|rows| rows.into_iter().map(Participant).collect())
}
