//! Project existing native causal roles. A relationship proves neither exclusive cause nor acquiring SQL.
use super::{
    ActivityFrameEvidence, ActivityObservation, BlockingReport, DerivedCaller, DerivedIncidentQuery,
    DerivedQueryIdentity, OriginalProjection, Result, invalid, queries,
};
use crate::evidence::NativeProjection;
use culprit_model::{ActivityKey, locate_error};
use culprit_model::{
    derived_diagnosis::{DerivedCausalRole, DerivedCausalRoleKind},
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::synthesis_output_budget::incident_queries::deduplicate;
use culprit_protocol::{ActivityWaitOwner, DiagnosticEvidenceRef, blocking::participants::Participant};
pub(super) mod mssql;

#[derive(Default)]
pub(super) struct Actors {
    pub culprits: Vec<DerivedIncidentQuery>,
    pub candidates: Vec<DerivedIncidentQuery>,
}

pub(super) fn blocking(
    frame: &ActivityFrameEvidence<'_>,
    report: &BlockingReport,
    result: &crate::telemetry::ActivityBlockingFocusResult,
) -> Result<Actors> {
    let participants = frame.blocking_frame().participants(
        &report.context,
        result,
        &report.relationships,
        &report.metadata_queue.evidence,
    )?;
    let mut actors = Actors::default();
    for participant in participants {
        let culprit = match participant {
            Participant::Gate { gate, waiter } => {
                let (point, reference) = observed(frame, gate)?;
                let mut query = queries::from_qualified_request(point, reference.clone());
                if point.statement_identity.is_none() {
                    query.sql = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
                }
                query.causal_role =
                    Some(DerivedCausalRole::new(DerivedCausalRoleKind::NativePendingRelationLockGatekeeper));
                query.evidence.push(observed(frame, waiter)?.1.clone());
                query
            }
            Participant::Holder { holder, gate } => {
                let (point, reference) = observed(frame, holder)?;
                let owner = ActivityWaitOwner::Session {
                    id: holder.session.id.clone(),
                    generation: Some(holder.session.generation.clone()),
                };
                let mut held = actor(
                    reference.clone(),
                    DerivedQueryIdentity::NativeWaitOwner(owner),
                    DerivedCausalRoleKind::NativeGrantedRelationLockHolder,
                    actors.context(point, reference)?,
                )?;
                held.evidence.push(observed(frame, gate)?.1.clone());
                held
            }
            Participant::Owner { owner, waiter, context } => {
                let caller = if let Some(key) = context {
                    let (point, reference) = observed(frame, key)?;
                    actors.context(point, reference)?
                } else {
                    None
                };
                actor(
                    observed(frame, waiter)?.1.clone(),
                    DerivedQueryIdentity::NativeWaitOwner(owner.clone()),
                    DerivedCausalRoleKind::NativeBlockingOwner,
                    caller,
                )?
            }
        };
        if !culprit.is_valid() {
            return Err(locate_error!(invalid()));
        }
        actors.culprits.push(culprit);
    }
    deduplicate(&mut actors.culprits)?;
    deduplicate(&mut actors.candidates)?;
    Ok(actors)
}

impl Actors {
    fn context(
        &mut self,
        point: &ActivityObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<Option<DerivedCaller>> {
        if point.key.request.is_some() && point.statement.is_available() {
            self.candidates.push(queries::from_qualified_request(point, reference.clone()));
        }
        DerivedCaller::from_activity(point, reference)
    }
}

fn observed<'a>(
    frame: &ActivityFrameEvidence<'a>,
    key: &ActivityKey,
) -> Result<(&'a ActivityObservation, &'a DiagnosticEvidenceRef)> {
    let row = frame.row(key).ok_or_else(|| locate_error!(invalid()))?;
    Ok((row.observation, row.reference.ok_or_else(|| locate_error!(invalid()))?))
}

pub(super) fn actor(
    reference: DiagnosticEvidenceRef,
    identity: DerivedQueryIdentity,
    kind: DerivedCausalRoleKind,
    caller: Option<DerivedCaller>,
) -> Result<DerivedIncidentQuery> {
    let query = DerivedIncidentQuery {
        causal_role: Some(DerivedCausalRole::new(kind)),
        identity: Some(identity),
        sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        caller,
        evidence: vec![reference],
    };
    query.is_valid().then_some(query).ok_or_else(|| locate_error!(invalid()))
}
