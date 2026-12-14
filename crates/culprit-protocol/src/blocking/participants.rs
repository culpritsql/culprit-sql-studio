//! A pending gate, a granted holder and a directly reported wait owner are distinct
//! native roles. Only a sole current request may supply optional statement context.
use super::queue::MetadataQueueEvidence;
use crate::{
    ActivityWaitOwner, BlockingObservation, DiagnosticEvidenceRef,
    activity::{
        ActivityBlockingFocusResult, ActivityFrameEntry, ActivityFrameEvidence, ActivityLock, NativeSessionDetails,
        RequestPoint,
    },
    derived_diagnosis::{
        CachedStatementEvidence, DerivedCaller, DerivedIncidentQuery, DerivedQueryIdentity,
        explanation::IncidentExplanation,
    },
    synthesis_output_budget::incident_queries::deduplicate,
};
use culprit_model::{
    ActivityKey, Result,
    derived_diagnosis::{DerivedCausalRole, DerivedCausalRoleKind},
    error_detail::{CollectionStop, DeliveryProblem},
    plan::{DefinitionPayload, PayloadUnavailable},
};
use serde::Serialize;
use std::collections::BTreeSet;

impl<Session: NativeSessionDetails + Clone + Serialize, Cached: CachedStatementEvidence>
    IncidentExplanation<DerivedIncidentQuery<Session, Cached>>
{
    /// A reported waiter can be absent from an incomplete read. Nothing about
    /// the remaining actors then establishes a relationship to that waiter.
    pub fn with_blocking_roles<Lock: ActivityLock, Source, Resource, Candidate>(
        mut self,
        frame: &ActivityFrameEvidence<'_, RequestPoint<Session, Lock>, Source>,
        result: &ActivityBlockingFocusResult<RequestPoint<Session, Lock>>,
        relationships: &[BlockingObservation],
        queue: &MetadataQueueEvidence<Resource, Candidate>,
    ) -> Result<Self> {
        if !result.observed_locally(frame.context()) {
            return Ok(self);
        }
        let waiter = &result.focus.original.key;
        let Some(row) = frame.row(waiter) else {
            return if frame.read_complete() { Err(CollectionStop::InvalidPage.error()) } else { Ok(self) };
        };
        let receipt = row.reference.ok_or_else(invalid)?;
        let mut gates = BTreeSet::new();
        for case in queue.affecting(waiter) {
            gates.insert(&case.gatekeeper.session);
            let (gate, reference) = observed(frame, &case.gatekeeper)?;
            self.culprits.push(gatekeeper(gate, reference, receipt)?);
            for holder in &case.holders {
                let (point, held) = observed(frame, &holder.actor)?;
                self.add_holder(point, held, reference)?;
            }
        }
        for owner in relationships.iter().filter_map(|edge| edge.identified_owner_of(waiter)) {
            let session = owner.session();
            if session.as_ref().is_some_and(|identity| gates.contains(identity)) {
                continue;
            }
            let caller = match session.as_ref().and_then(|identity| frame.index().sole_session_member(identity)) {
                Some(point) => self.current_context(point, observed(frame, &point.key)?.1)?,
                None => None,
            };
            self.culprits.push(DerivedIncidentQuery::actor(
                vec![receipt.clone()],
                DerivedQueryIdentity::NativeWaitOwner(owner.clone()),
                DerivedCausalRoleKind::NativeBlockingOwner,
                caller,
            )?);
        }
        deduplicate(&mut self.culprits)?;
        deduplicate(&mut self.candidates)?;
        Ok(self)
    }

    fn add_holder<Lock: ActivityLock>(
        &mut self,
        point: &RequestPoint<Session, Lock>,
        held: &DiagnosticEvidenceRef,
        gate: &DiagnosticEvidenceRef,
    ) -> Result<()> {
        let caller = self.current_context(point, held)?;
        let session = &point.key.session;
        self.culprits.push(DerivedIncidentQuery::actor(
            vec![held.clone(), gate.clone()],
            DerivedQueryIdentity::NativeWaitOwner(ActivityWaitOwner::Session {
                id: session.id.clone(),
                generation: Some(session.generation.clone()),
            }),
            DerivedCausalRoleKind::NativeGrantedRelationLockHolder,
            caller,
        )?);
        Ok(())
    }

    fn current_context<Lock: ActivityLock>(
        &mut self,
        point: &RequestPoint<Session, Lock>,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<Option<DerivedCaller<Session>>> {
        if point.key.request.is_some() && point.statement.is_available() {
            self.candidates.push(DerivedIncidentQuery::from_qualified_request(point, reference.clone()));
        }
        DerivedCaller::from_activity(point, reference)
    }
}

fn gatekeeper<Session: Clone, Lock, Cached: CachedStatementEvidence>(
    point: &RequestPoint<Session, Lock>,
    reference: &DiagnosticEvidenceRef,
    waiter: &DiagnosticEvidenceRef,
) -> Result<DerivedIncidentQuery<Session, Cached>> {
    let sql = match &point.statement_identity {
        Some(_) => point.statement.clone(),
        None => DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
    };
    let mut query = DerivedIncidentQuery::from_qualified_statement(point, sql, reference.clone());
    query.causal_role = Some(DerivedCausalRole::new(DerivedCausalRoleKind::NativePendingRelationLockGatekeeper));
    query.evidence.push(waiter.clone());
    query.is_valid().then_some(query).ok_or_else(invalid)
}

fn observed<'a, Row: ActivityFrameEntry, Source>(
    frame: &ActivityFrameEvidence<'a, Row, Source>,
    key: &ActivityKey,
) -> Result<(&'a Row, &'a DiagnosticEvidenceRef)> {
    let row = frame.row(key).ok_or_else(invalid)?;
    Ok((row.observation, row.reference.ok_or_else(invalid)?))
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
