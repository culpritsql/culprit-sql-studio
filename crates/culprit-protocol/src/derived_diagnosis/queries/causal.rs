//! A causal relationship identifies a participant, not the SQL that acquired the resource.
use super::{CachedStatementEvidence, DerivedCaller, DerivedIncidentQuery, DerivedQueryIdentity};
use crate::derived_diagnosis::validation::valid_prose;
use crate::{DiagnosticEvidenceRef, NativeRecordIdentity, READABLE_SECONDARY_RECOVERY_SOURCE};
use culprit_model::{
    ActivityKey, Result,
    derived_diagnosis::{DerivedCausalRole, DerivedCausalRoleKind},
    error_detail::DeliveryProblem,
    plan::{DefinitionPayload, PayloadUnavailable},
};

impl<Session, Cached: CachedStatementEvidence> DerivedIncidentQuery<Session, Cached> {
    /// Record every receipt before checking the relationship. A holder's proof
    /// requires both the observed owner and the request to which it is related.
    pub fn actor(
        evidence: Vec<DiagnosticEvidenceRef>,
        identity: DerivedQueryIdentity<Cached>,
        kind: DerivedCausalRoleKind,
        caller: Option<DerivedCaller<Session>>,
    ) -> Result<Self> {
        let query = Self {
            causal_role: Some(DerivedCausalRole::new(kind)),
            identity: Some(identity),
            sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            caller,
            evidence,
        };
        query.is_valid().then_some(query).ok_or_else(|| DeliveryProblem::Integrity.error())
    }
}

impl<Session, Cached> DerivedIncidentQuery<Session, Cached> {
    pub(super) fn valid_causal_role(&self) -> bool {
        let Some(role) = &self.causal_role else { return true };
        if !valid_prose(role.explanation.text()) {
            return false;
        }
        match (&role.kind, &self.identity) {
            // This role owns the current pending request, unlike the SQL which acquired an existing lock.
            (
                DerivedCausalRoleKind::NativePendingRelationLockGatekeeper,
                Some(DerivedQueryIdentity::Activity { actor, statement }),
            ) => {
                actor.request.is_some()
                    && (!self.sql.is_available() || statement.is_some())
                    && self.queue_actor() == Some(actor)
            }
            (
                DerivedCausalRoleKind::NativeGrantedRelationLockHolder,
                Some(DerivedQueryIdentity::NativeWaitOwner(owner)),
            ) => {
                !self.sql.is_available()
                    && owner.session().is_some_and(|session| {
                        self.queue_actor()
                            .or_else(|| self.recovery_reader())
                            .is_some_and(|reader| reader.session == session)
                    })
            }
            (DerivedCausalRoleKind::NativeBlockingOwner, Some(DerivedQueryIdentity::NativeWaitOwner(owner))) => {
                !self.sql.is_available()
                    && owner.has_causal_identity()
                    && match self.evidence.as_slice() {
                        [point] => !recovery_sample(point),
                        _ => self
                            .recovery_reader()
                            .is_some_and(|reader| owner.session().as_ref() == Some(&reader.session)),
                    }
            }
            (
                DerivedCausalRoleKind::NativeReportedTaskHolder
                | DerivedCausalRoleKind::AdmissionReservationContributor,
                Some(DerivedQueryIdentity::Activity { actor, statement: None }),
            ) => !self.sql.is_available() && actor.request.is_some(),
            (
                DerivedCausalRoleKind::AssignedWorkerContributor,
                Some(DerivedQueryIdentity::SharedActivity { actor, statement: None, .. }),
            ) => !self.sql.is_available() && actor.request.is_some(),
            _ => false,
        }
    }

    /// The leading row is the actor. The second row is the waiter for a gate,
    /// or the gate for a holder. Both came from one qualified activity frame.
    fn queue_actor(&self) -> Option<&ActivityKey> {
        let [primary, peer] = self.evidence.as_slice() else { return None };
        let (NativeRecordIdentity::Activity(actor), NativeRecordIdentity::Activity(related)) =
            (&primary.native_key, &peer.native_key)
        else {
            return None;
        };
        (actor.session != related.session
            && peer.belongs_to(&primary.capture_ref())
            && self.caller.as_ref().is_none_or(|caller| &caller.evidence == primary))
        .then_some(actor)
    }

    /// A recovery observation is a follow-up to the original read-only request.
    /// The primary receipt covers the native sample, the basis names that reader.
    fn recovery_reader(&self) -> Option<&ActivityKey> {
        let [point, basis] = self.evidence.as_slice() else { return None };
        let NativeRecordIdentity::Activity(reader) = &basis.native_key else { return None };
        (recovery_sample(point) && point.capture != basis.capture && self.caller.is_none() && reader.request.is_some())
            .then_some(reader)
    }
}

fn recovery_sample(point: &DiagnosticEvidenceRef) -> bool {
    matches!(&point.native_key, NativeRecordIdentity::Operational {source, ..} if source == READABLE_SECONDARY_RECOVERY_SOURCE)
}
