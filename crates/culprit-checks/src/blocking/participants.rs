//! A pending gate, a granted holder and a directly reported wait owner are distinct
//! native roles. Only a sole current request may supply optional statement context.
use culprit_model::{
    ActivityKey, Result,
    derived_diagnosis::{DerivedCausalRole, DerivedCausalRoleKind},
    error_detail::{CollectionStop, DeliveryProblem},
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::{
    ActivityWaitOwner, BlockingObservation, DiagnosticEvidenceRef, NativeReadContext,
    activity::{
        ActivityBlockingFocusResult, ActivityFrameEntry, ActivityFrameEvidence, ActivityIndex, ActivityLock,
        NativeSessionDetails, RequestPoint,
    },
    blocking::queue::MetadataQueueEvidence,
    derived_diagnosis::{
        CachedStatementEvidence, DerivedCaller, DerivedIncidentQuery, DerivedQueryIdentity,
        explanation::IncidentExplanation,
    },
    synthesis_output_budget::incident_queries::deduplicate,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// The rows of one checked frame and the receipt that proves each of them.
pub(crate) struct CitedRows<'f, 'a, Row> {
    context: &'f NativeReadContext,
    index: &'f ActivityIndex<'a, Row>,
    receipts: &'f BTreeMap<ActivityKey, &'a DiagnosticEvidenceRef>,
    read_complete: bool,
}

impl<'f, 'a, Row: ActivityFrameEntry, Source> From<&'f ActivityFrameEvidence<'a, Row, Source>>
    for CitedRows<'f, 'a, Row>
{
    fn from(frame: &'f ActivityFrameEvidence<'a, Row, Source>) -> Self {
        Self {
            context: frame.context(),
            index: frame.index(),
            receipts: frame.references(),
            read_complete: frame.read_complete(),
        }
    }
}

impl<'a, Row: ActivityFrameEntry> CitedRows<'_, 'a, Row> {
    fn cited(&self, key: &ActivityKey) -> Result<(&'a Row, &'a DiagnosticEvidenceRef)> {
        let row = self.index.by_key().get(key).ok_or_else(invalid)?;
        Ok((row, self.receipts.get(key).ok_or_else(invalid)?))
    }
}

type Explanation<Session, Cached> = IncidentExplanation<DerivedIncidentQuery<Session, Cached>>;

/// A reported waiter can be absent from an incomplete read. Nothing about
/// the remaining actors then establishes a relationship to that waiter.
pub(crate) fn with_blocking_roles<Session, Cached, Lock, Resource, Candidate>(
    mut explanation: Explanation<Session, Cached>,
    rows: CitedRows<'_, '_, RequestPoint<Session, Lock>>,
    result: &ActivityBlockingFocusResult<RequestPoint<Session, Lock>>,
    relationships: &[BlockingObservation],
    queue: &MetadataQueueEvidence<Resource, Candidate>,
) -> Result<Explanation<Session, Cached>>
where
    Session: NativeSessionDetails + Clone + Serialize,
    Cached: CachedStatementEvidence,
    Lock: ActivityLock,
{
    if !result.observed_locally(rows.context) {
        return Ok(explanation);
    }
    let waiter = &result.focus.original.key;
    if !rows.index.by_key().contains_key(waiter) {
        return if rows.read_complete { Err(CollectionStop::InvalidPage.error()) } else { Ok(explanation) };
    }
    let (_, receipt) = rows.cited(waiter)?;
    let mut gates = BTreeSet::new();
    for case in queue.affecting(waiter) {
        gates.insert(&case.gatekeeper.session);
        let (gate, reference) = rows.cited(&case.gatekeeper)?;
        explanation.culprits.push(gatekeeper(gate, reference, receipt)?);
        for holder in &case.holders {
            let (point, held) = rows.cited(&holder.actor)?;
            add_holder(&mut explanation, point, held, reference)?;
        }
    }
    for owner in relationships.iter().filter_map(|edge| edge.identified_owner_of(waiter)) {
        let session = owner.session();
        if session.as_ref().is_some_and(|identity| gates.contains(identity)) {
            continue;
        }
        let caller = match session.as_ref().and_then(|identity| rows.index.sole_session_member(identity)) {
            Some(point) => current_context(&mut explanation, point, rows.cited(&point.key)?.1)?,
            None => None,
        };
        explanation.culprits.push(DerivedIncidentQuery::actor(
            vec![receipt.clone()],
            DerivedQueryIdentity::NativeWaitOwner(owner.clone()),
            DerivedCausalRoleKind::NativeBlockingOwner,
            caller,
        )?);
    }
    deduplicate(&mut explanation.culprits)?;
    deduplicate(&mut explanation.candidates)?;
    Ok(explanation)
}

fn add_holder<Session: NativeSessionDetails + Clone, Cached: CachedStatementEvidence, Lock: ActivityLock>(
    explanation: &mut Explanation<Session, Cached>,
    point: &RequestPoint<Session, Lock>,
    held: &DiagnosticEvidenceRef,
    gate: &DiagnosticEvidenceRef,
) -> Result<()> {
    let caller = current_context(explanation, point, held)?;
    let session = &point.key.session;
    explanation.culprits.push(DerivedIncidentQuery::actor(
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

fn current_context<Session: NativeSessionDetails + Clone, Cached, Lock: ActivityLock>(
    explanation: &mut Explanation<Session, Cached>,
    point: &RequestPoint<Session, Lock>,
    reference: &DiagnosticEvidenceRef,
) -> Result<Option<DerivedCaller<Session>>> {
    if point.key.request.is_some() && point.statement.is_available() {
        explanation.candidates.push(DerivedIncidentQuery::from_qualified_request(point, reference.clone()));
    }
    DerivedCaller::from_activity(point, reference)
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

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests {
    use super::{CitedRows, Explanation, with_blocking_roles};
    use crate::blocking::made_up_engine::{
        Details, Point, context, focus_on, idle_session, index, receipt, request, session_owner, waits_on,
    };
    use culprit_model::{
        ActivityKey,
        blocking::{MetadataQueueAffected, MetadataQueueHolder, MetadataQueueStatus},
        derived_diagnosis::DerivedCausalRoleKind,
        identity::FocusedRequestMembership,
        plan::ActivityClient,
    };
    use culprit_protocol::{
        DiagnosticEvidenceRef,
        activity::ActivityIndex,
        blocking::queue::{MetadataQueueCascade, MetadataQueueEvidence},
        derived_diagnosis::{CachedStatementEvidence, DerivedQueryIdentity},
    };
    use std::collections::BTreeMap;

    #[derive(Clone, Debug, PartialEq, serde::Serialize)]
    struct NoCachedStatement;
    impl CachedStatementEvidence for NoCachedStatement {
        fn is_valid_statement(&self) -> bool {
            false
        }
    }

    type Roles = culprit_model::Result<Explanation<Details, NoCachedStatement>>;
    type Queue = MetadataQueueEvidence<(), ()>;

    fn receipts(rows: &[Point]) -> Vec<DiagnosticEvidenceRef> {
        rows.iter().map(receipt).collect()
    }

    /// The roles in a frame of these rows, for the wait of the first point.
    fn roles_in(rows: &[Point], waiter: &Point, queue: &Queue, read_complete: bool) -> Roles {
        let (index, receipts) = (index(rows), receipts(rows));
        roles(&index, &receipts, waiter, queue, read_complete)
    }

    fn roles<'a>(
        index: &ActivityIndex<'a, Point>,
        receipts: &'a [DiagnosticEvidenceRef],
        waiter: &Point,
        queue: &Queue,
        read_complete: bool,
    ) -> Roles {
        let receipts: BTreeMap<ActivityKey, _> = receipts
            .iter()
            .filter_map(|receipt| match &receipt.native_key {
                culprit_protocol::NativeRecordIdentity::Activity(key) => Some((key.clone(), receipt)),
                _ => None,
            })
            .collect();
        let context = context();
        let rows = CitedRows { context: &context, index, receipts: &receipts, read_complete };
        with_blocking_roles(Explanation::default(), rows, &focus_on(waiter), &index.blocking_observations(), queue)
    }

    fn no_queue() -> Queue {
        queue(vec![])
    }

    fn queue(cascades: Vec<MetadataQueueCascade<()>>) -> Queue {
        MetadataQueueEvidence { status: MetadataQueueStatus::Observed, candidates: vec![], cascades, issues: vec![] }
    }

    fn blocked_by(owner: &Point) -> Point {
        let mut waiter = request("42");
        waits_on(&mut waiter, vec![session_owner(owner)]);
        waiter
    }

    #[test]
    fn the_reported_owner_is_the_culprit_and_its_statement_is_only_a_candidate() {
        for (owner, statements) in [(request("43"), 1), (idle_session("43"), 0)] {
            let rows = [blocked_by(&owner), owner];
            let found = roles_in(&rows, &rows[0], &no_queue(), true).unwrap();
            let [culprit] = found.culprits.as_slice() else { panic!("one owner is reported") };
            assert_eq!(culprit.causal_role.as_ref().unwrap().kind, DerivedCausalRoleKind::NativeBlockingOwner);
            assert_eq!(culprit.identity, Some(DerivedQueryIdentity::NativeWaitOwner(session_owner(&rows[1]))));
            assert_eq!(culprit.evidence, [receipt(&rows[0])]);
            assert!(!culprit.sql.is_available());
            assert_eq!(found.candidates.len(), statements);
            assert!(found.candidates.iter().all(|query| query.causal_role.is_none()));
        }
    }

    #[test]
    fn an_owner_with_two_requests_or_an_unproven_session_lends_no_statement_or_caller() {
        let mut owner = request("43");
        owner.client = Some(ActivityClient { application: None, user: Some("app".into()), host: None });
        let waiter = blocked_by(&owner);
        let mut peer = owner.clone();
        peer.key.request.as_mut().unwrap().id = "2".into();
        let alone = roles_in(&[waiter.clone(), owner.clone()], &waiter, &no_queue(), true).unwrap();
        assert!(alone.culprits[0].caller.is_some());
        let shared = roles_in(&[waiter.clone(), owner.clone(), peer], &waiter, &no_queue(), true).unwrap();
        assert_eq!(shared.culprits.len(), 1);
        assert!(shared.culprits[0].caller.is_none() && shared.candidates.is_empty());

        let rows = [waiter, owner];
        let unproven = ActivityIndex::with_authority(&rows, |row| row.key.session.id != "43").unwrap();
        let found = roles(&unproven, &receipts(&rows), &rows[0], &no_queue(), true).unwrap();
        assert!(found.culprits.is_empty() && found.candidates.is_empty());
    }

    #[test]
    fn a_waiter_missing_from_the_read_is_an_error_only_when_the_read_was_complete() {
        let owner = request("43");
        let waiter = blocked_by(&owner);
        assert!(roles_in(std::slice::from_ref(&owner), &waiter, &no_queue(), true).is_err());
        let found = roles_in(&[owner], &waiter, &no_queue(), false).unwrap();
        assert!(found.culprits.is_empty() && found.candidates.is_empty());
    }

    #[test]
    fn a_waiter_nobody_observed_names_no_culprit() {
        let owner = request("43");
        let rows = [blocked_by(&owner), owner];
        let (index, receipts, context) = (index(&rows), receipts(&rows), context());
        let receipts = rows.iter().map(|row| row.key.clone()).zip(&receipts).collect();
        let mut result = focus_on(&rows[0]);
        result.membership = FocusedRequestMembership::NotObserved;
        let cited = CitedRows { context: &context, index: &index, receipts: &receipts, read_complete: true };
        let edges = index.blocking_observations();
        let found: Explanation<Details, NoCachedStatement> =
            with_blocking_roles(Explanation::default(), cited, &result, &edges, &no_queue()).unwrap();
        assert!(found.culprits.is_empty() && found.candidates.is_empty());
    }

    #[test]
    fn a_pending_gate_and_the_holder_it_waits_for_each_cite_their_own_relationship() {
        let holder = request("43");
        let mut gate = request("44");
        waits_on(&mut gate, vec![session_owner(&holder)]);
        let mut waiter = request("42");
        waits_on(&mut waiter, vec![session_owner(&gate), session_owner(&holder)]);
        let rows = [waiter, gate, holder];
        let [waiter, gate, holder] = &rows;
        let queue = queue(vec![MetadataQueueCascade {
            key: "case".into(),
            observed_at: "2026-11-13T11:00:00.1Z".into(),
            resource: (),
            object_label: None,
            gatekeeper: gate.key.clone(),
            requested_mode: "CUSTOM_WRITE".into(),
            holders: vec![MetadataQueueHolder { actor: holder.key.clone(), granted_modes: vec![] }],
            affected: vec![MetadataQueueAffected { actor: waiter.key.clone(), requested_mode: "CUSTOM_READ".into() }],
        }]);
        let found = roles_in(&rows, waiter, &queue, true).unwrap();
        let roles: Vec<_> = found
            .culprits
            .iter()
            .map(|query| (query.causal_role.as_ref().unwrap().kind, query.evidence.clone(), query.sql.is_available()))
            .collect();
        use DerivedCausalRoleKind::*;
        assert_eq!(
            roles,
            [
                (NativePendingRelationLockGatekeeper, vec![receipt(gate), receipt(waiter)], true),
                (NativeGrantedRelationLockHolder, vec![receipt(holder), receipt(gate)], false),
                (NativeBlockingOwner, vec![receipt(waiter)], false),
            ],
            "the gate isn't named again as a plain owner"
        );
        assert_eq!(found.candidates.len(), 1, "the holder's current statement is offered once");

        let mut unnamed = rows.clone();
        unnamed[1].statement_identity = None;
        let found = roles_in(&unnamed, &unnamed[0], &queue, true).unwrap();
        assert!(!found.culprits[0].sql.is_available(), "a statement nobody identified isn't the gate's");
    }
}
