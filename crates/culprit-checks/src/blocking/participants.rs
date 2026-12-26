//! Who took part in the wait of one request: everybody whom the waits of its reading connect, and for a queue behind a
//! pending lock also who stood in front and who held the lock.
use super::taking_part::{SeenAt, taking_part};
use culprit_model::{
    ActivityKey, Result,
    blocking::MetadataQueueHolder,
    derived_diagnosis::{DerivedParticipantRole as Role, DerivedWaitBasis},
    error_detail::{CollectionStop, DeliveryProblem},
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    activity::{
        ActivityBlockingFocusResult, ActivityFrameEvidence, ActivityLock, BlockingClosureDescription,
        BlockingClosureStatus, NativeSessionDetails, RequestPoint,
    },
    blocking::{
        BlockingClassifier,
        queue::{MetadataQueueCascade, MetadataQueueEvidence},
    },
    derived_diagnosis::participants::{
        DerivedParticipant, DerivedParticipants, DerivedStatementProof, DerivedWaitBlocker, DerivedWaitEdge,
    },
};

/// An incomplete reading can miss the request that waits. Then nothing says how the others relate to it, so none of them
/// is named.
pub(crate) fn around_the_waiter<N, L, Source, Resource, Candidate>(
    frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    result: &ActivityBlockingFocusResult<RequestPoint<N, L>>,
    queue: &MetadataQueueEvidence<Resource, Candidate>,
    classifier: &impl BlockingClassifier,
) -> Result<DerivedParticipants>
where
    N: NativeSessionDetails + Clone,
    L: ActivityLock + Clone,
{
    if !result.observed_locally(frame.context()) {
        return Ok(DerivedParticipants::default());
    }
    let read_complete = frame.read_complete();
    let seen = SeenAt { sees_every_waiter: came_to_every_end(&result.closure, read_complete), ..frame.into() };
    named(&seen, &result.focus.original.key, queue, read_complete, classifier)
}

/// This read follows the waits from one request on and never lists the other sessions. Once it came to every end, it has
/// seen what each blocker of this request waited for.
pub(crate) fn came_to_every_end(closure: &BlockingClosureDescription, read_complete: bool) -> bool {
    read_complete && closure.status == BlockingClosureStatus::Observed
}

fn named<N: NativeSessionDetails + Clone, L: ActivityLock + Clone, Resource, Candidate>(
    seen: &SeenAt<'_, '_, RequestPoint<N, L>>,
    waiter: &ActivityKey,
    queue: &MetadataQueueEvidence<Resource, Candidate>,
    read_complete: bool,
    classifier: &impl BlockingClassifier,
) -> Result<DerivedParticipants> {
    if !seen.index.by_key().contains_key(waiter) {
        let missing = if read_complete { Err(CollectionStop::InvalidPage.error()) } else { Ok(()) };
        return missing.map(|()| DerivedParticipants::default());
    }
    let mut taken = taking_part(seen, waiter, None, classifier)?;
    for cascade in queue.affecting(waiter) {
        Queue { seen, cascade }.add_to(&mut taken, waiter)?;
    }
    Ok(taken)
}

/// One request waits for a lock, and others stand in line behind it. It holds nothing yet.
struct Queue<'q, 'f, 'a, N, L, Resource> {
    seen: &'q SeenAt<'f, 'a, RequestPoint<N, L>>,
    cascade: &'q MetadataQueueCascade<Resource>,
}

impl<'a, N: NativeSessionDetails + Clone, L: ActivityLock, Resource> Queue<'_, '_, 'a, N, L, Resource> {
    fn add_to(&self, taken: &mut DerivedParticipants, waiter: &ActivityKey) -> Result<()> {
        let (first, receipt) = self.cited(&self.cascade.gatekeeper)?;
        let proof = [receipt.clone(), self.cited(waiter)?.1.clone()];
        let mut gate = self.participant(first, Role::IntermediateBlocker, Some(true), receipt);
        // It waited itself, and its own request is also what the others stood behind.
        let own = gate.own_look();
        gate = gate.responsible(&own, &DerivedStatementProof::QueuedRequest, &proof)?;
        let gate = taken.add(gate)?;
        for holder in &self.cascade.holders {
            let (row, held) = self.cited(&holder.actor)?;
            let id = taken.add(self.participant(row, Role::Holder, None, held))?;
            taken.connect(self.edge(&gate, id, holder, [receipt.clone(), held.clone()]))?;
        }
        Ok(())
    }

    fn cited(&self, key: &ActivityKey) -> Result<(&'a RequestPoint<N, L>, &'a DiagnosticEvidenceRef)> {
        let row = self.seen.index.by_key().get(key).copied();
        row.zip(self.seen.receipts.get(key).copied()).ok_or_else(|| DeliveryProblem::Integrity.error())
    }

    fn participant(
        &self,
        row: &RequestPoint<N, L>,
        role: Role,
        waited: Option<bool>,
        receipt: &DiagnosticEvidenceRef,
    ) -> DerivedParticipant {
        DerivedParticipant::from_activity(row, [role], self.seen.at, waited, receipt.clone())
    }

    fn edge(
        &self,
        gate: &str,
        holder: String,
        held: &MetadataQueueHolder,
        evidence: [DiagnosticEvidenceRef; 2],
    ) -> DerivedWaitEdge {
        DerivedWaitEdge {
            waiter: gate.into(),
            blocker: DerivedWaitBlocker::Participant { id: holder },
            observed_at: self.seen.at.into(),
            wait_type: None,
            mode: Some(self.cascade.requested_mode.clone()),
            held_mode: (!held.granted_modes.is_empty()).then(|| held.granted_modes.join(", ")),
            resource: None,
            object: self.cascade.object_label.clone(),
            object_kind: None,
            being_changed: None,
            index: None,
            elapsed_ms: None,
            basis: DerivedWaitBasis::LockPair,
            evidence: evidence.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{came_to_every_end, named};
    use crate::{
        blocking::{
            SeenAt,
            made_up_engine::{
                ANYBODY, ENGINE, Point, focus_on, idle_session, index, receipt, request, session_owner, waits_on,
            },
        },
        case::Case,
    };
    use culprit_model::{
        ActivityKey,
        blocking::{MetadataQueueAffected, MetadataQueueHolder, MetadataQueueStatus},
        derived_diagnosis::{DerivedAttributionStatus as Status, DerivedParticipantRole as Role, DerivedWaitBasis},
        plan::ActivityClient,
    };
    use culprit_protocol::{
        DiagnosticEvidenceRef,
        activity::{ActivityIndex, BlockingClosureStatus},
        blocking::queue::{MetadataQueueCascade, MetadataQueueEvidence},
        derived_diagnosis::participants::{
            DerivedParticipant, DerivedParticipantStatement as Statement, DerivedParticipants,
        },
    };
    use std::collections::BTreeMap;

    const AT: &str = "2026-11-13T11:00:00.1Z";

    type Queue = MetadataQueueEvidence<(), ()>;

    /// Everybody in a reading of these rows, around the wait of the first point.
    fn around(rows: &[Point], waiter: &Point, queue: &Queue, read_complete: bool) -> Option<DerivedParticipants> {
        around_in(&index(rows), rows, waiter, queue, read_complete)
    }

    fn around_in(
        index: &ActivityIndex<'_, Point>,
        rows: &[Point],
        waiter: &Point,
        queue: &Queue,
        read_complete: bool,
    ) -> Option<DerivedParticipants> {
        let cited: Vec<_> = rows.iter().map(|row| (row.key.clone(), receipt(row))).collect();
        let receipts: BTreeMap<ActivityKey, &DiagnosticEvidenceRef> =
            cited.iter().map(|(key, receipt)| (key.clone(), receipt)).collect();
        let seen = SeenAt::new(index, &receipts, AT, true);
        named(&seen, &waiter.key, queue, read_complete, &ENGINE).ok()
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

    /// The case as a reader gets it, in which a session that was named twice is one participant.
    fn judged(taken: DerivedParticipants) -> (DerivedParticipants, Status) {
        let mut case = Case::default();
        case.merge(taken).unwrap();
        let judged = case.judge(ANYBODY);
        (judged.participants, judged.verdict.status)
    }

    fn session<'a>(taken: &'a DerivedParticipants, id: &str) -> &'a DerivedParticipant {
        let is_it = |one: &&DerivedParticipant| one.actor.as_ref().and_then(|actor| actor.session()).unwrap().id == id;
        taken.entries.iter().find(is_it).unwrap()
    }

    #[test]
    fn the_session_that_the_server_names_is_the_head_and_its_statement_is_only_context() {
        for owner in [request("43"), idle_session("43")] {
            let rows = [blocked_by(&owner), owner];
            let (taken, status) = judged(around(&rows, &rows[0], &no_queue(), true).unwrap());
            let head = session(&taken, "43");
            assert!(head.is(Role::HeadBlocker));
            assert!(head.statements.iter().all(|statement| matches!(statement, Statement::Current { .. })));
            assert_eq!(head.statements.is_empty(), rows[1].idle);
            assert_eq!(status, Status::ActorOnly);
        }
    }

    /// The read of one chain is never a read of all sessions, so it has to say itself whether it is complete.
    #[test]
    fn only_a_read_that_came_to_the_end_of_the_chain_names_its_head() {
        let owner = request("43");
        let rows = [blocked_by(&owner), owner];
        for (status, read_complete, role) in [
            (BlockingClosureStatus::Observed, true, Role::HeadBlocker),
            (BlockingClosureStatus::Observed, false, Role::LastKnownBlocker),
            (BlockingClosureStatus::DepthLimit, true, Role::LastKnownBlocker),
        ] {
            let mut result = focus_on(&rows[0]);
            result.closure.status = status;
            let receipts = rows.each_ref().map(receipt);
            let receipts = rows.iter().zip(&receipts).map(|(row, receipt)| (row.key.clone(), receipt)).collect();
            let sees_every_waiter = came_to_every_end(&result.closure, read_complete);
            let rows_by_key = index(&rows);
            let seen = SeenAt::new(&rows_by_key, &receipts, AT, sees_every_waiter);
            let taken = named(&seen, &rows[0].key, &no_queue(), read_complete, &ENGINE).unwrap();
            assert!(session(&taken, "43").is(role), "{status:?} {read_complete}");
        }
    }

    #[test]
    fn a_session_with_two_requests_shows_its_client_and_the_statement_of_neither() {
        let mut owner = request("43");
        owner.client = Some(ActivityClient { application: None, user: Some("app".into()), host: None });
        let waiter = blocked_by(&owner);
        let mut peer = owner.clone();
        peer.key.request.as_mut().unwrap().id = "2".into();
        let alone = around(&[waiter.clone(), owner.clone()], &waiter, &no_queue(), true).unwrap();
        assert!(session(&alone, "43").client.is_some());
        let shared = around(&[waiter.clone(), owner, peer], &waiter, &no_queue(), true).unwrap();
        let shared = session(&shared, "43");
        assert_eq!(shared.client, session(&alone, "43").client);
        assert!(shared.statements.is_empty());
    }

    #[test]
    fn a_session_whose_rows_contradict_each_other_is_named_and_not_blamed() {
        let owner = request("43");
        let rows = [blocked_by(&owner), owner];
        let unproven = ActivityIndex::with_authority(&rows, |row| row.key.session.id != "43").unwrap();
        let taken = around_in(&unproven, &rows, &rows[0], &no_queue(), true).unwrap();
        assert!(session(&taken, "43").statements.is_empty());
        assert_eq!(judged(taken).1, Status::Unestablished);
    }

    #[test]
    fn a_waiter_that_the_reading_lacks_is_an_error_only_if_the_reading_was_complete() {
        let owner = request("43");
        let waiter = blocked_by(&owner);
        assert!(around(std::slice::from_ref(&owner), &waiter, &no_queue(), true).is_none());
        assert!(around(&[owner], &waiter, &no_queue(), false).unwrap().is_empty());
    }

    /// 42 stands behind 44, which waits for the lock that 43 has.
    fn rows_of_a_queue() -> ([Point; 3], Queue) {
        let holder = request("43");
        let mut gate = request("44");
        waits_on(&mut gate, vec![session_owner(&holder)]);
        let mut waiter = request("42");
        waits_on(&mut waiter, vec![session_owner(&gate), session_owner(&holder)]);
        let queue = queue(vec![MetadataQueueCascade {
            key: "case".into(),
            observed_at: AT.into(),
            resource: (),
            object_label: Some("orders".into()),
            gatekeeper: gate.key.clone(),
            requested_mode: "CUSTOM_WRITE".into(),
            holders: vec![MetadataQueueHolder {
                actor: holder.key.clone(),
                granted_modes: vec!["CUSTOM_READ".into(), "CUSTOM_KEEP".into()],
            }],
            affected: vec![MetadataQueueAffected { actor: waiter.key.clone(), requested_mode: "CUSTOM_READ".into() }],
        }]);
        ([waiter, gate, holder], queue)
    }

    #[test]
    fn the_request_in_front_is_responsible_for_the_queue_and_the_holder_for_nothing_it_runs() {
        let (rows, queue) = rows_of_a_queue();
        let [waiter, gate, holder] = &rows;
        let (taken, status) = judged(around(&rows, waiter, &queue, true).unwrap());
        assert_eq!(taken.entries.len(), 3, "nobody is listed twice");
        let front = session(&taken, "44");
        assert!(front.is(Role::IntermediateBlocker));
        let proofs: Vec<_> = front
            .statements
            .iter()
            .filter_map(|statement| match statement {
                Statement::Responsible { statement } => Some(statement.evidence().to_vec()),
                _ => None,
            })
            .collect();
        assert_eq!(proofs, [vec![receipt(gate), receipt(waiter)]]);
        let held = session(&taken, "43");
        assert!(held.is(Role::Holder) && held.is(Role::HeadBlocker));
        assert!(matches!(held.statements.as_slice(), [Statement::Current { .. }]));
        assert_eq!(status, Status::ActorOnly, "who stood in front isn't why the holder had the lock");

        let pairs: Vec<_> = taken.edges.iter().filter(|edge| edge.waiter == front.id()).collect();
        let [edge] = pairs.as_slice() else { panic!("one wait is listed once: {pairs:?}") };
        assert_eq!(edge.basis, DerivedWaitBasis::LockPair);
        assert_eq!(edge.blocker_id(), Some(held.id()));
        assert_eq!(
            (edge.mode.as_deref(), edge.held_mode.as_deref()),
            (Some("CUSTOM_WRITE"), Some("CUSTOM_READ, CUSTOM_KEEP"))
        );
        assert_eq!(edge.object.as_deref(), Some("orders"));
        assert_eq!(edge.wait_type.as_deref(), Some("ROW_LOCK"), "the server's own row says how it waited");
        // The row of the one who waits stands with its session, and the wait keeps the row that shows the holder.
        assert_eq!(taken.waiter_rows(edge).collect::<Vec<_>>(), [&receipt(gate)]);
        assert_eq!(edge.evidence, [receipt(holder)]);
    }

    #[test]
    fn a_statement_that_the_server_did_not_name_is_not_responsible_for_the_queue() {
        let (mut rows, queue) = rows_of_a_queue();
        rows[1].statement_identity = None;
        let (taken, _) = judged(around(&rows, &rows[0], &queue, true).unwrap());
        let statements = &session(&taken, "44").statements;
        assert!(!statements.is_empty());
        assert!(!statements.iter().any(|statement| matches!(statement, Statement::Responsible { .. })));
    }

    #[test]
    fn a_queue_in_front_of_somebody_else_adds_nobody() {
        let (rows, queue) = rows_of_a_queue();
        let taken = around(&rows, &rows[2], &queue, true).unwrap();
        assert!(!taken.entries.iter().any(|entry| entry.is(Role::Holder)));
    }
}
