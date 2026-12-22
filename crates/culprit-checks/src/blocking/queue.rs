//! Point-only native queue proof. Display labels, current SQL and wait durations authorize no edge.
use culprit_model::{
    ActivityKey, Digest, Result,
    blocking::{MetadataQueueAffected, MetadataQueueHolder, MetadataQueueIssue, MetadataQueueStatus},
    error_detail::CollectionStop,
    time::canonical_time,
};
use culprit_protocol::{
    activity::{ActivityPoint, ActivitySession, NativeRelationLockEdge},
    blocking::{
        BlockingFrame,
        queue::{MetadataQueueCascade, MetadataQueueEvidence, QueueEdge, QueueLock, QueuePoint},
    },
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

fn point<S, L: QueueLock>(row: &ActivityPoint<S, L>) -> Option<QueuePoint<L::Resource>> {
    let mut points = row.wait.as_ref()?.resources.as_ref()?.iter().filter_map(|resource| {
        let mut point = resource.native.as_deref()?.queue_point()?;
        point.object_label = resource.object.clone();
        Some(point)
    });
    let point = points.next()?;
    points.next().is_none().then_some(point)
}

/// Requests that wait only because another request ahead of them waits for a stronger lock on the same object.
pub fn metadata_queue<S: ActivitySession, L: QueueLock, Candidate>(
    frame: &BlockingFrame<'_, ActivityPoint<S, L>>,
) -> Result<MetadataQueueEvidence<L::Resource, Candidate>> {
    let mut issues = BTreeSet::new();
    if !frame.qualified {
        issues.insert(MetadataQueueIssue::UnqualifiedOriginal);
    }
    if !frame.read_complete {
        issues.insert(MetadataQueueIssue::IncompleteRead);
    }
    let mut cases = BTreeMap::new();
    if issues.is_empty() {
        let points = points(frame, &mut issues);
        for (victim_key, victim) in &points {
            append_cascades(frame, victim_key, victim, &points, &mut cases, &mut issues)?;
        }
    }
    for case in cases.values_mut() {
        case.affected.sort_by(|a, b| a.actor.cmp(&b.actor));
        case.affected.dedup_by(|a, b| a.actor == b.actor);
    }
    let status = if !cases.is_empty() {
        MetadataQueueStatus::Observed
    } else if issues.is_empty() {
        MetadataQueueStatus::NotEstablished
    } else {
        MetadataQueueStatus::Unavailable
    };
    Ok(MetadataQueueEvidence {
        status,
        candidates: vec![],
        cascades: cases.into_values().collect(),
        issues: issues.into_iter().collect(),
    })
}

fn points<S: ActivitySession, L: QueueLock>(
    frame: &BlockingFrame<'_, ActivityPoint<S, L>>,
    issues: &mut BTreeSet<MetadataQueueIssue>,
) -> BTreeMap<ActivityKey, QueuePoint<L::Resource>> {
    let mut points = BTreeMap::new();
    for row in frame.index.by_key().values().filter(|row| row.waiting_on_lock == Some(true)) {
        let issue = match point(row) {
            Some(point) if point.unavailable_issue.is_some() => point.unavailable_issue,
            Some(point) if !point.participant_matches => Some(MetadataQueueIssue::PointChanged),
            Some(point) if !point.snapshot_complete || !point.blockers_complete => {
                Some(MetadataQueueIssue::LockEvidenceLimited)
            }
            Some(point) if point.resource.is_none() => Some(MetadataQueueIssue::UnsupportedResource),
            Some(point) => {
                points.insert(row.key.clone(), point);
                None
            }
            None => Some(MetadataQueueIssue::NativeDetailsNotRecorded),
        };
        if let Some(issue) = issue {
            issues.insert(issue);
        }
    }
    points
}

fn append_cascades<S: ActivitySession, L: QueueLock>(
    frame: &BlockingFrame<'_, ActivityPoint<S, L>>,
    victim_key: &ActivityKey,
    victim: &QueuePoint<L::Resource>,
    points: &BTreeMap<ActivityKey, QueuePoint<L::Resource>>,
    cases: &mut BTreeMap<String, MetadataQueueCascade<L::Resource>>,
    issues: &mut BTreeSet<MetadataQueueIssue>,
) -> Result<()> {
    let Some(victim_row) = qualified_row(frame, victim_key) else {
        issues.insert(MetadataQueueIssue::UnqualifiedParticipant);
        return Ok(());
    };
    for edge in &victim.blockers {
        if !edge_is(edge, NativeRelationLockEdge::PendingOnlyConflict, issues) {
            continue;
        }
        let Some(gate_key) = edge.actor.as_ref().filter(|key| *key != victim_key) else {
            continue;
        };
        if !reported(victim_row, edge) {
            issues.insert(MetadataQueueIssue::PointChanged);
            continue;
        }
        let Some(gate) = points.get(gate_key) else {
            issues.insert(MetadataQueueIssue::NativeDetailsNotRecorded);
            continue;
        };
        let Some(gate_row) = qualified_row(frame, gate_key) else {
            issues.insert(MetadataQueueIssue::UnqualifiedParticipant);
            continue;
        };
        if !same_point(victim, gate) || edge.waiting_mode.as_ref() != gate.requested_mode.as_ref() {
            issues.insert(MetadataQueueIssue::PointChanged);
            continue;
        }
        let holders = holders(frame, gate_row, gate, victim_key, issues);
        if !holders.is_empty() {
            append_case(frame.scope_id, gate_row, gate, (victim_key, victim), holders, cases, issues)?;
        }
    }
    Ok(())
}

fn holders<S: ActivitySession, L: QueueLock>(
    frame: &BlockingFrame<'_, ActivityPoint<S, L>>,
    gate_row: &ActivityPoint<S, L>,
    gate: &QueuePoint<L::Resource>,
    victim: &ActivityKey,
    issues: &mut BTreeSet<MetadataQueueIssue>,
) -> Vec<MetadataQueueHolder> {
    let mut holders = Vec::new();
    for edge in &gate.blockers {
        if !edge_is(edge, NativeRelationLockEdge::GrantedConflict, issues) {
            continue;
        }
        let Some(actor) = edge.actor.as_ref().filter(|key| *key != &gate_row.key && *key != victim) else {
            continue;
        };
        if qualified_row(frame, actor).is_none() {
            issues.insert(MetadataQueueIssue::UnqualifiedParticipant);
            continue;
        }
        if !reported(gate_row, edge) {
            issues.insert(MetadataQueueIssue::PointChanged);
            continue;
        }
        holders
            .push(MetadataQueueHolder { actor: actor.clone(), granted_modes: edge.conflicting_granted_modes.clone() });
    }
    holders.sort_by(|a, b| a.actor.cmp(&b.actor));
    holders.dedup_by(|a, b| a.actor == b.actor);
    holders
}

fn qualified_row<'a, S: ActivitySession, L: QueueLock>(
    frame: &BlockingFrame<'a, ActivityPoint<S, L>>,
    key: &ActivityKey,
) -> Option<&'a ActivityPoint<S, L>> {
    frame.index.sole_session_member(&key.session).filter(|row| row.key == *key)
}

fn append_case<S, L, R: Serialize + Clone>(
    scope_id: &str,
    gate_row: &ActivityPoint<S, L>,
    gate: &QueuePoint<R>,
    victim: (&ActivityKey, &QueuePoint<R>),
    holders: Vec<MetadataQueueHolder>,
    cases: &mut BTreeMap<String, MetadataQueueCascade<R>>,
    issues: &mut BTreeSet<MetadataQueueIssue>,
) -> Result<()> {
    let resource = gate.resource.as_ref().ok_or_else(invalid)?;
    let requested_mode = gate.requested_mode.as_ref().ok_or_else(invalid)?;
    let key = Digest::json(&("metadata-queue-point-v1", scope_id, &gate.observed_at, &gate_row.key, resource))
        .map_err(|_| invalid())?
        .into_string();
    let object_label = gate.object_label.clone();
    let entry = cases.entry(key.clone()).or_insert_with(|| MetadataQueueCascade {
        key,
        observed_at: gate.observed_at.clone(),
        resource: resource.clone(),
        object_label,
        gatekeeper: gate_row.key.clone(),
        requested_mode: requested_mode.clone(),
        holders: holders.clone(),
        affected: Vec::new(),
    });
    if entry.holders != holders {
        issues.insert(MetadataQueueIssue::PointChanged);
        return Ok(());
    }
    entry.affected.push(MetadataQueueAffected {
        actor: victim.0.clone(),
        requested_mode: victim.1.requested_mode.clone().ok_or_else(invalid)?,
    });
    Ok(())
}
fn edge_is(edge: &QueueEdge, expected: NativeRelationLockEdge, issues: &mut BTreeSet<MetadataQueueIssue>) -> bool {
    match edge.relation {
        NativeRelationLockEdge::Unknown => {
            issues.insert(MetadataQueueIssue::UnknownModeOrEdge);
            false
        }
        NativeRelationLockEdge::GrantedAndPendingConflict => {
            issues.insert(MetadataQueueIssue::MixedGrantedAndPending);
            false
        }
        actual => actual == expected,
    }
}
fn reported<S, L>(row: &ActivityPoint<S, L>, edge: &QueueEdge) -> bool {
    !edge.native_owner.session().is_some_and(|owner| owner == row.key.session)
        && row.wait.as_ref().is_some_and(|wait| wait.owners.contains(&edge.native_owner))
}
fn same_point<R: PartialEq>(a: &QueuePoint<R>, b: &QueuePoint<R>) -> bool {
    a.resource == b.resource
        && a.snapshot_rows == b.snapshot_rows
        && a.snapshot_limit == b.snapshot_limit
        && matches!((canonical_time(&a.observed_at),canonical_time(&b.observed_at)), (Ok(a), Ok(b)) if a == b)
        && a.settled_at == b.settled_at
}
fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests {
    use super::metadata_queue;
    use crate::blocking::made_up_engine::{Point, index, request, session_owner, waits_on};
    use culprit_model::{
        ActivityKey,
        blocking::{MetadataQueueIssue as Issue, MetadataQueueStatus as Status},
    };
    use culprit_protocol::{
        ActivityWaitOwner,
        activity::{ActivityIndex, ActivityLock, LockWait, NativeRelationLockEdge as Edge},
        blocking::{
            BlockingFrame,
            queue::{MetadataQueueEvidence, QueueEdge, QueueLock, QueuePoint},
        },
    };

    /// One request's place in the queue for a table, as this engine records it.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Place {
        resource: Option<&'static str>,
        observed_at: &'static str,
        mode: &'static str,
        unavailable: Option<Issue>,
        participant_matches: bool,
        snapshot_rows: u32,
        snapshot_complete: bool,
        blockers_complete: bool,
        blockers: Vec<(ActivityKey, &'static str, Edge)>,
    }

    impl ActivityLock for Place {
        fn is_valid_for_lock(&self, _: &ActivityKey, _: &LockWait<Self>) -> bool {
            true
        }
    }

    impl QueueLock for Place {
        type Resource = &'static str;
        fn queue_point(&self) -> Option<QueuePoint<&'static str>> {
            Some(QueuePoint {
                observed_at: self.observed_at.into(),
                object_label: None,
                settled_at: None,
                participant_matches: self.participant_matches,
                unavailable_issue: self.unavailable,
                resource: self.resource,
                requested_mode: Some(self.mode.into()),
                snapshot_rows: self.snapshot_rows,
                snapshot_limit: 100,
                snapshot_complete: self.snapshot_complete,
                blockers_complete: self.blockers_complete,
                blockers: self
                    .blockers
                    .iter()
                    .map(|(actor, mode, relation)| QueueEdge {
                        actor: Some(actor.clone()),
                        native_owner: ActivityWaitOwner::Session {
                            id: actor.session.id.clone(),
                            generation: Some(actor.session.generation.clone()),
                        },
                        waiting_mode: (*relation != Edge::GrantedConflict).then(|| (*mode).into()),
                        conflicting_granted_modes: vec![(*mode).into()],
                        relation: *relation,
                    })
                    .collect(),
            })
        }
    }

    /// Request `id` waits for a table, behind these requests.
    fn waiting(id: &str, mode: &'static str, blockers: &[(&Point<Place>, &'static str, Edge)]) -> Point<Place> {
        let mut point = request(id);
        waits_on(&mut point, blockers.iter().map(|(blocker, ..)| session_owner(blocker)).collect());
        let place = Place {
            resource: Some("orders"),
            observed_at: "2026-11-13T11:00:00.1Z",
            mode,
            unavailable: None,
            participant_matches: true,
            snapshot_rows: 3,
            snapshot_complete: true,
            blockers_complete: true,
            blockers: blockers.iter().map(|(blocker, mode, edge)| (blocker.key.clone(), *mode, *edge)).collect(),
        };
        point.wait.as_mut().unwrap().resources = Some(vec![LockWait {
            session: id.into(),
            object: Some("shop.orders".into()),
            native: Some(Box::new(place)),
            ..Default::default()
        }]);
        point
    }

    /// 42 wants to read a table. It queues behind 44, which waits to change the table while 43 reads it.
    fn queued() -> [Point<Place>; 3] {
        let holder = request("43");
        let gate = waiting("44", "CHANGE", &[(&holder, "READ", Edge::GrantedConflict)]);
        let victim = waiting("42", "READ", &[(&gate, "CHANGE", Edge::PendingOnlyConflict)]);
        [victim, gate, holder]
    }

    fn place(point: &mut Point<Place>) -> &mut Place {
        point.wait.as_mut().unwrap().resources.as_mut().unwrap()[0].native.as_mut().unwrap()
    }

    type Evidence = MetadataQueueEvidence<&'static str, ()>;

    fn found(rows: &[Point<Place>]) -> Evidence {
        found_in(&index(rows), true, true)
    }

    fn found_in(index: &ActivityIndex<'_, Point<Place>>, qualified: bool, read_complete: bool) -> Evidence {
        metadata_queue(&BlockingFrame { index, scope_id: "scope", qualified, read_complete }).unwrap()
    }

    fn assert_refused(evidence: Evidence, issues: &[Issue], case: &str) {
        assert!(evidence.cascades.is_empty(), "{case}");
        assert_eq!(evidence.issues, issues, "{case}");
        let status = if issues.is_empty() { Status::NotEstablished } else { Status::Unavailable };
        assert_eq!(evidence.status, status, "{case}");
    }

    #[test]
    fn requests_behind_one_pending_lock_form_one_case_with_the_holder_it_waits_for() {
        let [victim, gate, holder] = queued();
        let another = waiting("41", "READ", &[(&gate, "CHANGE", Edge::PendingOnlyConflict)]);
        let rows = [victim, gate, holder, another];
        let evidence = found(&rows);
        assert_eq!((evidence.status, evidence.issues.as_slice()), (Status::Observed, [].as_slice()));
        let [case] = evidence.cascades.as_slice() else { panic!("one case") };
        assert_eq!((&case.gatekeeper, case.requested_mode.as_str()), (&rows[1].key, "CHANGE"));
        assert_eq!((case.resource, case.object_label.as_deref()), ("orders", Some("shop.orders")));
        let [holder] = case.holders.as_slice() else { panic!("one holder") };
        assert_eq!((&holder.actor, holder.granted_modes.as_slice()), (&rows[2].key, ["READ".to_string()].as_slice()));
        let affected: Vec<_> = case.affected.iter().map(|row| (&row.actor, row.requested_mode.as_str())).collect();
        assert_eq!(affected, [(&rows[3].key, "READ"), (&rows[0].key, "READ")]);
        assert_eq!(
            case.key, "63fd996c5b2aa01fd69b744cc766357425e20e13582303d3288412e7c048b3b4",
            "a saved case keeps its key"
        );
    }

    #[test]
    fn a_frame_that_cannot_support_a_conclusion_says_why() {
        let rows = queued();
        assert_refused(found_in(&index(&rows), false, true), &[Issue::UnqualifiedOriginal], "unqualified");
        assert_refused(found_in(&index(&rows), true, false), &[Issue::IncompleteRead], "incomplete");
    }

    #[test]
    fn a_place_that_was_not_fully_read_proves_no_queue() {
        type Change = fn(&mut Place);
        let cases: [(&str, Change, Issue); 6] = [
            (
                "the engine refused",
                |p| p.unavailable = Some(Issue::NativeVisibilityUnavailable),
                Issue::NativeVisibilityUnavailable,
            ),
            ("another request", |p| p.participant_matches = false, Issue::PointChanged),
            ("locks cut short", |p| p.snapshot_complete = false, Issue::LockEvidenceLimited),
            ("blockers cut short", |p| p.blockers_complete = false, Issue::LockEvidenceLimited),
            ("unknown resource", |p| p.resource = None, Issue::UnsupportedResource),
            ("another table", |p| p.resource = Some("customers"), Issue::PointChanged),
        ];
        for (case, change, issue) in cases {
            let mut rows = queued();
            change(place(&mut rows[0]));
            assert_refused(found(&rows), &[issue], case);
        }
        let mut rows = queued();
        let resources = rows[0].wait.as_mut().unwrap().resources.as_mut().unwrap();
        resources.push(resources[0].clone());
        assert_refused(found(&rows), &[Issue::NativeDetailsNotRecorded], "two places at once");
    }

    #[test]
    fn the_queue_needs_a_pending_conflict_and_then_a_granted_one() {
        for (victim, gate, issues) in [
            (Edge::GrantedConflict, Edge::GrantedConflict, [].as_slice()),
            (Edge::PendingOnlyConflict, Edge::PendingOnlyConflict, &[Issue::NativeDetailsNotRecorded]),
            (Edge::GrantedAndPendingConflict, Edge::GrantedConflict, &[Issue::MixedGrantedAndPending]),
            (Edge::PendingOnlyConflict, Edge::Unknown, &[Issue::UnknownModeOrEdge]),
        ] {
            let mut rows = queued();
            place(&mut rows[0]).blockers[0].2 = victim;
            place(&mut rows[1]).blockers[0].2 = gate;
            assert_refused(found(&rows), issues, &format!("{victim:?} then {gate:?}"));
        }
    }

    #[test]
    fn both_places_must_come_from_the_same_moment_and_agree_on_the_gate() {
        type Change = fn(&mut [Point<Place>; 3]);
        let cases: [(&str, Change); 5] = [
            ("a later sample", |rows| place(&mut rows[1]).observed_at = "2026-11-13T11:00:00.15Z"),
            ("another count of locks", |rows| place(&mut rows[1]).snapshot_rows = 4),
            ("another mode", |rows| place(&mut rows[1]).mode = "REBUILD"),
            ("the victim reports nobody", |rows| rows[0].wait.as_mut().unwrap().owners.clear()),
            ("the gate reports nobody", |rows| rows[1].wait.as_mut().unwrap().owners.clear()),
        ];
        for (case, change) in cases {
            let mut rows = queued();
            change(&mut rows);
            assert_refused(found(&rows), &[Issue::PointChanged], case);
        }
        let mut same_moment = queued();
        place(&mut same_moment[1]).observed_at = "2026-11-13T12:00:00.100+01:00";
        assert_eq!(found(&same_moment).status, Status::Observed);
    }

    #[test]
    fn every_participant_needs_a_proven_session() {
        let rows = queued();
        for id in ["42", "43", "44"] {
            let index = ActivityIndex::with_authority(&rows, |row| row.key.session.id != id).unwrap();
            assert_refused(found_in(&index, true, true), &[Issue::UnqualifiedParticipant], id);
        }
    }

    #[test]
    fn a_victim_is_not_its_own_holder_and_two_answers_about_one_gate_are_reported() {
        let [mut victim, mut gate, holder] = queued();
        place(&mut gate).blockers.push((victim.key.clone(), "READ", Edge::GrantedConflict));
        gate.wait.as_mut().unwrap().owners.push(session_owner(&victim));
        let another = waiting("45", "READ", &[(&gate, "CHANGE", Edge::PendingOnlyConflict)]);
        let evidence = found(&[victim.clone(), gate.clone(), holder.clone(), another]);
        assert_eq!((evidence.status, evidence.issues), (Status::Observed, vec![Issue::PointChanged]));
        assert_eq!(evidence.cascades[0].holders.len(), 1);
        assert_eq!(evidence.cascades[0].affected.len(), 1);

        let waits_for_itself = (victim.key.clone(), "CHANGE", Edge::PendingOnlyConflict);
        place(&mut victim).blockers = vec![waits_for_itself];
        assert_refused(found(&[victim, gate, holder]), &[], "a request can't queue behind itself");
    }
}
