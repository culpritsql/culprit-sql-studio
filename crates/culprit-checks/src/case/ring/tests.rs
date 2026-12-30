use crate::blocking::made_up_engine::ANYBODY;
use crate::case::{
    Case, JudgedCase, Role, Statement, Status,
    tests::{FIRST, LATER, affected, case, edge, head, look, native, responsible, saved, seen, supported, with},
};
use culprit_model::{derived_diagnosis::DerivedWaitBasis, finding::Confidence};
use culprit_protocol::derived_diagnosis::participants::{
    DerivedParticipant, DerivedStatementProof, DerivedWaitEdge, DerivedWhen,
};

fn member(session: &str) -> DerivedParticipant {
    seen(session, Role::IntermediateBlocker, FIRST, Some(true))
}

/// The session that the server rolled back is a member like every other.
fn victim(session: &str) -> DerivedParticipant {
    let mut entry = affected(session);
    entry.roles[0].roles = [Role::Ended, Role::IntermediateBlocker].into();
    entry
}

fn waiting(entries: impl IntoIterator<Item = DerivedParticipant>, waits: &[(&str, &str, &str)]) -> Case {
    let mut case = case(entries);
    for (waiter, blocker, at) in waits {
        case.connect(DerivedWaitEdge { observed_at: (*at).into(), ..edge(waiter, blocker, 1_000) }).unwrap();
    }
    case
}

fn rings(case: &Case) -> Vec<&str> {
    let entries = case.participants.entries.iter().map(DerivedParticipant::id);
    entries.filter(|id| case.participants.waits_in_ring(id, &DerivedWhen::look(FIRST))).collect()
}

#[test]
fn only_waits_that_lead_back_at_one_moment_are_a_ring() {
    let three = || [member("61"), member("62"), member("63")];
    let ring = [("61", "62", FIRST), ("62", "63", FIRST), ("63", "61", FIRST)];
    assert_eq!(rings(&waiting(three(), &ring)), ["61", "62", "63"]);
    assert!(rings(&waiting(three(), &ring[..2])).is_empty(), "a chain has an end");
    let later = [ring[0], ring[1], ("63", "61", LATER)];
    assert!(rings(&waiting(three(), &later)).is_empty(), "the two waits weren't there together");
    // Whoever waits for a member isn't one, and it doesn't keep the search from ending.
    let outside = waiting(
        [affected("60"), member("61"), member("62")],
        &[("60", "61", FIRST), ("61", "62", FIRST), ("62", "61", FIRST)],
    );
    assert_eq!(rings(&outside), ["61", "62"]);
}

fn told(judged: &JudgedCase) -> String {
    judged.verdict.headline.as_ref().map(saved).unwrap()
}

#[test]
fn a_ring_is_told_in_the_order_in_which_each_waited_for_the_next() {
    let two = waiting([victim("62"), member("61")], &[("62", "61", FIRST), ("61", "62", FIRST)]);
    assert_eq!(
        told(&two.judge(ANYBODY)),
        "These two statements waited for each other, so neither could go on. They belong to Session 62 and Session 61."
    );
    // The case has 61 before 63, and 62 waited for 63.
    let three = waiting(
        [victim("62"), member("61"), member("63")],
        &[("61", "62", FIRST), ("62", "63", FIRST), ("63", "61", FIRST)],
    );
    assert_eq!(
        told(&three.judge(ANYBODY)),
        "These three statements waited for each other in a circle, so none could go on. They belong to Session 62, Session 63 \
         and Session 61."
    );
}

/// A server can find several deadlocks at once. The sentence is about the first ring, so it must not sound like the only one.
#[test]
fn a_second_ring_of_the_same_moment_is_mentioned() {
    let waits = [("62", "61", FIRST), ("61", "62", FIRST), ("64", "63", FIRST), ("63", "64", FIRST)];
    let two_rings = waiting([victim("62"), member("61"), victim("64"), member("63")], &waits);
    let others = "At the same moment, other sessions waited for each other in deadlocks of their own.";
    let said = told(&two_rings.judge(ANYBODY));
    assert!(said.starts_with("These two statements waited for each other") && said.ends_with(others), "{said}");
    // Whoever only waits for a member is in no ring.
    let waits = [("62", "61", FIRST), ("61", "62", FIRST), ("60", "61", FIRST)];
    let one_ring = waiting([victim("62"), member("61"), affected("60")], &waits);
    assert!(!told(&one_ring.judge(ANYBODY)).contains(others));
}

/// A server that reports a deadlock has seen the ring itself. If somebody else puts it together from single waits, one of
/// them can have been over before the next one was read.
#[test]
fn a_ring_is_certain_if_the_server_reported_all_of_it() {
    use DerivedWaitBasis::{DeadlockReport, EngineReported, LockPair};
    for (bases, sure) in [
        ([DeadlockReport, DeadlockReport], Confidence::High),
        ([DeadlockReport, EngineReported], Confidence::Medium),
        ([LockPair, LockPair], Confidence::Medium),
        ([EngineReported, EngineReported], Confidence::Medium),
    ] {
        let mut ring = waiting([victim("62"), member("61")], &[("62", "61", FIRST), ("61", "62", FIRST)]);
        for (wait, basis) in ring.participants.edges.iter_mut().zip(bases) {
            wait.basis = basis;
        }
        let judged = ring.judge(ANYBODY);
        assert_eq!((judged.verdict.status, judged.verdict.confidence.level), (Status::Ring, sure), "{bases:?}");
    }
    // Somebody who waited for a member took no part in it.
    let waits = [("60", "61", FIRST), ("62", "61", FIRST), ("61", "62", FIRST)];
    let mut ring = waiting([affected("60"), victim("62"), member("61")], &waits);
    let members = ring.participants.edges.iter_mut().filter(|wait| wait.waiter != "60");
    members.for_each(|wait| wait.basis = DeadlockReport);
    assert_eq!(ring.judge(ANYBODY).verdict.confidence.level, Confidence::High);
}

/// Whoever had proven something about one of them had proven it for one wait. In a ring that settles nothing.
#[test]
fn neither_a_proof_nor_a_reason_makes_one_member_responsible() {
    let ring = |entry| waiting([entry, member("62")], &[("62", "61", FIRST), ("61", "62", FIRST)]).judge(ANYBODY);
    let proven = responsible(native("s"), DerivedStatementProof::RunningTask);
    for known in [proven, supported("s")] {
        let mut entry = member("61");
        entry.statements = vec![known];
        let judged = ring(entry);
        assert_eq!(judged.verdict.status, Status::Ring);
        let blamed = |known: &Statement| {
            matches!(known, Statement::Responsible { .. } | Statement::Disputed { .. } | Statement::Supported { .. })
        };
        assert!(judged.participants.entries.iter().all(|one| !one.statements.iter().any(blamed)), "{judged:?}");
        assert!(judged.participants.is_valid() && judged.participants.allows(Status::Ring));
        for claimed in [Status::ActorOnly, Status::CandidatesOnly, Status::StatementConfirmed] {
            assert!(!judged.participants.allows(claimed), "a saved answer may not blame a member: {claimed:?}");
        }
    }
}

#[test]
fn what_each_member_waited_with_took_part_no_matter_who_was_rolled_back() {
    let judged = waiting([victim("62"), member("61")], &[("62", "61", FIRST), ("61", "62", FIRST)]).judge(ANYBODY);
    assert_eq!(judged.verdict.status, Status::Ring);
    for entry in &judged.participants.entries {
        let [Statement::InRing { relations, .. }] = entry.statements.as_slice() else { panic!("{entry:?}") };
        assert_eq!(relations[..], [look(FIRST)]);
    }
    let said = judged.verdict.headline.as_ref().map(saved).unwrap();
    assert!(said.contains("Session 61") && said.contains("Session 62"), "{said}");
    assert!(judged.participants.is_valid() && judged.participants.allows(judged.verdict.status));
}

#[test]
fn a_member_without_its_sql_is_known_as_a_member_only() {
    let mut without = [member("61"), member("62")];
    without.iter_mut().for_each(|entry| entry.statements.clear());
    let judged = waiting(without, &[("62", "61", FIRST), ("61", "62", FIRST)]).judge(ANYBODY);
    assert_eq!(judged.verdict.status, Status::Ring);
    let said = "Two sessions waited for each other, so neither could go on: Session 61 and Session 62.";
    assert_eq!(told(&judged), said);
}

#[test]
fn a_statement_of_another_moment_and_who_waits_outside_took_no_part() {
    let mut earlier = member("61");
    let Statement::Current { statement } = &mut earlier.statements[0] else { panic!("what it ran") };
    statement.observed_at = Some(LATER.into());
    let waits = [("60", "61", FIRST), ("61", "62", FIRST), ("62", "61", FIRST)];
    let judged = waiting([affected("60"), earlier, member("62")], &waits).judge(ANYBODY);
    let members: Vec<_> = judged
        .participants
        .entries
        .iter()
        .filter(|entry| entry.statements.iter().any(|known| matches!(known, Statement::InRing { .. })))
        .collect();
    assert_eq!(members.iter().map(|entry| entry.id()).collect::<Vec<_>>(), ["62"]);
}

/// The chain and the ring are two answers of one case. A head whose statement is suspected says more than a ring, and a
/// ring says more than a head of which only the session is known.
#[test]
fn the_headline_names_the_head_beside_a_ring_unless_more_is_known_of_the_ring() {
    for (head, status, named, other) in [
        (with(head("70"), supported("s")), Status::CandidatesOnly, "Session 70", "Session 61"),
        (head("70"), Status::Ring, "Session 61", "Session 70"),
    ] {
        let waits = [("62", "61", FIRST), ("61", "62", FIRST)];
        let judged = waiting([head, member("61"), member("62")], &waits).judge(ANYBODY);
        assert_eq!(judged.verdict.status, status);
        let said = judged.verdict.headline.as_ref().map(saved).unwrap();
        assert!(said.contains(named) && !said.contains(other), "{said}");
    }
}
