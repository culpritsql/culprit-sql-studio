use crate::blocking::made_up_engine::ANYBODY;
use crate::case::{
    Case, Role, Statement, Status,
    tests::{FIRST, LATER, affected, case, edge, head, look, seen, supported, with},
};
use culprit_model::i18n::Message;
use culprit_protocol::derived_diagnosis::participants::{
    DerivedParticipant, DerivedStatementSupport, DerivedWaitEdge, DerivedWhen,
};

fn member(session: &str) -> DerivedParticipant {
    seen(session, Role::IntermediateBlocker, FIRST, Some(true))
}

/// The session that the server rolled back is a member like every other.
fn victim(session: &str) -> DerivedParticipant {
    let mut entry = affected(session);
    entry.roles[0].roles.insert(Role::IntermediateBlocker);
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

#[test]
fn what_each_member_waited_with_is_a_candidate_no_matter_who_was_rolled_back() {
    let judged = waiting([victim("62"), member("61")], &[("62", "61", FIRST), ("61", "62", FIRST)]).judge(ANYBODY);
    assert_eq!(judged.verdict.status, Status::CandidatesOnly);
    for entry in &judged.participants.entries {
        let [Statement::Supported { support, .. }] = entry.statements.as_slice() else { panic!("{entry:?}") };
        let [reason] = support.as_slice() else { panic!("{support:?}") };
        assert_eq!((&reason.why, &reason.relations[..]), (&DerivedStatementSupport::WaitedInRing, &[look(FIRST)][..]));
    }
    let said = judged.verdict.headline.as_ref().map(Message::render).unwrap();
    assert!(said.contains("Session 61") && said.contains("Session 62"), "{said}");
    assert!(judged.participants.is_valid() && judged.participants.allows(judged.verdict.status));
}

#[test]
fn a_member_without_its_sql_is_known_as_a_member_only() {
    let mut without = [member("61"), member("62")];
    without.iter_mut().for_each(|entry| entry.statements.clear());
    let judged = waiting(without, &[("62", "61", FIRST), ("61", "62", FIRST)]).judge(ANYBODY);
    assert_eq!(judged.verdict.status, Status::ActorOnly);
}

#[test]
fn a_statement_of_another_moment_and_who_waits_outside_get_no_support() {
    let mut earlier = member("61");
    let Statement::Current { statement } = &mut earlier.statements[0] else { panic!("what it ran") };
    statement.observed_at = Some(LATER.into());
    let waits = [("60", "61", FIRST), ("61", "62", FIRST), ("62", "61", FIRST)];
    let judged = waiting([affected("60"), earlier, member("62")], &waits).judge(ANYBODY);
    let candidates: Vec<_> = judged
        .participants
        .entries
        .iter()
        .filter(|entry| entry.statements.iter().any(|known| matches!(known, Statement::Supported { .. })))
        .collect();
    assert_eq!(candidates.iter().map(|entry| entry.id()).collect::<Vec<_>>(), ["62"]);
}

/// The chain and the ring are two answers of one case. If as much is known of both, the head is the stronger one.
#[test]
fn the_headline_names_the_head_beside_a_ring_unless_more_is_known_of_the_ring() {
    for (head, named, other) in
        [(with(head("70"), supported("s")), "Session 70", "Session 61"), (head("70"), "Session 61", "Session 70")]
    {
        let waits = [("62", "61", FIRST), ("61", "62", FIRST)];
        let judged = waiting([head, member("61"), member("62")], &waits).judge(ANYBODY);
        assert_eq!(judged.verdict.status, Status::CandidatesOnly);
        let said = judged.verdict.headline.as_ref().map(Message::render).unwrap();
        assert!(said.contains(named) && !said.contains(other), "{said}");
    }
}
