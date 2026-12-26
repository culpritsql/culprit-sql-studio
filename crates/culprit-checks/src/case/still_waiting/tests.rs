use super::super::{
    CaseExplanation, Role, Status,
    tests::{FIRST, LATER, OWN_TRANSACTION, affected, case, edge, head, native, responsible, seen, with},
};
use crate::blocking::made_up_engine::ANYBODY;
use culprit_model::{Counter, i18n::Message};
use culprit_protocol::derived_diagnosis::{
    CaseVerdict,
    explanation::IncidentExplanation,
    participants::{DerivedParticipant, DerivedParticipants, DerivedWaitEdge},
};

const FIVE_MINUTES: u64 = 300_000;

fn waiting(at: &str, end: DerivedParticipant, waiter: DerivedParticipant, elapsed_ms: u64) -> DerivedParticipants {
    let (from, to) = (waiter.id().to_owned(), end.id().to_owned());
    let mut found = case([end, waiter]);
    found.connect(DerivedWaitEdge { observed_at: at.into(), ..edge(&from, &to, elapsed_ms) }).unwrap();
    found.participants
}

/// Session 75 had waited 4 seconds for session 61 when the incident opened. The statement that has the lock is known.
fn opened() -> CaseExplanation {
    let proven = with(head("61"), responsible(native("s"), OWN_TRANSACTION));
    let participants = waiting(FIRST, proven, affected("75"), 4_000);
    let mut answer = CaseExplanation::default();
    answer.add(IncidentExplanation { participants, ..IncidentExplanation::default() }).unwrap();
    answer
}

/// Who held whom up a minute later, and how long that one had waited by then.
fn later(end: &str, waiter: &str, elapsed_ms: u64) -> DerivedParticipants {
    let end = seen(end, Role::HeadBlocker, LATER, Some(false));
    waiting(LATER, end, seen(waiter, Role::Affected, LATER, Some(true)), elapsed_ms)
}

fn judged(later: Option<DerivedParticipants>) -> CaseVerdict {
    let mut answer = opened();
    later.iter().for_each(|later| answer.seen_later(later));
    answer.judge(ANYBODY).verdict
}

fn told(verdict: &CaseVerdict) -> (String, u64) {
    let longest = verdict.impact.waiting.as_ref().unwrap().longest_ms.map(Counter::get).unwrap();
    (verdict.headline.as_ref().map(Message::render).unwrap(), longest)
}

#[test]
fn a_wait_that_goes_on_is_told_with_the_time_at_which_it_was_seen_last() {
    let first = judged(None);
    assert_eq!(told(&first), ("Session 61 kept 1 request waiting. The longest had waited 4.0 s.".into(), 4_000));
    let last = judged(Some(later("61", "75", FIVE_MINUTES)));
    let said = "Session 61 kept 1 request waiting. The longest had waited 5 min.";
    assert_eq!(told(&last), (said.into(), FIVE_MINUTES));
    assert_eq!(last.status, Status::StatementConfirmed, "a poll without any question takes nothing back");
    assert!(last.impact.score > first.impact.score, "a wait of five minutes is worse than one of four seconds");
    let shorter = judged(Some(later("61", "75", 1_000)));
    assert_eq!(told(&shorter).1, 4_000, "what was seen before still happened");
}

/// The request still waits, so the wait has cost that much. But nobody can say that the first one kept it waiting so long.
#[test]
fn a_session_is_never_told_with_a_wait_that_somebody_else_had_gone_on_with() {
    let verdict = judged(Some(later("62", "75", FIVE_MINUTES)));
    let said = "Session 61 kept 1 request waiting. The longest had waited 4.0 s.";
    assert_eq!(told(&verdict), (said.into(), FIVE_MINUTES));
}

#[test]
fn a_later_wait_counts_without_its_blocker_and_never_for_another_request() {
    let mut alone = later("61", "75", FIVE_MINUTES);
    alone.entries.retain(|one| !one.is(Role::HeadBlocker));
    assert!(told(&judged(Some(alone))).0.ends_with("had waited 5 min."), "nobody else is known to hold it up");
    assert_eq!(told(&judged(Some(later("61", "80", FIVE_MINUTES)))), told(&judged(None)));
}
