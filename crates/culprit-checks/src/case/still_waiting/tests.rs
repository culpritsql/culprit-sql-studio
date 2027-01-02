use super::super::{
    Case, CaseExplanation, Role, Status,
    tests::{FIRST, LATER, OWN_TRANSACTION, affected, edge, head, native, responsible, seen, with},
};
use crate::blocking::made_up_engine::{ANYBODY, receipt, request};
use culprit_model::{
    Counter, NativeIdentity,
    i18n::Message,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{
    blocking::Contended,
    derived_diagnosis::{
        CaseVerdict,
        explanation::IncidentExplanation,
        participants::{DerivedParticipant, DerivedParticipants, DerivedSharedWait, DerivedWaitCount, DerivedWaitEdge},
    },
};

const FIVE_MINUTES: u64 = 300_000;

fn waiting(at: &str, end: DerivedParticipant, waiter: DerivedParticipant, elapsed_ms: u64) -> DerivedParticipants {
    let mut found = Case::default();
    let [to, from] = [end, waiter].map(|one| found.add(one).unwrap());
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

/// Many wait for one page of memory, and the server only counts them. Those at another page are another queue.
#[test]
fn a_later_count_belongs_to_the_case_only_if_they_wait_for_the_same() {
    let shared = |page: &str, at: &str, longest_ms: u64| DerivedSharedWait {
        observed_at: at.into(),
        waited_for: Contended::Resource(ObservedWaitResource {
            kind: WaitResourceKind::MemoryPage,
            native: NativeIdentity::new(page),
        }),
        object: None,
        object_seen_at: None,
        object_kind: None,
        being_changed: None,
        by_type: vec![DerivedWaitCount { wait_type: "shared".into(), waiters: 7 }],
        longest_ms: Some(Counter::new(longest_ms)),
        evidence: vec![receipt(&request("75"))],
    };
    let longest = |later: &str| {
        let mut answer = opened();
        answer.case.share(shared("7", FIRST, 5_000)).unwrap();
        let mut poll = Case::default();
        poll.share(shared(later, LATER, FIVE_MINUTES)).unwrap();
        answer.seen_later(&poll.participants);
        told(&answer.judge(ANYBODY).verdict).1
    };
    assert_eq!((longest("7"), longest("8")), (FIVE_MINUTES, 5_000));
}
