use super::*;
use crate::{
    blocking::made_up_engine::{ANYBODY, receipt, request},
    case::{
        CaseExplanation, Originals,
        tests::{affected, case, edge, head},
    },
};
use culprit_model::{
    NativeQueryIdentity, TelemetryInterval,
    workload::{
        RecordedTotals, RecordedWaits,
        family::{FamilyBasis, FamilyMember, RecordedPeriod, RecordedWork, StatementId},
    },
};
use culprit_protocol::derived_diagnosis::{explanation::IncidentExplanation, participants::DerivedHistoryMatch};
use std::collections::{BTreeMap, BTreeSet};

/// The session was seen waiting at 11:00.
const ITS_HOUR: [&str; 2] = ["2026-11-13T10:30:00Z", "2026-11-13T11:30:00Z"];
const THE_NEXT_HOUR: [&str; 2] = ["2026-11-13T11:30:00Z", "2026-11-13T12:30:00Z"];

fn query(id: &str) -> NativeQueryIdentity {
    NativeQueryIdentity { query_id: id.into(), qualifiers: BTreeMap::new() }
}

fn family(ids: &[&str]) -> DerivedHistoryMatch {
    let queries = ids.iter().map(|id| query(id)).collect();
    DerivedHistoryMatch::Family { queries, omitted_queries: 0, evidence: vec![receipt(&request("3"))] }
}

/// Session 75 waited for a lock of session 61, and the history has its statement under these queries.
fn waited(found: Option<DerivedHistoryMatch>) -> CaseExplanation {
    let mut waiter = affected("75");
    if let Some(found) = found {
        waiter.statements[0].found_in_history(found);
    }
    let mut chain = case([head("61"), waiter]);
    chain.connect(edge("75", "61", 1_900)).unwrap();
    let mut said = CaseExplanation::default();
    said.add(IncidentExplanation { participants: chain.participants, ..IncidentExplanation::default() }).unwrap();
    said
}

fn judged(found: Option<DerivedHistoryMatch>) -> DerivedCase {
    let judged = waited(found).judge(ANYBODY);
    DerivedCase::new(judged.verdict, Vec::new(), judged.explanation.participants)
}

fn work(class: WaitClass, ms: f64) -> RecordedWork {
    let waits = RecordedWaits { known_ms: [(class, ms)].into(), unassigned_ms: 0.0 };
    let totals = RecordedTotals { waits: Some(waits), ..RecordedTotals::nothing() };
    RecordedWork { calls: 1_014.0, elapsed_ms: Some(ms + 100.0), totals, ..RecordedWork::nothing() }
}

fn period([from, until]: [&str; 2], work: RecordedWork) -> RecordedPeriod {
    RecordedPeriod::one(TelemetryInterval { native_id: "71".into(), from: from.into(), until: until.into() }, work)
}

/// Every query is a statement of its own here. All others together waited 106 ms.
fn hour(when: [&str; 2], statements: &[(&str, WaitClass, f64)]) -> RankedStatements {
    let mut whole = work(WaitClass::Lock, 106.0);
    statements.iter().for_each(|(_, class, ms)| whole.add(&work(*class, *ms)));
    let statement = |(id, class, ms): &(&str, WaitClass, f64)| StatementFamily {
        id: StatementId::HashAndText { hash: format!("0{id}"), schema: None, text_digest: "0".repeat(64) },
        basis: FamilyBasis::VerifiedDefinition,
        text_digest: Some("0".repeat(64)),
        differs_in: BTreeSet::new(),
        also_in_callers: false,
        members: vec![FamilyMember {
            query: query(id),
            object: None,
            object_lookup: None,
            plans: Vec::new(),
            periods: vec![period(when, work(*class, *ms))],
        }],
        omitted: None,
    };
    RankedStatements {
        whole: vec![period(when, whole)],
        statements: statements.iter().map(statement).collect(),
        omitted: None,
        compared: Vec::new(),
        call_patterns: Vec::new(),
        followed: Vec::new(),
        contended: None,
        growing: None,
    }
}

fn shares(case: &DerivedCase, hour: &RankedStatements) -> Vec<(f64, f64)> {
    let shares = waits_of_its_hour(case, hour, |native| (native == "ROW_LOCK").then_some(WaitClass::Lock));
    assert!(shares.iter().all(|share| share.measure == WorkMeasure::Wait { class: WaitClass::Lock }), "{shares:?}");
    shares.iter().map(|share| (share.own, share.whole)).collect()
}

#[test]
fn the_statement_that_was_seen_waiting_gets_its_part_of_all_such_waits_of_the_hour() {
    let case = judged(Some(family(&["41"])));
    let others = [("41", WaitClass::Lock, 4_849.0), ("42", WaitClass::Lock, 45.0)];
    assert_eq!(shares(&case, &hour(ITS_HOUR, &others)), [(4_849.0, 5_000.0)]);
    // However small it is, because it says that the waits of the hour have another reason.
    assert_eq!(shares(&case, &hour(ITS_HOUR, &[("41", WaitClass::Lock, 1.0)])), [(1.0, 107.0)]);
}

#[test]
fn an_hour_says_nothing_if_it_is_not_known_that_it_has_the_wait() {
    let known = Some(family(&["41"]));
    let waits = |id| [(id, WaitClass::Lock, 4_849.0)];
    assert_eq!(shares(&judged(known.clone()), &hour(THE_NEXT_HOUR, &waits("41"))), [], "nobody was seen waiting");
    assert_eq!(shares(&judged(known.clone()), &hour(ITS_HOUR, &waits("42"))), [], "it didn't run");
    assert_eq!(shares(&judged(None), &hour(ITS_HOUR, &waits("41"))), [], "nobody knows its queries");
    let of_storage = [("41", WaitClass::Storage, 4_849.0)];
    assert_eq!(shares(&judged(known), &hour(ITS_HOUR, &of_storage)), [], "it waited for something else");
    let both = [("41", WaitClass::Lock, 4_849.0), ("42", WaitClass::Lock, 45.0)];
    let either = judged(Some(family(&["41", "42"])));
    assert_eq!(shares(&either, &hour(ITS_HOUR, &both)), [], "one of two statements ran, and nobody knows which");
}

#[test]
fn the_wait_of_a_kind_that_the_engine_does_not_know_is_no_wait_for_a_lock() {
    let hour = hour(ITS_HOUR, &[("41", WaitClass::Lock, 4_849.0)]);
    assert!(waits_of_its_hour(&judged(Some(family(&["41"]))), &hour, |_| None).is_empty());
}

#[test]
fn only_other_numbers_of_this_hour_or_a_later_one_are_news() {
    let mut case = judged(Some(family(&["41"])));
    let of = |when, ms| {
        let hour = hour(when, &[("41", WaitClass::Lock, ms)]);
        let statement = &hour.statements[0];
        vec![hour.share(statement, WorkMeasure::Wait { class: WaitClass::Lock }).unwrap()]
    };
    assert!(!is_news(&case, &[]), "a read without its hour");
    let (first, corrected, next) = (of(ITS_HOUR, 4_000.0), of(ITS_HOUR, 4_849.0), of(THE_NEXT_HOUR, 7.0));
    assert!(is_news(&case, &first));
    case.impact.shares = first.clone();
    assert!(!is_news(&case, &first), "the same hour was read again");
    assert!(is_news(&case, &corrected) && is_news(&case, &next));
    case.impact.shares = next;
    assert!(!is_news(&case, &corrected), "an earlier hour came late");
}

/// The hour says that the statement always waits like this. The people who waited then waited no longer for it.
#[test]
fn a_case_is_not_worse_because_its_statement_had_most_waits_of_the_hour() {
    let first = waited(Some(family(&["41"]))).judge(ANYBODY);
    let mut impact = first.verdict.impact.clone();
    let hour = hour(ITS_HOUR, &[("41", WaitClass::Lock, 4_849.0)]);
    impact.shares = vec![hour.share(&hour.statements[0], WorkMeasure::Wait { class: WaitClass::Lock }).unwrap()];
    let next = CaseExplanation::after(first.explanation, impact.clone(), Originals::SomeAreGone).unwrap();
    assert_eq!(next.judge(ANYBODY).verdict.impact, impact);
}
