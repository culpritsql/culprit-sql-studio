use super::*;
use culprit_model::{NativePlanIdentity, NativeQueryIdentity, derived_diagnosis::DerivedParticipantRole as Role};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    derived_diagnosis::participants::{DerivedStatementSupport, DerivedWhen},
};

fn receipt(row: &str) -> DiagnosticEvidenceRef {
    crate::blocking::made_up_engine::receipt(&crate::blocking::made_up_engine::request(row))
}

fn query(id: &str) -> NativeQueryIdentity {
    NativeQueryIdentity { query_id: id.into(), qualifiers: Default::default() }
}

fn exact(id: &str, plans: &[(&str, DerivedPlanLink)], row: &str) -> History {
    let plans = plans.iter().map(|(plan, link)| DerivedHistoryPlan {
        identity: NativePlanIdentity { plan_id: (*plan).into(), query: query(id), qualifiers: Default::default() },
        plan_hash: None,
        link: *link,
    });
    History::Exact { query: query(id), plans: plans.collect(), evidence: vec![receipt(row)] }
}

fn family(ids: &[&str]) -> History {
    let queries = ids.iter().map(|id| query(id)).collect();
    History::Family { queries, omitted_queries: 0, evidence: vec![receipt("3")] }
}

fn ambiguous() -> History {
    History::Ambiguous { queries: vec![query("41"), query("42")], omitted_queries: 0, evidence: vec![receipt("4")] }
}

/// One session that ran these statements.
fn case(statements: &[(&str, Option<History>)]) -> DerivedParticipants {
    let mut session = DerivedParticipant::new(None, DerivedWhen::Unknown, [Role::Holder]);
    session.evidence = vec![receipt("1")];
    for (id, history) in statements {
        let support = DerivedStatementSupport::WritesBlockedObject;
        session.statements.push(crate::case::tests::supported_by(id, support, history.clone()));
    }
    let mut case = DerivedParticipants::default();
    case.add(session).unwrap();
    case
}

fn histories(case: &DerivedParticipants) -> Vec<Option<History>> {
    case.entries[0].statements.iter().map(|statement| statement.statement().history.clone()).collect()
}

/// What a case knows of its statement after a read that says `found`, or `None` if that is nothing new.
fn after(known: Option<History>, found: History) -> Option<History> {
    let better = with_later_history(&case(&[("s", known)]), |_, _| Some(found.clone()))?;
    assert!(better.is_valid());
    histories(&better).remove(0)
}

#[test]
fn a_stronger_match_replaces_a_weaker_one_and_never_the_other_way() {
    let nothing = History::NoMatch { captures: vec![receipt("5").capture_ref()] };
    let ranks = [nothing, ambiguous(), family(&["41"]), exact("41", &[], "7")];
    for (at, known) in ranks.iter().enumerate() {
        for (later, found) in ranks.iter().enumerate() {
            let expected = (later > at).then(|| found.clone());
            assert_eq!(after(Some(known.clone()), found.clone()), expected, "{known:?} and then {found:?}");
        }
        assert_eq!(after(None, known.clone()), Some(known.clone()), "nobody had looked before");
    }
}

#[test]
fn every_hour_finds_the_same_query_again_and_that_is_no_news() {
    let known = exact("41", &[("7", DerivedPlanLink::Historical)], "7");
    assert_eq!(after(Some(known.clone()), exact("41", &[("7", DerivedPlanLink::Historical)], "8")), None);
    assert_eq!(after(Some(known.clone()), exact("41", &[("9", DerivedPlanLink::Historical)], "8")), None);
    assert_eq!(after(Some(known.clone()), exact("41", &[], "8")), None);
    // Both can't be right, so the first one stays.
    assert_eq!(after(Some(known), exact("42", &[("7", DerivedPlanLink::Running)], "8")), None);
}

#[test]
fn the_plan_that_ran_is_news_and_so_is_the_first_plan() {
    let first = exact("41", &[("7", DerivedPlanLink::Historical)], "8");
    let Some(History::Exact { plans, evidence, .. }) = after(Some(exact("41", &[], "7")), first.clone()) else {
        panic!("it has a plan now")
    };
    assert_eq!((plans.len(), evidence.len()), (1, 2));

    let ran = exact("41", &[("7", DerivedPlanLink::Running), ("9", DerivedPlanLink::Historical)], "9");
    let Some(History::Exact { plans, .. }) = after(Some(first), ran.clone()) else {
        panic!("it has the plan that ran")
    };
    let links: Vec<_> = plans.iter().map(|plan| (plan.identity.plan_id.as_str(), plan.link)).collect();
    assert_eq!(links, [("7", DerivedPlanLink::Running), ("9", DerivedPlanLink::Historical)]);
    assert_eq!(after(Some(ran.clone()), ran), None);
}

#[test]
fn one_better_statement_is_enough_and_the_others_stay_as_they_were() {
    let before = case(&[("s", Some(family(&["41"]))), ("t", Some(ambiguous())), ("u", None)]);
    let better = with_later_history(&before, |_, statement| {
        let is_first = statement.history == Some(family(&["41"]));
        is_first.then(|| exact("41", &[], "7"))
    });
    assert_eq!(histories(&better.unwrap()), [Some(exact("41", &[], "7")), Some(ambiguous()), None]);
    assert_eq!(with_later_history(&before, |_, _| None), None);
}

#[test]
fn the_engine_is_asked_about_a_statement_together_with_whoever_ran_it() {
    let known = case(&[("s", None)]);
    let asked = std::cell::Cell::new(0);
    with_later_history(&known, |participant, statement| {
        assert_eq!((participant, statement), (&known.entries[0], known.entries[0].statements[0].statement()));
        asked.set(asked.get() + 1);
        None
    });
    assert_eq!(asked.get(), 1);
}
