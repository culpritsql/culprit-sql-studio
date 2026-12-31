//! Which waiting request gets a follow-up question about compilation.
use super::*;
use crate::{activity::MssqlActivityPoint, test_support::page_waits::writer};
use culprit_model::NativeIdentity;
use culprit_protocol::activity::{ActivityWaitClass, AskedChain, ChainAnswer, ChainMember};

/// Session 42 waits until it may compile its statement.
fn waiting_to_compile() -> ActivityRequestFocus<MssqlActivityPoint> {
    let mut focus = writer().0.waiter.participant;
    focus.original.wait.as_mut().unwrap().class = Some(ActivityWaitClass::CompilationAdmission);
    focus
}

#[test]
fn only_a_request_that_waits_to_compile_is_looked_up() {
    let look_up = |focus: &_| CompilerLookup::for_request(focus, None, &CollectionSubject::Database, None);
    let focus = waiting_to_compile();
    let lookup = look_up(&focus).unwrap();
    assert_eq!(*lookup.origin.as_origin().actor, focus.original.key);
    assert_eq!(lookup.origin.as_origin().statement_identity, focus.statement_identity.as_ref());
    assert!(lookup.shared.is_none() && lookup.ran.is_none());

    let mut elsewhere = focus.clone();
    elsewhere.source = "another-source".into();
    assert!(look_up(&elsewhere).is_err());
    let mut page_wait = focus;
    page_wait.original.wait.as_mut().unwrap().class = None;
    assert!(look_up(&page_wait).is_err());
}

#[test]
fn a_later_read_supports_only_the_request_that_was_seen_waiting() {
    let (focus, context) = (waiting_to_compile(), writer().1);
    let actor = focus.original.clone();
    let result = ActivityCompilationAdmissionFocusResult {
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        source: FocusSourceState::Matched,
        membership: CompilationAdmissionMembership::NotObserved,
        gateways: 0,
        waiters: None,
        focus,
    };
    let source = ACTIVITY_SESSIONS_SOURCE;
    assert!(result.matches_original_request(source, &context, &actor));
    assert!(!result.matches_original_request("another-source", &context, &actor));

    let read = |change: fn(&mut NativeReadContext)| {
        let mut other = context.clone();
        change(&mut other);
        result.matches_original_request(source, &other, &actor)
    };
    assert!(!read(|other| other.database_writable = Some(false)));
    let silent = NativeReadContext { database_writable: None, ..context.clone() };
    let mut asked_of_it = result.clone();
    asked_of_it.focus.database_writable = None;
    assert!(!asked_of_it.matches_original_request(source, &silent, &actor), "nobody knows whether it's a copy");
    assert!(!read(|other| {
        let SourcePartition::InstanceLocal { epoch, .. } = &mut other.partition else { unreachable!() };
        *epoch = Some("another-epoch".into());
    }));
    assert!(!read(|other| {
        other.target =
            culprit_model::DatabaseIdentity::server(crate::ID, "orders", "fixture.invalid", 1433, None).into();
    }));

    let seen = |change: fn(&mut MssqlActivityPoint)| {
        let mut other = actor.clone();
        change(&mut other);
        result.matches_original_request(source, &context, &other)
    };
    assert!(!seen(|other| other.key.session.id = "43".into()));
    assert!(!seen(|other| other.statement_identity = Some(NativeIdentity::new("another statement"))));
    assert!(!seen(|other| other.statement_identity = None));
}

/// A question that names others needs an answer about exactly them, and one that names nobody must not have any.
#[test]
fn only_an_answer_about_those_whom_the_question_named_belongs_to_it() {
    let (focus, context) = (waiting_to_compile(), writer().1);
    let other = |id: &str| {
        let mut other = focus.original.clone();
        other.key.session.id = id.into();
        ChainMember::of(&other)
    };
    let (asked, others) = (AskedChain::of([other("43")]), AskedChain::of([other("44")]));
    let lookup = CompilerLookup::for_request(&focus, Some(&asked), &CollectionSubject::Database, None).unwrap();
    assert_eq!(lookup.ran.map(|ran| ran.len()), Some(2), "the request itself and the other one");
    let answered = |asked: &AskedChain| asked.members.iter().map(ChainAnswer::about).collect();
    let mut result = ActivityCompilationAdmissionFocusResult {
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until,
        source: FocusSourceState::Matched,
        membership: CompilationAdmissionMembership::NotObserved,
        gateways: 0,
        waiters: Some(focus.take_answers(&asked, answered(&asked), vec![])),
        focus,
    };
    assert!(result.is_valid());
    assert!(result.answers(Some(&asked)) && !result.answers(Some(&others)) && !result.answers(None));
    result.waiters = None;
    assert!(result.answers(None) && !result.answers(Some(&asked)));
}

/// The queue for compiling is there all the same, so a reader has to learn that nobody saw the request in it.
#[test]
fn a_request_that_ended_before_the_read_is_named_as_the_reason() {
    let said = |membership| {
        let context = writer().1;
        let read =
            CompilerRead { context, membership, waiter: None, gateways: vec![], gateway_failure: None, texts: None };
        read.coverage().unwrap().why_partial
    };
    assert_eq!(said(FocusedRequestMembership::Observed), None);
    for membership in [FocusedRequestMembership::NotObserved, FocusedRequestMembership::Unavailable] {
        assert_eq!(said(membership), Some(WhyPartial::RequestsGone), "{membership:?}");
    }
}
