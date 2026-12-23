//! Which waiting request gets a follow-up question about compilation.
use super::*;
use crate::{activity::MssqlActivityPoint, test_support::page_waits::writer};
use culprit_protocol::activity::ActivityWaitClass;

/// Session 42 waits until it may compile its statement.
fn waiting_to_compile() -> ActivityRequestFocus<MssqlActivityPoint> {
    let mut focus = writer().0.waiter.participant;
    focus.original.wait.as_mut().unwrap().class = Some(ActivityWaitClass::CompilationAdmission);
    focus
}

#[test]
fn only_a_request_that_waits_to_compile_is_looked_up() {
    let look_up = |focus: &_| CompilerLookup::for_request(focus, &CollectionSubject::Database, None);
    let focus = waiting_to_compile();
    let lookup = look_up(&focus).unwrap();
    assert_eq!(*lookup.origin.as_origin().actor, focus.original.key);
    assert_eq!(lookup.origin.as_origin().statement_identity, focus.statement_identity.as_ref());
    assert!(lookup.shared.is_none());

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
        gateways: vec![],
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
