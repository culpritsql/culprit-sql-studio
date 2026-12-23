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
    assert_eq!(*lookup.origin.as_origin().statement_identity, focus.statement_identity);
    assert!(lookup.shared.is_none());

    let mut elsewhere = focus.clone();
    elsewhere.source = "another-source".into();
    assert!(look_up(&elsewhere).is_err());
    let mut page_wait = focus;
    page_wait.original.wait.as_mut().unwrap().class = None;
    assert!(look_up(&page_wait).is_err());
}
