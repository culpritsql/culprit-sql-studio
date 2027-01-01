use super::*;
use crate::{
    request_work::page_waits::{NativePageWait, PageWaitAddress, PageWaitRelation, PageWaitRequestState},
    test_support::page_waits::observation,
};
use culprit_model::NativeIdentity;

const SEEN_AT: &str = "2026-11-13T09:59:30Z";
const READ_AT: &str = "2026-11-13T10:00:00.5Z";
const PAGE: PageWaitAddress = PageWaitAddress { database_id: 5, file_id: 1, page_id: 42 };

fn table(name: &str) -> PageWaitObject {
    PageWaitObject { native: NativeIdentity::new("128"), schema: "dbo".into(), name: name.into(), index_name: None }
}

fn read_at(at: &str, object: Option<PageWaitObject>) -> PageReadOnce {
    PageReadOnce::new(PAGE, SEEN_AT.into(), at.into(), object)
}

/// A request that waited for page 42 of database 5 and was checked once.
fn alone(request: PageWaitRequestState, wait: PageWaitRelation, object: Option<PageWaitObject>) -> NativePageWait {
    let row = observation();
    NativePageWait {
        before_check: Some(PageWaitRecheck { request, wait, ..row.before_check.clone().unwrap() }),
        after_check: None,
        statement_identity: None,
        plan_identity: None,
        resolution: PageWaitResolution::ReadOnce,
        target: None,
        read_once: Some(read_at(READ_AT, object)),
        ..row
    }
}

fn gone(object: Option<PageWaitObject>) -> NativePageWait {
    alone(PageWaitRequestState::Missing, PageWaitRelation::Unqualified, object)
}

#[test]
fn only_a_check_that_found_no_wait_ends_it() {
    use PageWaitRelation::{Different, NoLongerObserved, OriginalObserved, Unqualified};
    use PageWaitRequestState::{Changed, Missing, SameStatement, Unverified};
    for (request, wait, over) in [
        (Missing, Unqualified, true),
        (Changed, Unqualified, true),
        (SameStatement, NoLongerObserved, true),
        (SameStatement, Different, true),
        (SameStatement, OriginalObserved, false),
        (SameStatement, Unqualified, false),
        (Unverified, Unqualified, false),
    ] {
        let row = alone(request, wait, Some(table("orders")));
        assert!(row.is_valid(), "{request:?} {wait:?}");
        assert_eq!(row.wait_is_over(), over, "{request:?} {wait:?}");
        assert_eq!(row.came_after_wait(), over, "{request:?} {wait:?}");
    }
    let unchecked = NativePageWait { before_check: None, after_check: None, ..observation() };
    assert!(!unchecked.wait_is_over());
    let mut found = observation();
    let last = found.after_check.as_mut().unwrap();
    (last.request, last.wait) = (Missing, Unqualified);
    assert!(found.wait_is_over() && !found.came_after_wait(), "its page was found while the request still waited");
}

#[test]
fn a_page_that_was_read_once_is_never_the_target_of_the_wait() {
    assert!(gone(Some(table("orders"))).is_valid());
    assert!(gone(None).is_valid());
    let read = gone(None).read_once;
    let mapped = NativePageWait { read_once: read.clone(), ..observation() };
    assert!(!mapped.is_valid(), "a checked target needs no second answer");
    let target = NativePageWait { target: observation().target, ..gone(None) };
    assert!(!target.is_valid());
    let late = read_at("2026-11-13T10:00:01Z", None);
    assert!(!NativePageWait { read_once: Some(late), ..gone(None) }.is_valid(), "it was read after this capture");
    let unread = NativePageWait { read_once: None, ..gone(None) };
    assert!(!unread.is_valid(), "somebody has to read an ordinary page");
    let mut space = unread;
    space.observed_address = Some(PageWaitAddress { page_id: 8_088, ..space.observed_address.unwrap() });
    assert!(space.is_valid(), "the number of a PFS page is enough");
}

#[test]
fn a_name_that_does_not_fit_is_left_out_instead_of_losing_the_answer() {
    assert!(read_at(READ_AT, Some(table(&"x".repeat(129)))).object.is_none());
    assert!(read_at(READ_AT, Some(table(&"x".repeat(128)))).object.is_some());
}

#[test]
fn the_table_of_a_page_counts_for_two_minutes_after_the_poll_that_saw_the_wait() {
    let owner = |page: PageWaitAddress, at: &str| {
        PageReadOnce::new(page, "2026-11-13T09:58:00Z".into(), at.into(), Some(table("orders"))).object
    };
    assert!(owner(PAGE, "2026-11-13T10:00:00Z").is_some());
    assert!(owner(PAGE, "2026-11-13T10:00:00.1Z").is_none());
    assert!(owner(PAGE, "2026-11-13T09:57:59Z").is_none(), "no poll had seen the wait by then");
    let tempdb = PageWaitAddress { database_id: 2, ..PAGE };
    assert!(owner(tempdb, "2026-11-13T10:30:00Z").is_some(), "what counts there depends on the table");

    let mut row = gone(Some(table("orders")));
    assert!(row.is_valid());
    row.read_once.as_mut().unwrap().wait_seen_at = "2026-11-13T09:58:00Z".into();
    assert!(!row.is_valid(), "a saved record keeps to the same limit");
}

#[test]
fn nobody_looks_up_a_table_that_has_a_name() {
    let lookup = crate::request_work::object_lookup(128, 5);
    let named = read_at(READ_AT, Some(table("orders"))).or_lookup(Some(lookup.clone()));
    assert_eq!(named, read_at(READ_AT, Some(table("orders"))));
    let mut row = gone(None);
    row.read_once = Some(read_at(READ_AT, None).or_lookup(Some(lookup.clone())));
    assert!(row.is_valid());
    row.read_once.as_mut().unwrap().object = Some(table("orders"));
    assert!(!row.is_valid());
}

#[test]
fn the_words_say_how_long_after_the_poll_the_page_was_read() {
    let row = gone(Some(table("orders")));
    let told = |row: &NativePageWait| {
        let content = row.content().unwrap();
        row.how_owner_is_known(&content).iter().map(Message::render).collect::<Vec<_>>()
    };
    assert_eq!(
        told(&row),
        [
            "SQL Server reported this 30.5 s after the last poll that saw the wait. The wait had already ended.",
            "During the wait, the page can still have belonged to another table.",
        ]
    );
    assert!(told(&gone(None)).is_empty(), "nothing was reported");
}
