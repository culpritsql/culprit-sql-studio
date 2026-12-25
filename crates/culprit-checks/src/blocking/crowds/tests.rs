use super::*;
use crate::blocking::made_up_engine::{Point, request, waits_on};
use culprit_model::{
    LocalizedText, NativeIdentity, cause::CauseSubject, plan::ActivityClient, wait_resources::WaitResourceKind,
};

/// A session of an application that waits for a page.
fn waits(id: u32, page: &str, application: &str) -> Point {
    let mut row = request(&id.to_string());
    waits_on(&mut row, vec![]);
    let resource = ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new(page) };
    row.wait.as_mut().unwrap().identified_resources = vec![resource];
    row.client = Some(ActivityClient { application: Some(application.into()), user: None, host: None });
    row
}

fn many(from: u32, count: u32, page: &str, application: &str) -> Vec<Point> {
    (from..from + count).map(|id| waits(id, page, application)).collect()
}

/// This engine knows nothing about a page called "secret".
fn named(resource: &ObservedWaitResource) -> Option<SharedThing> {
    let page = resource.native.id.as_str();
    (page != "secret").then(|| SharedThing {
        subject: CauseSubject::Shared { resource: page.into() },
        name: LocalizedText::engine(page),
        about: None,
        advice: None,
        of_the_server: false,
    })
}

fn seen(rows: &[Point]) -> Vec<(String, u32)> {
    let name = |crowd: &Crowd<'_, Point>| (crowd.thing.name.text().to_owned(), crowd.seen().sessions);
    crowds(rows, named).iter().map(name).collect()
}

#[test]
fn five_sessions_that_wait_for_the_same_thing_are_a_crowd() {
    let mut rows = [many(1, 5, "a", "web"), many(11, 4, "b", "web"), many(21, 9, "secret", "web")].concat();
    assert_eq!(seen(&rows), [("a".to_owned(), 5)]);
    rows.push(waits(15, "b", "job"));
    assert_eq!(seen(&rows), [("a".to_owned(), 5), ("b".to_owned(), 5)]);
    rows[0].wait = None;
    assert_eq!(seen(&rows), [("b".to_owned(), 5)]);
}

#[test]
fn a_session_counts_once_and_one_of_another_database_never() {
    let mut rows = many(1, 5, "a", "web");
    rows[4].key.session = rows[3].key.session.clone();
    assert!(seen(&rows).is_empty(), "two requests of one session");
    let mut rows = many(1, 5, "a", "web");
    rows[0].scope = culprit_model::ActivityScopeBasis::OtherDatabase;
    assert!(seen(&rows).is_empty());
}

#[test]
fn a_crowd_says_where_its_sessions_come_from() {
    let rows = [many(1, 4, "a", "web"), many(11, 2, "a", "job"), many(21, 1, "a", "")].concat();
    let [crowd] = crowds(&rows, named).try_into().unwrap_or_else(|_| panic!("one crowd"));
    assert_eq!(crowd.seen().applications, [("job".to_owned(), 2), ("web".to_owned(), 4)].into());
    assert_eq!((crowd.seen().sessions, crowd.waiting.len()), (7, 7), "a session without a name counts too");
}
