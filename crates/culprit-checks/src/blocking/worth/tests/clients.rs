//! Many requests of one application that no longer takes its rows.
use super::at_client;
use crate::blocking::{
    SharedWait, Sorted, TwoPolls,
    made_up_engine::{Point, WaitsFor, index, request, session_owner, waits_on},
    nobody_waits_for, shared_waits, watched, worth_a_case,
};
use culprit_check_kit::incident_limit::{Trouble, WaitLimit};
use culprit_model::{ActivityKey, Counter, UtcInstant, plan::ActivityClient};
use culprit_protocol::{
    activity::ActivityCounters,
    blocking::{Contended, KnownClient, PollWatch},
};

/// The application, who shows it, and how many of its requests wait.
type Told = (String, String, usize);
const NOTHING: [Told; 0] = [];

#[derive(Default)]
struct Polls {
    last: Option<PollWatch>,
    /// Each with the request that showed it last.
    open: Vec<(Contended, ActivityKey)>,
}

impl Polls {
    /// The cases that this poll shows, one a minute.
    fn take(&mut self, minute: u32, rows: &[Point]) -> Vec<Told> {
        let at = UtcInstant::parse(&format!("2026-11-13T11:{minute:02}:00Z")).unwrap();
        let mut watch = watched(self.last.as_ref(), &"a".repeat(64), &at, true);
        let waits = rows.iter().map(|row| match row.wait_for_client().filter(|_| is_at_client(row)) {
            Some(client) => (WaitsFor(Some(Contended::Client(client)), WaitLimit::CLIENT), row),
            None => (WaitsFor(None, WaitLimit::WAIT), row),
        });
        let seen = shared_waits(waits, TwoPolls::new(self.last.as_ref(), &watch.scope_id, &at));
        let is_open = |case: &SharedWait<'_, WaitsFor, Point>| {
            let contended = case.wait.contended();
            let open = self.open.iter().find(|(open, _)| Some(open) == contended.as_ref());
            open.is_some_and(|(_, last_shown_by)| case.goes_on_below_the_limit(Some(last_shown_by)))
        };
        // Whoever waits for a lock names the session that they wait for.
        let names = |case: &SharedWait<'_, WaitsFor, Point>, row: &Point| {
            let mut owners = case.waiting.iter().flat_map(|one| &one.wait.as_ref().unwrap().owners);
            owners.any(|owner| owner.session().as_ref() == Some(&row.key.session))
        };
        let Sorted { cases, .. } = worth_a_case(seen, is_open, names, true, self.last.as_ref(), &mut watch);
        assert!(watch.is_valid());
        self.last = Some(watch);
        for case in &cases {
            let Some(contended) = case.wait.contended() else { continue };
            self.open.retain(|(open, _)| *open != contended);
            self.open.push((contended, case.shown_by.key.clone()));
        }
        let mut told: Vec<_> = cases.iter().map(|case| told(&case.wait, case.shown_by, case.waiting.len())).collect();
        told.sort();
        told
    }

    /// Whether this poll shows that nobody waits for the one open case any more.
    fn is_gone(&self, rows: &[Point]) -> bool {
        let [(contended, last_shown_by)] = self.open.as_slice() else { panic!("one case") };
        nobody_waits_for(&index(rows), true, contended, Some(last_shown_by))
    }
}

fn is_at_client(row: &Point) -> bool {
    row.wait.as_ref().is_some_and(|wait| wait.native_type.as_deref() == Some("CLIENT_WRITE"))
}

fn told(wait: &WaitsFor, shown_by: &Point, waiting: usize) -> Told {
    let of = match wait.contended() {
        Some(Contended::Client(client)) => match client.client {
            KnownClient::Program { application, .. } => application.to_string(),
            KnownClient::Statement { id } => id.id,
        },
        _ => "a lock".into(),
    };
    (of, shown_by.key.session.id.clone(), waiting)
}

fn case(of: &str, shown_by: u32, waiting: usize) -> Told {
    (of.into(), shown_by.to_string(), waiting)
}

/// A request that has read so many pages. If it reads no more until the next poll, its client has stopped.
fn of(application: &str, id: u32, reads: u64) -> Point {
    let mut row = at_client(id, 5, 2_063, reads);
    row.client = Some(ActivityClient {
        application: Some(application.into()),
        user: Some("shop".into()),
        host: Some(format!("app-{}", id % 3).as_str().into()),
    });
    row
}

fn all_of(application: &str, ids: std::ops::Range<u32>) -> Vec<Point> {
    ids.map(|id| of(application, id, 7)).collect()
}

/// The next poll recognizes only a few of so many requests, and each application has to be among them.
#[test]
fn everybody_of_one_application_is_one_case_and_the_only_request_of_another_one_has_its_own() {
    let mut rows = all_of("shop-api", 100..580);
    rows.push(of("reports", 900, 7));
    let mut polls = Polls::default();
    assert_eq!(polls.take(0, &rows), NOTHING);
    let both = [case("reports", 900, 1), case("shop-api", 100, 480)];
    assert_eq!(polls.take(1, &rows), both);
    let short = &polls.last.as_ref().unwrap().short;
    assert_eq!((short.still.len(), short.left_out), (64, 417), "the rest is counted");
    assert_eq!(polls.take(2, &rows), both);
}

#[test]
fn a_request_that_has_stopped_shows_the_case_and_not_one_that_seems_to_wait_longer() {
    let slow = |reads| {
        let mut row = of("shop-api", 60, reads);
        row.wait.as_mut().unwrap().elapsed_ms = Some(Counter::new(1_900));
        row
    };
    let mut polls = Polls::default();
    assert_eq!(polls.take(0, &[slow(10), of("shop-api", 61, 7)]), NOTHING);
    assert_eq!(polls.take(1, &[slow(20), of("shop-api", 61, 7)]), [case("shop-api", 61, 2)]);
}

#[test]
fn an_application_that_only_reads_slowly_has_no_case_however_many_of_its_requests_wait() {
    let mut polls = Polls::default();
    for minute in 0..4 {
        let rows: Vec<_> = (100..200).map(|id| of("shop-api", id, u64::from(minute) * 700)).collect();
        assert_eq!(polls.take(minute, &rows), NOTHING, "minute {minute}");
    }
}

#[test]
fn a_case_goes_on_with_another_request_only_if_that_one_has_stopped_too() {
    let mut polls = Polls::default();
    let two = [of("shop-api", 60, 7), of("shop-api", 61, 7)];
    polls.take(0, &two);
    assert_eq!(polls.take(1, &two), [case("shop-api", 60, 2)]);
    assert_eq!(polls.take(2, &two[1..]), [case("shop-api", 61, 1)], "the first one has given up");

    let others = [of("shop-api", 70, 20), of("shop-api", 71, 30)];
    assert_eq!(polls.take(3, &others), NOTHING, "they wait for a moment");
    assert!(polls.is_gone(&others) && !polls.is_gone(&two), "61 showed it last");
    let still = [of("shop-api", 70, 20), of("shop-api", 71, 40)];
    assert_eq!(polls.take(4, &still), [case("shop-api", 70, 2)], "one of them has stopped");
}

/// This server doesn't say what a request has done, nor how long it has waited.
#[test]
fn a_server_that_measures_nothing_shows_it_by_the_same_request_in_two_polls() {
    let without = |id| {
        let mut row = of("shop-api", id, 0);
        row.request_counters = Some(ActivityCounters::default());
        row.wait.as_mut().unwrap().elapsed_ms = None;
        row
    };
    let mut polls = Polls::default();
    assert_eq!(polls.take(0, &[without(60)]), NOTHING);
    assert_eq!(polls.take(1, &[without(61)]), NOTHING, "another request waits for a moment too");
    assert_eq!(polls.take(2, &[without(61), without(62)]), [case("shop-api", 61, 2)]);
    assert_eq!(polls.take(3, &[without(63)]), NOTHING);
    assert!(polls.is_gone(&[without(63)]));
}

#[test]
fn a_lock_case_replaces_the_case_of_a_client_only_if_it_names_every_request_that_has_stopped() {
    let mut behind = request("80");
    waits_on(&mut behind, vec![session_owner(&of("shop-api", 60, 7))]);
    behind.wait.as_mut().unwrap().elapsed_ms = Some(Counter::new(90_000));
    let lock = case("a lock", 80, 1);
    for (stopped, client) in [(1, None), (2, Some(case("shop-api", 60, 2)))] {
        let mut rows = all_of("shop-api", 60..60 + stopped);
        rows.push(behind.clone());
        let mut polls = Polls::default();
        assert_eq!(polls.take(0, &rows), std::slice::from_ref(&lock));
        let expected: Vec<_> = std::iter::once(lock.clone()).chain(client).collect();
        assert_eq!(polls.take(1, &rows), expected, "{stopped}");
    }
}
