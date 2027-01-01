//! A server that doesn't count what a request does while it runs.
use super::{is_at_client, of};
use crate::blocking::{
    AllAlong, RunLimits, SharedWait, TwoPolls, client_says_why, is_long_at_work, long_requests,
    made_up_engine::{Point, WaitsFor},
    running_limit_ms, seen_again, shared_waits, watch_pauses, watched, worth_a_case,
};
use culprit_check_kit::incident_limit::{Trouble, WaitLimit};
use culprit_model::{Counter, UtcInstant};
use culprit_protocol::{
    SourcePartition,
    activity::ActivityCounters,
    blocking::{Contended, PollWatch},
    collector_fleet::ActivityPolicy,
};

const MINUTE: u64 = 60_000;

/// What a poll says about one request.
#[derive(Debug, PartialEq, Eq)]
enum Told {
    Nothing,
    /// It takes too long, and nothing here says why.
    TakesTooLong,
    /// Its client takes no rows. So many polls in a row saw it.
    AtItsClient(u32),
}
use Told::{AtItsClient, Nothing, TakesTooLong};

/// Polls of one request, one a minute, on a server that tells `counted` about it.
struct Polls {
    last: Option<PollWatch>,
    counted: Option<ActivityCounters>,
}

fn polls() -> Polls {
    Polls { last: None, counted: None }
}

impl Polls {
    /// The request has run for so many minutes.
    fn take(&mut self, ran: u64, row: Point) -> Told {
        let row = Point { elapsed_ms: Some(Counter::new(ran * MINUTE)), request_counters: self.counted.clone(), ..row };
        let rows = [row];
        let row = &rows[0];
        let at = UtcInstant::parse(&format!("2026-11-13T11:{ran:02}:00Z")).unwrap();
        let before = self.last.as_ref();
        let policy = ActivityPolicy::default();
        let mut watch = watched(before, (&SourcePartition::Target, &"a".repeat(64)), &at, true);
        watch_pauses(&rows, true, before, &mut watch);
        let long = long_requests(&rows, true, before, RunLimits::from(&policy), &mut watch);
        let too_long = |row: &Point| {
            running_limit_ms(row, &policy, &long)
                .is_some_and(|limit| ran * MINUTE >= u64::from(limit) && is_long_at_work(row, before, &watch, limit))
        };
        let (is_too_long, all_along) = (too_long(row), AllAlong::of(&rows, &long, too_long));
        let polls = TwoPolls::new(before, &watch.scope_id, &at).and_all_along(&all_along);
        let client = row.wait_for_client().filter(|_| is_at_client(row));
        let wait = WaitsFor(client.clone().map(Contended::Client), WaitLimit::CLIENT);
        let says_why = client.is_some() && client_says_why(row, wait.declared().limit, polls, &long);
        let seen = shared_waits(client.is_some().then_some((wait, row)), polls);
        let names = |_: &SharedWait<'_, WaitsFor, Point>, _: &Point| false;
        let opened = worth_a_case(seen, |_| false, names, true, polls, &mut watch).cases;
        let told = match opened.as_slice() {
            [case] => {
                let contended = case.wait.contended().unwrap();
                let case = seen_again(None, contended, 1, all_along.polls_before(&case.waiting), &watch);
                assert_eq!((case.samples, case.most_waiting), (case.polls, 1));
                assert!(says_why, "one request never has two cases");
                AtItsClient(case.samples)
            }
            _ if is_too_long && !says_why => TakesTooLong,
            _ => Nothing,
        };
        assert!(watch.is_valid());
        self.last = Some(watch);
        told
    }
}

/// The server measures no time either.
fn at_its_client() -> Point {
    let mut row = of("reports", 60, 7);
    row.wait.as_mut().unwrap().elapsed_ms = None;
    row
}

fn at_work() -> Point {
    Point { wait: None, ..at_its_client() }
}

#[test]
fn a_request_that_takes_too_long_and_was_always_at_its_client_is_a_case_that_says_how_often() {
    let mut all = polls();
    let told: Vec<_> = (1..=7).map(|minute| all.take(minute, at_its_client())).collect();
    // Each poll here opens a new case. The first one is the one that counts.
    let first = told.iter().position(|told| *told != Nothing).unwrap();
    assert_eq!((first + 1, &told[first]), (5, &AtItsClient(5)), "it may take five minutes: {told:?}");
}

/// Every large result waits for its client now and then.
#[test]
fn a_request_below_its_time_is_no_case_however_often_it_waits_for_its_client() {
    let mut all = polls();
    for minute in 1..=4 {
        assert_eq!(all.take(minute, at_its_client()), Nothing, "minute {minute}");
    }
}

#[test]
fn a_request_that_one_poll_found_at_work_only_takes_too_long() {
    for at_work_in in 1..=5 {
        let mut all = polls();
        let told: Vec<_> =
            (1..=8).map(|now| all.take(now, if now == at_work_in { at_work() } else { at_its_client() })).collect();
        assert_eq!(told[6..], [TakesTooLong, TakesTooLong], "at work in minute {at_work_in}: {told:?}");
        assert!(!told.iter().any(|told| matches!(told, AtItsClient(_))), "{told:?}");
    }
}

/// The collector has just started. The case comes with the third poll, and none about the time comes before it.
#[test]
fn two_polls_are_not_enough_for_a_request_that_already_takes_too_long() {
    let mut all = polls();
    let told: Vec<_> = (30..=32).map(|minute| all.take(minute, at_its_client())).collect();
    assert_eq!(told, [Nothing, Nothing, AtItsClient(3)]);
}

#[test]
fn what_the_server_counts_decides_and_not_how_often_it_was_seen() {
    let count = |rows| Some(ActivityCounters { rows_sent: Some(Counter::new(rows)), ..ActivityCounters::default() });
    let mut stopped = Polls { last: None, counted: count(800) };
    assert_eq!([1, 2].map(|minute| stopped.take(minute, at_its_client())), [Nothing, AtItsClient(1)]);

    let mut slow = polls();
    let told = (1..=7).map(|minute| {
        slow.counted = count(800 * minute);
        slow.take(minute, at_its_client())
    });
    let told: Vec<_> = told.collect();
    let too_long = [TakesTooLong, TakesTooLong, TakesTooLong];
    assert_eq!(told[4..], too_long, "it takes its rows, and that takes too long: {told:?}");
}
