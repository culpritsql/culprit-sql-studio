use super::*;
use crate::blocking::{
    made_up_engine::{Point, request, waits_on},
    watched,
};
use culprit_check_kit::incident_limit::WaitLimit;
use culprit_model::UtcInstant;
use culprit_protocol::recipes::{Asks, Trigger};

/// The name of what several requests wait for, or nothing.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Pool(Option<&'static str>);

impl Trouble for Pool {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_check_kit::who::WORKERS
    }
    fn trigger(&self) -> Trigger {
        Trigger::Own(Asks::OwnReport)
    }
    fn incident_limit(&self) -> Option<IncidentLimit> {
        Some(IncidentLimit::Wait(WaitLimit::WAIT))
    }
    fn shared_trouble(&self) -> Option<Cow<'_, str>> {
        self.0.map(Cow::Borrowed)
    }
    fn contended(&self) -> Option<culprit_protocol::blocking::Contended> {
        None
    }
}

const SMALL: Pool = Pool(Some("small"));
const LARGE: Pool = Pool(Some("large"));
const ALONE: Pool = Pool(None);
const NOTHING: [&str; 0] = [];

fn waits(id: u32, elapsed_ms: Option<u64>) -> Point {
    let mut row = request(&id.to_string());
    waits_on(&mut row, vec![]);
    row.wait.as_mut().unwrap().elapsed_ms = elapsed_ms.map(Counter::new);
    row
}

/// So many sessions from `first` on, each of which has waited for so long.
fn many(first: u32, count: u32, elapsed_ms: u64) -> Vec<Point> {
    (first..first + count).map(|id| waits(id, Some(elapsed_ms))).collect()
}

/// Polls of one server, one after the other.
#[derive(Default)]
struct Polls {
    last: Option<PollWatch>,
}

impl Polls {
    /// The sessions that open a case at this minute.
    fn take(&mut self, minute: u32, complete: bool, groups: &[(Pool, &[Point])]) -> Vec<String> {
        self.look(minute, complete, groups, false)
    }

    fn look(&mut self, minute: u32, complete: bool, groups: &[(Pool, &[Point])], open: bool) -> Vec<String> {
        let at = UtcInstant::parse(&format!("2026-11-13T11:{minute:02}:00Z")).unwrap();
        let mut watch = watched(self.last.as_ref(), &"a".repeat(64), &at, complete);
        let seen = groups.iter().flat_map(|(pool, rows)| rows.iter().map(|row| SharedWait::of_one(*pool, row)));
        let opened = worth_a_case(seen.collect(), |_| open, complete, self.last.as_ref(), &mut watch);
        assert!(watch.is_valid());
        assert_eq!(opened.cases.len() + opened.others.len(), groups.iter().map(|(_, rows)| rows.len()).sum::<usize>());
        let opened = opened.cases.iter().map(|one| one.shown_by.key.session.id.clone()).collect();
        self.last = Some(watch);
        opened
    }
}

/// The first row stands for everybody whom the server only counted.
fn counted(polls: &mut Polls, minute: u32, at_least: u32, longest_ms: u64, named: &[Point]) -> usize {
    let at = UtcInstant::parse(&format!("2026-11-13T11:{minute:02}:00Z")).unwrap();
    let mut watch = watched(polls.last.as_ref(), &"a".repeat(64), &at, true);
    let head = request("51");
    let counted = Some(CountedWaiters { at_least, longest_ms: Some(Counter::new(longest_ms)) });
    let seen = SharedWait { waiting: named.iter().collect(), counted, ..SharedWait::of_one(SMALL, &head) };
    let opened = worth_a_case(vec![seen], |_| false, true, polls.last.as_ref(), &mut watch).cases.len();
    polls.last = Some(watch);
    opened
}

#[test]
fn those_whom_the_server_only_counts_reach_the_same_limits() {
    let once = |at_least, longest_ms| counted(&mut Polls::default(), 0, at_least, longest_ms, &[]);
    assert_eq!((once(1, 1_000), once(1, 999), once(400, 999)), (1, 0, 0));
    let twice = |at_least, named: &[Point]| {
        let mut polls = Polls::default();
        assert_eq!(counted(&mut polls, 0, at_least, 999, named), 0);
        counted(&mut polls, 1, at_least, 999, named)
    };
    assert_eq!((twice(5, &[]), twice(4, &[])), (1, 0));
    // The named ones are among the counted ones.
    assert_eq!((twice(4, &many(60, 4, 10)), twice(4, &many(60, 5, 10))), (0, 1));
    let long = many(60, 1, 1_000);
    assert_eq!(counted(&mut Polls::default(), 0, 1, 10, &long), 1, "the longest wait can be one of the named");
}

#[test]
fn one_session_that_waits_for_a_second_opens_a_case_at_once() {
    assert_eq!(Polls::default().take(0, true, &[(SMALL, &many(60, 1, 1_000))]), ["60"]);
    assert_eq!(Polls::default().take(0, true, &[(SMALL, &many(60, 4, 999))]), NOTHING);
}

#[test]
fn five_sessions_open_a_case_only_when_the_next_poll_sees_five_again() {
    let mut polls = Polls::default();
    assert_eq!(polls.take(0, true, &[(SMALL, &many(60, 5, 3))]), NOTHING);
    let mut others = many(70, 5, 3);
    others[2] = waits(72, Some(90));
    assert_eq!(polls.take(1, true, &[(SMALL, &others)]), ["72"], "other sessions, and the longest wait opens it");
}

#[test]
fn a_poll_without_the_crowd_starts_the_count_again() {
    let mut polls = Polls::default();
    for (minute, sessions) in [(0, 5), (1, 4), (2, 5), (3, 0), (4, 5)] {
        assert_eq!(polls.take(minute, true, &[(SMALL, &many(60, sessions, 3))]), NOTHING, "minute {minute}");
    }
    assert_eq!(polls.take(5, true, &[(SMALL, &many(60, 5, 3))]).len(), 1);
}

#[test]
fn five_sessions_that_wait_for_two_things_are_no_crowd() {
    let mut polls = Polls::default();
    for minute in 0..3 {
        let opened = polls.take(minute, true, &[(SMALL, &many(60, 3, 3)), (LARGE, &many(70, 2, 3))]);
        assert_eq!(opened, NOTHING);
    }
    let mut polls = Polls::default();
    polls.take(0, true, &[(SMALL, &many(60, 5, 3))]);
    assert_eq!(polls.take(1, true, &[(LARGE, &many(60, 5, 3))]), NOTHING, "the other one is new");
}

#[test]
fn an_incomplete_poll_neither_confirms_a_crowd_nor_clears_it() {
    let crowd = many(60, 5, 3);
    let mut polls = Polls::default();
    polls.take(0, true, &[(SMALL, &crowd)]);
    assert_eq!(polls.take(1, false, &[(SMALL, &crowd)]), NOTHING);
    assert_eq!(polls.take(2, false, &[]), NOTHING);
    assert_eq!(polls.take(3, true, &[(SMALL, &crowd)]).len(), 1);

    let mut polls = Polls::default();
    polls.take(0, false, &[(SMALL, &crowd)]);
    assert_eq!(polls.take(1, true, &[(SMALL, &crowd)]), NOTHING, "the first complete one that sees it");
}

/// Polls that fail leave nothing behind, so the next complete one follows the last one that didn't.
#[test]
fn after_a_quarter_of_an_hour_without_a_poll_the_crowd_is_a_new_one() {
    for (minute, opened) in [(14, 1), (15, 0)] {
        let mut polls = Polls::default();
        polls.take(0, true, &[(SMALL, &many(60, 5, 3))]);
        assert_eq!(polls.take(minute, true, &[(SMALL, &many(60, 5, 3))]).len(), opened, "minute {minute}");
    }
}

#[test]
fn a_poll_that_is_taken_in_twice_is_still_one_poll() {
    for (pool, rows) in [(SMALL, many(60, 5, 3)), (ALONE, vec![waits(60, None)])] {
        let mut polls = Polls::default();
        polls.take(0, true, &[(pool, &rows)]);
        assert_eq!(polls.take(0, true, &[(pool, &rows)]), NOTHING);
    }
}

/// One session with five requests is still one that waits.
#[test]
fn sessions_count_and_not_their_requests() {
    let mut rows: Vec<_> = (0..5).map(|_| waits(60, Some(10))).collect();
    for (number, row) in rows.iter_mut().enumerate() {
        row.key.request.as_mut().unwrap().id = number.to_string();
    }
    let mut polls = Polls::default();
    polls.take(0, true, &[(SMALL, &rows)]);
    assert_eq!(polls.take(1, true, &[(SMALL, &rows)]), NOTHING);
}

#[test]
fn sessions_that_share_nothing_are_no_crowd() {
    let mut polls = Polls::default();
    for minute in 0..3 {
        assert_eq!(polls.take(minute, true, &[(ALONE, &many(60, 9, 999))]), NOTHING);
    }
}

#[test]
fn a_wait_without_a_measured_time_counts_when_two_polls_saw_the_same_request_in_it() {
    let row = waits(60, None);
    let after = |next: Point| {
        let mut polls = Polls::default();
        assert_eq!(polls.take(0, true, &[(ALONE, std::slice::from_ref(&row))]), NOTHING);
        polls.take(1, true, &[(ALONE, &[next])])
    };
    assert_eq!(after(row.clone()), ["60"]);
    let mut another_wait = row.clone();
    another_wait.wait.as_mut().unwrap().native_type = Some("PAGE_LOCK".into());
    assert_eq!(after(another_wait), NOTHING, "it may have gone on in between");
    let mut another_request = row.clone();
    another_request.key.request.as_mut().unwrap().generation = "request-60-b".into();
    assert_eq!(after(another_request), NOTHING);
    assert_eq!(after(waits(60, Some(20))), NOTHING, "the measured time says that it is another wait");
}

#[test]
fn an_open_case_goes_on_below_the_limit() {
    assert_eq!(Polls::default().look(0, true, &[(SMALL, &many(60, 1, 1))], true), ["60"]);
}

#[test]
fn what_no_longer_fits_is_counted() {
    let rows: Vec<_> = (0..70).map(|id| waits(id, None)).collect();
    let mut polls = Polls::default();
    polls.take(0, true, &[(ALONE, &rows)]);
    let short = polls.last.unwrap().short;
    assert_eq!((short.unmeasured.len(), short.left_out), (64, 6));
    assert_eq!(short.unmeasured[0].wait_type, "ROW_LOCK");
}

#[test]
fn a_recorded_read_confirms_only_the_same_crowd_of_the_same_source_for_a_quarter_of_an_hour() {
    let at = |minute: u32| UtcInstant::parse(&format!("2026-11-13T11:{minute:02}:00Z")).unwrap();
    let mut watch = watched(None, &"a".repeat(64), &at(0), true);
    watch.remember_recorded("queues", vec![WaitCrowd { trouble: "workers".into(), at: at(10) }]);
    let seen = |watch: &PollWatch, scope, trouble, minute| was_recorded_before(watch, scope, trouble, &at(minute));
    assert!(seen(&watch, "queues", "workers", 15) && seen(&watch, "queues", "workers", 24));
    assert!(!seen(&watch, "queues", "workers", 25), "too long ago to be the same shortage");
    assert!(!seen(&watch, "queues", "workers", 10), "the same read again is no second one");
    assert!(!seen(&watch, "queues", "memory", 15) && !seen(&watch, "others", "workers", 15));

    let next = watched(Some(&watch), &"a".repeat(64), &at(11), true);
    assert!(next.is_valid() && seen(&next, "queues", "workers", 15), "a poll in between sees other waits");
    let elsewhere = watched(Some(&watch), &"b".repeat(64), &at(11), true);
    assert!(!seen(&elsewhere, "queues", "workers", 15), "another server");
}
