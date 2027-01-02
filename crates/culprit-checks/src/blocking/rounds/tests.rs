use super::*;
use crate::blocking::{
    made_up_engine::{Point, request, waits_on},
    watched,
};
use culprit_model::UtcInstant;
use culprit_protocol::{SourcePartition, activity::ActivityWaitClass};

const DAY_MS: u64 = 86_400_000;
const LIMIT_MS: u32 = 60_000;

fn at_work(id: u32) -> Point {
    let mut row = request(&id.to_string());
    row.elapsed_ms = Some(Counter::new(3 * DAY_MS + u64::from(id)));
    row
}

fn pausing(id: u32) -> Point {
    let mut row = at_work(id);
    waits_on(&mut row, vec![]);
    row.wait.as_mut().unwrap().class = Some(ActivityWaitClass::OwnPause);
    row
}

/// Polls of one server, one after the other.
#[derive(Default)]
struct Polls {
    last: Option<PollWatch>,
}

impl Polls {
    /// Which of these requests have been at work for longer than the limit.
    fn take(&mut self, minute: u32, complete: bool, rows: &[Point]) -> Vec<bool> {
        let at = UtcInstant::parse(&format!("2026-11-13T{:02}:{:02}:00Z", 8 + minute / 60, minute % 60)).unwrap();
        let mut watch = watched(self.last.as_ref(), (&SourcePartition::Target, &"a".repeat(64)), &at, complete);
        watch_pauses(rows, complete, self.last.as_ref(), &mut watch);
        assert!(watch.is_valid());
        let found = rows.iter().map(|row| is_long_at_work(row, self.last.as_ref(), &watch, LIMIT_MS)).collect();
        self.last = Some(watch);
        found
    }
}

#[test]
fn a_job_that_pauses_between_its_rounds_is_not_long_when_a_poll_meets_it_at_work() {
    let mut polls = Polls::default();
    for (minute, row) in [(0, pausing(60)), (1, at_work(60)), (2, pausing(60)), (3, pausing(60)), (4, at_work(60))] {
        assert_eq!(polls.take(minute, true, &[row]), [false], "minute {minute}");
    }
    assert_eq!(polls.take(5, true, &[at_work(60)]), [true], "at work in both polls, for a minute");
    assert_eq!(polls.take(6, true, &[pausing(60)]), [false]);
}

#[test]
fn a_request_that_never_paused_is_long_for_the_second_poll_that_sees_it() {
    let mut polls = Polls::default();
    assert_eq!(polls.take(0, true, &[at_work(60), at_work(61)]), [false, false], "nobody knows yet whether they pause");
    assert_eq!(polls.take(1, true, &[at_work(60), pausing(61)]), [true, false]);
    let mut next = at_work(61);
    next.key.request.as_mut().unwrap().generation = "the next one".into();
    assert_eq!(polls.take(2, true, &[at_work(60), next]), [true, true], "the pause was in an earlier request");
}

#[test]
fn only_a_request_that_was_running_at_the_last_poll_is_long() {
    let since = |elapsed_ms: Option<u64>| {
        let mut row = at_work(60);
        row.elapsed_ms = elapsed_ms.map(Counter::new);
        row
    };
    for (minute, elapsed_ms, long) in [
        (2, Some(119_999), false),
        (2, Some(120_000), true),
        (2, None, false),
        (14, Some(3 * DAY_MS), true),
        (15, Some(3 * DAY_MS), false),
    ] {
        for complete in [true, false] {
            let mut polls = Polls::default();
            polls.take(0, complete, &[]);
            assert_eq!(polls.take(minute, true, &[since(elapsed_ms)]), [long], "{elapsed_ms:?} after {minute} minutes");
        }
    }
}

#[test]
fn the_time_of_an_outage_is_not_time_at_work() {
    let mut polls = Polls::default();
    polls.take(0, true, &[pausing(60)]);
    polls.take(1, true, &[at_work(60)]);
    polls.take(181, true, &[at_work(60)]);
    let known = &polls.last.as_ref().unwrap().pausing[0];
    assert_eq!(known.at_work_ms, Some(Counter::new(POLL_COVERS_MS)));
}

#[test]
fn only_a_complete_poll_without_the_request_forgets_its_pause() {
    for (complete, is_long) in [(false, false), (true, true)] {
        let mut polls = Polls::default();
        polls.take(0, true, &[pausing(60)]);
        polls.take(1, complete, &[]);
        assert_eq!(polls.take(2, true, &[at_work(60)]), [is_long], "complete: {complete}");
    }
}

/// Twice the same request would take the place of another one, and that one would look as if it had worked all the time.
#[test]
fn an_incomplete_poll_remembers_each_request_once() {
    let mut polls = Polls::default();
    polls.take(0, true, &[pausing(60), pausing(61)]);
    polls.take(1, false, &[at_work(60)]);
    let known = &polls.last.as_ref().unwrap().pausing;
    let known: Vec<_> = known.iter().map(|one| (one.request.session.id.as_str(), one.at_work_ms)).collect();
    assert_eq!(known, [("60", Some(Counter::new(0))), ("61", None)]);
}

#[test]
fn a_pause_counts_even_if_too_many_requests_pause_to_remember_them_all() {
    let rows: Vec<_> = (100..101 + MAX_PAUSING_REQUESTS as u32).map(pausing).collect();
    let mut polls = Polls::default();
    assert_eq!(polls.take(0, true, &rows), vec![false; rows.len()]);
    assert_eq!(polls.take(1, true, &[at_work(100), at_work(101)]), [true, false], "the one that runs longest stays");
}
