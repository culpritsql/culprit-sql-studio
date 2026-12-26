use super::*;
use crate::blocking::{
    made_up_engine::{Point, request, waits_on},
    watched,
};
use culprit_model::UtcInstant;
use culprit_protocol::activity::ActivityWaitClass;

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
    /// Whether each request only runs for so long because it works in rounds.
    fn take(&mut self, minute: u32, complete: bool, rows: &[Point]) -> Vec<bool> {
        let at = UtcInstant::parse(&format!("2026-11-13T{:02}:{:02}:00Z", 8 + minute / 60, minute % 60)).unwrap();
        let mut watch = watched(self.last.as_ref(), &"a".repeat(64), &at, complete);
        watch_pauses(rows, complete, self.last.as_ref(), &mut watch);
        assert!(watch.is_valid());
        let found = rows.iter().map(|row| works_in_rounds(row, &watch, LIMIT_MS)).collect();
        self.last = Some(watch);
        found
    }
}

#[test]
fn a_job_that_pauses_between_its_rounds_is_not_long_when_a_poll_meets_it_at_work() {
    let mut polls = Polls::default();
    for (minute, row) in [(0, pausing(60)), (1, at_work(60)), (2, pausing(60)), (3, pausing(60)), (4, at_work(60))] {
        assert_eq!(polls.take(minute, true, &[row]), [true], "minute {minute}");
    }
    assert_eq!(polls.take(5, true, &[at_work(60)]), [false], "at work in both polls, for a minute");
    assert_eq!(polls.take(6, true, &[pausing(60)]), [true]);
}

#[test]
fn a_request_that_never_paused_is_long() {
    let mut polls = Polls::default();
    assert_eq!(polls.take(0, true, &[at_work(60), pausing(61)]), [false, true]);
    let mut next = at_work(61);
    next.key.request.as_mut().unwrap().generation = "the next one".into();
    assert_eq!(polls.take(1, true, &[at_work(60), next]), [false, false], "the pause was in an earlier request");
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
    for (complete, remembered) in [(false, true), (true, false)] {
        let mut polls = Polls::default();
        polls.take(0, true, &[pausing(60)]);
        polls.take(1, complete, &[]);
        assert_eq!(polls.take(2, true, &[at_work(60)]), [remembered], "complete: {complete}");
    }
}

#[test]
fn a_pause_counts_even_if_too_many_requests_pause_to_remember_them_all() {
    let rows: Vec<_> = (100..101 + MAX_PAUSING_REQUESTS as u32).map(pausing).collect();
    let mut polls = Polls::default();
    assert!(polls.take(0, true, &rows).into_iter().all(|in_rounds| in_rounds));
    assert_eq!(polls.take(1, true, &[at_work(100), at_work(101)]), [false, true], "the one that runs longest stays");
}
