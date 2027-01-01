mod clients;

use super::*;
use crate::blocking::{
    TwoPolls,
    made_up_engine::{Point, made_up_wait, request, session_owner, waits_on},
    watched,
};
use culprit_check_kit::incident_limit::{DeclaredTrouble, WaitLimit};
use culprit_model::UtcInstant;
use culprit_protocol::{SourcePartition, activity::ActivityCounters, blocking::RecordedCrowd};

/// The name of what several requests wait for, or nothing, and from when on their wait counts.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Pool(Option<&'static str>, WaitLimit);

impl Trouble for Pool {
    fn declared(&self) -> DeclaredTrouble {
        made_up_wait(self.1)
    }
    fn shared_trouble(&self) -> Option<Cow<'_, str>> {
        self.0.map(Cow::Borrowed)
    }
    fn contended(&self) -> Option<culprit_protocol::blocking::Contended> {
        None
    }
}

const SMALL: Pool = Pool(Some("small"), WaitLimit::WAIT);
const LARGE: Pool = Pool(Some("large"), WaitLimit::WAIT);
const ALONE: Pool = Pool(None, WaitLimit::WAIT);
const CLIENT: Pool = Pool(None, WaitLimit::CLIENT);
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
        self.after(minute * 60, complete, groups, open)
    }

    fn after(&mut self, seconds: u32, complete: bool, groups: &[(Pool, &[Point])], open: bool) -> Vec<String> {
        let at = UtcInstant::parse(&format!("2026-11-13T11:{:02}:{:02}Z", seconds / 60, seconds % 60)).unwrap();
        let mut watch = watched(self.last.as_ref(), (&SourcePartition::Target, &"a".repeat(64)), &at, complete);
        let seen = groups.iter().flat_map(|(pool, rows)| rows.iter().map(|row| SharedWait::of_one(*pool, row)));
        // Whoever waits for a lock names the session that they wait for.
        let names = |case: &SharedWait<'_, Pool, Point>, row: &Point| {
            let mut owners = case.waiting.iter().flat_map(|one| &one.wait.as_ref().unwrap().owners);
            owners.any(|owner| owner.session().as_ref() == Some(&row.key.session))
        };
        let opened = worth_a_case(seen.collect(), |_| open, names, complete, two(&self.last, &at), &mut watch);
        assert!(watch.is_valid());
        assert_eq!(opened.cases.len() + opened.others.len(), groups.iter().map(|(_, rows)| rows.len()).sum::<usize>());
        let opened = opened.cases.iter().map(|one| one.shown_by.key.session.id.clone()).collect();
        self.last = Some(watch);
        opened
    }
}

/// All polls here read the same source.
fn two<'w>(last: &'w Option<PollWatch>, at: &'w UtcInstant) -> TwoPolls<'w> {
    TwoPolls::new(last.as_ref(), &"a".repeat(64), at)
}

/// The first row stands for everybody whom the server only counted.
fn counted(polls: &mut Polls, minute: u32, at_least: u32, longest_ms: u64, named: &[Point]) -> usize {
    let at = UtcInstant::parse(&format!("2026-11-13T11:{minute:02}:00Z")).unwrap();
    let mut watch = watched(polls.last.as_ref(), (&SourcePartition::Target, &"a".repeat(64)), &at, true);
    let head = request("51");
    let counted = Some(CountedWaiters { at_least, longest_ms: Some(Counter::new(longest_ms)) });
    let seen = SharedWait { waiting: named.iter().collect(), counted, ..SharedWait::of_one(SMALL, &head) };
    let opened = worth_a_case(vec![seen], |_| false, |_, _| false, true, two(&polls.last, &at), &mut watch).cases.len();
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

/// If there isn't room for all new cases, the last ones have to wait.
#[test]
fn the_longest_wait_comes_first_wherever_the_poll_has_it() {
    let rows = [waits(60, Some(2_000)), waits(61, Some(90_000)), waits(62, None), waits(63, Some(30_000))];
    assert_eq!(Polls::default().take(0, true, &[(ALONE, &rows)]), ["61", "63", "60"]);
    assert_eq!(Polls::default().take(0, true, &[(SMALL, &rows)]), ["61"], "they wait for the same, so it's one case");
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
fn a_recorded_read_confirms_only_the_same_crowd_of_the_same_source_for_an_hour() {
    let at = |hour: u32, minute: u32| UtcInstant::parse(&format!("2026-11-13T{hour}:{minute:02}:00Z")).unwrap();
    let crowd = WaitCrowd { trouble: "workers".into(), at: at(11, 10) };
    let recorded = [Recorded::Crowd(RecordedCrowd { scope: "queues".into(), source: "tasks".into(), crowd })];
    let seen = |scope, trouble, hour, minute| was_recorded_before(&recorded, scope, trouble, &at(hour, minute));
    assert!(seen("queues", "workers", 11, 15), "the usual time until the next read");
    assert!(seen("queues", "workers", 12, 9), "a collector with many databases reads less often");
    assert!(!seen("queues", "workers", 12, 10), "too long ago to be the same shortage");
    assert!(!seen("queues", "workers", 11, 10), "the same read again is no second one");
    assert!(!seen("queues", "memory", 11, 15) && !seen("others", "workers", 11, 15));
}

/// A request that waits for its client. The server has just started the wait again, or not.
fn at_client(id: u32, waited_ms: u64, cpu_ms: u64, logical_reads: u64) -> Point {
    let mut row = waits(id, Some(waited_ms));
    row.waiting_on_lock = Some(false);
    row.wait.as_mut().unwrap().native_type = Some("CLIENT_WRITE".into());
    let count = |count| Some(Counter::new(count));
    row.request_counters = Some(ActivityCounters {
        cpu_ms: count(cpu_ms),
        logical_reads: count(logical_reads),
        physical_reads: count(0),
        writes: count(41_067),
        ..ActivityCounters::default()
    });
    row
}

/// What these polls open, one after the other: the second, whether the poll is complete, and what it sees.
fn opened_by(polls: &[(u32, bool, Option<Point>)]) -> Vec<usize> {
    let mut all = Polls::default();
    let mut look = |(second, complete, row): &(u32, bool, Option<Point>)| {
        all.after(*second, *complete, &[(CLIENT, row.as_slice())], false).len()
    };
    polls.iter().map(&mut look).collect()
}

/// The numbers are those of SQL Server while a client had stopped.
#[test]
fn a_client_that_has_stopped_opens_a_case_in_the_second_poll_however_long_its_wait_seems() {
    for waited in [304, 1_994] {
        let polls = [
            (0, true, Some(at_client(60, waited, 2_063, 246_998))),
            (61, true, Some(at_client(60, 558, 2_065, 246_998))),
        ];
        assert_eq!(opened_by(&polls), [0, 1], "{waited} ms");
    }
}

/// So are these, while a client took 40 KB a second.
#[test]
fn a_client_that_reads_slowly_opens_no_case() {
    let reads = [(18_085, 245_793), (18_094, 246_504), (18_104, 247_216), (18_118, 248_643)];
    let polls = reads
        .iter()
        .zip([0, 61, 121, 182])
        .map(|((cpu, reads), at)| (at, true, Some(at_client(60, 1_711, *cpu, *reads))));
    assert_eq!(opened_by(&polls.collect::<Vec<_>>()), [0; 4]);
    let computes = [(0, true, Some(at_client(60, 1_711, 100, 7))), (60, true, Some(at_client(60, 1_711, 114, 7)))];
    assert_eq!(opened_by(&computes), [0, 0], "it can work without reading");
}

#[test]
fn a_request_that_stood_still_between_two_close_polls_needs_a_later_one() {
    let still = |at| (at, true, Some(at_client(60, 1_500, 2_063, 246_998)));
    assert_eq!(opened_by(&[still(0), still(3), still(6), still(49), still(50)]), [0, 0, 0, 0, 1]);
}

#[test]
fn another_request_or_another_wait_starts_from_the_beginning() {
    let first = at_client(60, 1_500, 2_063, 246_998);
    let mut another_request = first.clone();
    another_request.key.request.as_mut().unwrap().generation = "request-60-b".into();
    let mut another_session = first.clone();
    another_session.key.session.generation = "login-60-b".into();
    let mut another_wait = first.clone();
    another_wait.wait.as_mut().unwrap().native_type = Some("PAGE_LOCK".into());
    for next in [another_request, another_session, another_wait] {
        let polls = [(0, true, Some(first.clone())), (60, true, Some(next.clone())), (120, true, Some(next))];
        assert_eq!(opened_by(&polls), [0, 0, 1]);
    }
    let pause = [(0, true, Some(first.clone())), (60, true, None), (120, true, Some(first))];
    assert_eq!(opened_by(&pause), [0, 0, 0], "a complete poll didn't see it wait");
}

#[test]
fn a_poll_that_failed_in_between_is_no_poll_and_one_that_left_others_out_is_one() {
    let work = |at, complete, reads| (at, complete, Some(at_client(60, 1_500, 2_063, reads)));
    assert_eq!(opened_by(&[work(0, true, 7), (60, false, None), work(120, true, 7)]), [0, 0, 1], "it forgets nothing");
    assert_eq!(opened_by(&[work(0, true, 7), (60, false, None), work(120, true, 8)]), [0, 0, 0], "it confirms nothing");
    assert_eq!(opened_by(&[work(0, false, 7), work(60, false, 7)]), [0, 1], "both saw the request itself");
    let moved = [work(0, true, 7), work(60, false, 8), work(80, true, 8), work(110, true, 8)];
    assert_eq!(opened_by(&moved), [0, 0, 0, 1], "it counts from its last read on");
}

#[test]
fn a_request_without_these_counters_is_judged_by_the_time_of_its_wait() {
    let without = |waited, change: fn(&mut ActivityCounters)| {
        let mut row = at_client(60, waited, 2_063, 246_998);
        change(row.request_counters.as_mut().unwrap());
        row
    };
    for change in
        [|work: &mut ActivityCounters| work.cpu_ms = None, |work: &mut ActivityCounters| work.logical_reads = None]
    {
        let short = Some(without(999, change));
        assert_eq!(opened_by(&[(0, true, short.clone()), (60, true, short)]), [0, 0], "it isn't known to do nothing");
        assert_eq!(opened_by(&[(0, true, Some(without(1_000, change)))]), [1]);
    }
    let mut unmeasured = without(0, |_| ());
    unmeasured.request_counters = None;
    unmeasured.wait.as_mut().unwrap().elapsed_ms = None;
    let polls = [(0, true, Some(unmeasured.clone())), (60, true, Some(unmeasured))];
    assert_eq!(opened_by(&polls), [0, 0], "nobody knows whether it took any rows in between");
}

#[test]
fn a_session_that_a_lock_case_names_opens_no_second_one() {
    let head = [at_client(51, 1_500, 2_063, 246_998)];
    let waiter = |waited| {
        let mut row = waits(60, Some(waited));
        row.wait.as_mut().unwrap().owners = vec![session_owner(&head[0])];
        [row]
    };
    let mut polls = Polls::default();
    assert_eq!(
        polls.take(0, true, &[(ALONE, &waiter(1_000)), (CLIENT, &head)]),
        ["60"],
        "the lock case waits for nothing"
    );
    assert_eq!(polls.take(1, true, &[(ALONE, &waiter(61_000)), (CLIENT, &head)]), ["60"]);
    assert_eq!(polls.take(2, true, &[(ALONE, &waiter(999)), (CLIENT, &head)]), ["51"], "no lock case names it now");
}

#[test]
fn an_open_case_of_a_client_goes_on_whatever_the_request_does() {
    let mut polls = Polls::default();
    for (minute, reads) in [(0, 10), (1, 20), (2, 20)] {
        assert_eq!(polls.look(minute, true, &[(CLIENT, &[at_client(60, 5, reads, reads)])], true), ["60"]);
        assert!(polls.last.as_ref().unwrap().short.still.is_empty(), "nobody has to recognize it any more");
    }
}

/// The server only counted those who wait for a lock, and one request stands for them. The read has none of them.
fn long_queue(polls: &mut Polls, seconds: u32, at_least: u32) -> usize {
    let at = UtcInstant::parse(&format!("2026-11-13T11:{:02}:{:02}Z", seconds / 60, seconds % 60)).unwrap();
    let mut watch = watched(polls.last.as_ref(), (&SourcePartition::Target, &"a".repeat(64)), &at, false);
    let stands_for_all = request::<std::convert::Infallible>("51");
    let counted = Some(CountedWaiters { at_least, longest_ms: None });
    let seen = SharedWait { waiting: vec![], counted, ..SharedWait::of_one(ALONE, &stands_for_all) };
    let opened =
        worth_a_case(vec![seen], |_| false, |_, _| false, false, two(&polls.last, &at), &mut watch).cases.len();
    polls.last = Some(watch);
    opened
}

#[test]
fn a_queue_that_only_the_server_counted_opens_a_case_in_the_second_of_two_polls_in_a_row() {
    let mut polls = Polls::default();
    assert_eq!((long_queue(&mut polls, 0, 201), long_queue(&mut polls, 60, 201)), (0, 1));
    let mut polls = Polls::default();
    assert_eq!(long_queue(&mut polls, 0, 201), 0);
    assert_eq!(polls.after(60, false, &[], false), NOTHING);
    assert_eq!(long_queue(&mut polls, 120, 201), 0, "the poll in between saw no such queue");
    assert_eq!(long_queue(&mut polls, 180, 201), 1);
}
