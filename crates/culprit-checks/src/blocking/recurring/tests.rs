use super::*;
use crate::blocking::made_up_engine::{Point, WaitsFor, index, request, waits_on};
use culprit_check_kit::incident_limit::WaitLimit;
use culprit_model::{
    NativeIdentity,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::blocking::EndedCase;

fn page(id: &str) -> Contended {
    Contended::Resource(ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new(id) })
}

fn waiter(id: &str, waited_ms: u64) -> Point {
    let mut row = request(id);
    waits_on(&mut row, vec![]);
    row.wait.as_mut().unwrap().elapsed_ms = Some(Counter::new(waited_ms));
    row
}

/// What one poll shows without another one before it.
fn in_one_poll<'a>(waits: impl IntoIterator<Item = (WaitsFor, &'a Point)>) -> Vec<SharedWait<'a, WaitsFor, Point>> {
    let at = UtcInstant::parse("2026-08-01T16:00:00Z").unwrap();
    shared_waits(waits, TwoPolls::new(None, "scope", &at))
}

/// What a poll at some second of the day found.
enum Poll {
    /// So many requests waited for the page.
    Seen(u32),
    Quiet,
    /// It didn't see every session, and nobody waited among those that it saw.
    Incomplete,
}
use Poll::{Incomplete, Quiet, Seen};

/// The case that is open, and those that ended before it.
#[derive(Default)]
struct Polls {
    watch: Option<PollWatch>,
    open: Option<(u32, WaitRecurrence)>,
    last_seen: Option<UtcInstant>,
    ended: Vec<(u32, WaitRecurrence)>,
}

impl Polls {
    fn take(&mut self, second: i64, poll: &Poll) {
        let (hour, minute) = (16 + second / 3_600, second / 60 % 60);
        let at = UtcInstant::parse(&format!("2026-08-01T{hour:02}:{minute:02}:{:02}Z", second % 60)).unwrap();
        let mut watch =
            watched(self.watch.as_ref(), (&SourcePartition::Target, "scope"), &at, !matches!(poll, Incomplete));
        if let Seen(waiters) = poll {
            let id = self.open.as_ref().map_or(self.ended.len() as u32 + 1, |(id, _)| *id);
            let case = self.open.as_ref().map(|(_, case)| case);
            self.open = Some((id, seen_again(case, page("7:1:4144"), *waiters, 0, &watch)));
            self.last_seen = Some(at);
        } else if let Some((id, case)) = self.open.take_if(|(_, case)| is_over(case, &watch)) {
            let last_seen_at = self.last_seen.clone().unwrap();
            watch.remember(EndedCase { id: id.to_string(), waited_for: case.waited_for.clone(), last_seen_at });
            self.ended.push((id, case));
        }
        self.watch = Some(watch);
    }

    /// One poll a minute, from `minutes.start` on.
    fn every_minute(&mut self, minutes: std::ops::Range<i64>, poll: impl Fn(i64) -> Poll) {
        minutes.for_each(|minute| self.take(minute * 60, &poll(minute)));
    }

    fn open(&self) -> (u32, u32, u32) {
        let (id, case) = self.open.as_ref().expect("an open case");
        (*id, case.samples, case.polls)
    }
}
#[test]
fn a_burst_over_the_full_hour_is_one_case() {
    let mut polls = Polls::default();
    polls.every_minute(55..66, |_| Seen(3));
    assert_eq!(polls.open(), (1, 11, 11));
}

#[test]
fn a_page_that_is_contended_for_three_hours_is_one_case_that_says_how_often_it_was_seen() {
    let mut polls = Polls::default();
    polls.every_minute(0..180, |minute| if minute % 14 == 0 { Seen(1 + minute as u32 / 14) } else { Quiet });
    assert_eq!(polls.open(), (1, 13, 169), "the last sample was in minute 168");
    let (_, case) = polls.open.as_ref().unwrap();
    assert_eq!((case.most_waiting, case.waiting), (13, (1..=13).sum()));
    let said = how_often(case);
    assert_eq!(said[1].render(), "In all of these samples together, 91 requests waited for it.");
    assert!(polls.ended.is_empty());
}

#[test]
fn a_case_ends_after_fifteen_quiet_minutes_and_a_later_one_names_it() {
    let mut polls = Polls::default();
    polls.every_minute(0..15, |minute| if minute == 0 { Seen(5) } else { Quiet });
    assert_eq!(polls.open(), (1, 1, 1), "fourteen quiet minutes");
    polls.every_minute(15..16, |_| Quiet);
    assert!(polls.open.is_none());
    polls.every_minute(16..17, |_| Seen(2));
    let (id, later) = polls.open.as_ref().unwrap();
    assert_eq!((*id, later.samples, later.polls, later.most_waiting), (2, 1, 1, 2));
    assert_eq!(later.waiting, 2, "it counts anew");
    assert_eq!(how_often(later).len(), 2, "one sample says it already, and the other sentence names the earlier case");
    assert_eq!(later.earlier.as_ref().map(|earlier| earlier.id.as_str()), Some("1"));
}

#[test]
fn time_without_a_complete_poll_is_not_quiet() {
    let mut polls = Polls::default();
    polls.take(0, &Seen(5));
    // Every poll of the next sixteen minutes failed.
    polls.take(17 * 60, &Quiet);
    assert_eq!(polls.open(), (1, 1, 1));
    polls.every_minute(18..40, |_| Incomplete);
    assert_eq!(polls.open(), (1, 1, 1), "a poll that misses sessions can miss the wait too");
    polls.every_minute(40..41, |_| Seen(1));
    assert_eq!(polls.open(), (1, 2, 25), "24 more polls, however much they saw");
}

#[test]
fn slow_polls_need_more_time_to_be_sure() {
    let mut polls = Polls::default();
    polls.take(0, &Seen(5));
    for round in 1..8 {
        polls.take(round * 600, &Quiet);
        assert!(polls.open.is_some(), "poll {round} says something about two minutes only");
    }
    polls.take(4_800, &Quiet);
    assert!(polls.open.is_none());
}

#[test]
fn a_clock_that_goes_back_covers_nothing() {
    let mut polls = Polls::default();
    polls.take(3_600, &Seen(5));
    let before = polls.watch.as_ref().unwrap().reached;
    polls.take(0, &Quiet);
    let after = polls.watch.as_ref().unwrap().reached;
    assert_eq!((after.polls, after.covered_ms), (before.polls + 1, before.covered_ms));
}

#[test]
fn another_server_counts_its_own_polls() {
    let mut polls = Polls::default();
    polls.every_minute(0..30, |_| Seen(1));
    let at = polls.watch.as_ref().unwrap().at.clone();
    let other = watched(polls.watch.as_ref(), (&SourcePartition::Target, "other"), &at, true);
    assert_eq!((other.reached.polls, other.reached.covered_ms.get(), other.ended.len()), (1, 0, 0));
    let (_, case) = polls.open.unwrap();
    let again = seen_again(Some(&case), case.waited_for.clone(), 1, 0, &other);
    assert_eq!((again.samples, again.polls), (31, 31));
    assert!(!is_over(&case, &other));
}

#[test]
fn everybody_who_waits_for_one_page_is_one_group_and_the_longest_wait_shows_it() {
    let rows = [waiter("61", 5), waiter("62", 40), waiter("63", 9), waiter("64", 7)];
    let pages = [page("7:1:4144"), page("7:1:4144"), page("7:1:4144"), page("7:1:9")];
    let shared = in_one_poll(pages.map(|page| WaitsFor(Some(page), WaitLimit::WAIT)).into_iter().zip(&rows));
    let told = shared.iter().map(|one| (one.wait.0.clone(), one.shown_by.key.session.id.as_str(), one.waiting.len()));
    assert_eq!(told.collect::<Vec<_>>(), [(Some(page("7:1:4144")), "62", 3), (Some(page("7:1:9")), "64", 1)]);
}

/// Two pages at once are two troubles with two causes.
#[test]
fn a_wait_for_another_page_belongs_to_another_case() {
    let at = UtcInstant::parse("2026-08-01T16:00:00Z").unwrap();
    let watch = watched(None, (&SourcePartition::Target, "scope"), &at, true);
    let case = seen_again(None, page("7:1:4144"), 5, 0, &watch);
    assert!(is_same_trouble(&case, &page("7:1:4144")) && !is_same_trouble(&case, &page("7:1:4145")));
}

#[test]
fn a_question_that_came_too_late_is_asked_again_less_and_less_often() {
    let late = Some(&DiagnosticAnalysisIssue::NativeContextGone);
    let mut polls = Polls::default();
    let mut asked = vec![];
    for minute in 0..60 {
        polls.take(minute * 60, &Seen(1));
        let (_, case) = polls.open.as_ref().unwrap();
        asked.extend(asks_again(case, false, late).then_some(minute + 1));
        assert!(!asks_again(case, true, late), "it has an answer");
        assert!(!asks_again(case, false, None), "the first question is still open");
        assert!(!asks_again(case, false, Some(&DiagnosticAnalysisIssue::Unsupported)), "it would fail again");
    }
    assert_eq!(asked, [1, 2, 4, 8, 16, 32]);
}

#[test]
fn a_case_gets_its_question_from_the_first_poll_that_names_somebody() {
    let nobody = DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Wait };
    let mut counted = waiter("51", 0);
    counted.key.request = None;
    let named = waiter("60", 5_000);
    assert!(names_the_first(&[&counted, &named], Some(&nobody)));
    assert!(!names_the_first(&[&counted], Some(&nobody)), "the server still only counts them");
    assert!(!names_the_first(&[&named], None), "its question is open already");
    let other = DiagnosticAnalysisIssue::MissingNativeIdentity { part: MissingIdentity::Statement };
    assert!(!names_the_first(&[&named], Some(&other)), "somebody was named before");
}

/// Otherwise the poll that asks again would find the question closed, and nobody would ever ask it.
#[test]
fn a_question_stays_open_for_every_poll_that_may_ask_it_again() {
    let late = Some(&DiagnosticAnalysisIssue::NativeContextGone);
    let other = Some(&DiagnosticAnalysisIssue::EvidenceUnavailable);
    let queued = Some(&DiagnosticAnalysisIssue::Queued);
    for (is_open, issue, stays) in
        [(false, late, true), (true, late, true), (true, queued, true), (true, None, true), (false, other, false)]
    {
        assert_eq!(may_ask_again(false, is_open, issue), stays, "{is_open} {issue:?}");
        assert!(!may_ask_again(true, is_open, issue), "it has an answer");
    }
}

#[test]
fn the_words_count_samples_and_claim_nothing_about_the_time_between_them() {
    let mut polls = Polls::default();
    polls.every_minute(0..40, |minute| if minute % 13 == 0 { Seen(2) } else { Quiet });
    let words = |case: &WaitRecurrence| how_often(case).iter().map(Message::render).collect::<Vec<_>>();
    let (_, case) = polls.open.as_ref().unwrap();
    assert_eq!(
        words(case),
        [
            "The activity poll saw this wait in 4 of 40 samples. The largest number of requests that waited for it at the \
             same moment was 2.",
            "In all of these samples together, 8 requests waited for it.",
        ]
    );
    polls.every_minute(40..60, |minute| if minute == 59 { Seen(1) } else { Quiet });
    let (_, case) = polls.open.as_ref().unwrap();
    assert_eq!(
        words(case),
        [
            "The activity poll saw this wait in 1 of 1 samples. The largest number of requests that waited for it at the \
             same moment was 1.",
            "The same wait was last seen at 2026-08-01T16:39:00Z, in an incident that had ended before this one began.",
        ]
    );
}

/// The request that opened the case can still wait when others have waited longer.
#[test]
fn a_case_is_shown_by_the_request_that_opened_it_as_long_as_that_one_waits() {
    let rows = [waiter("61", 5), waiter("62", 40)];
    let shown = |opened: &Point| {
        let wait = WaitsFor(Some(page("7:1:4144")), WaitLimit::WAIT);
        let shared = in_one_poll(rows.iter().map(|row| (wait.clone(), row)));
        let [shared] = <[_; 1]>::try_from(shared).unwrap_or_else(|_| panic!("one group"));
        let case = shared.of_case(wait.clone(), Some(&opened.key));
        assert_eq!(case.waiting.len(), 2);
        case.shown_by.key.session.id.clone()
    };
    assert_eq!((shown(&rows[0]), shown(&waiter("70", 5))), ("61".into(), "62".into()));
}

#[test]
fn a_shortage_goes_on_as_long_as_somebody_waits_for_the_same_kind_of_thing() {
    use culprit_protocol::activity::ActivityWaitClass::{CompilationAdmission, ExecutionGrant};
    let mut row = waiter("61", 5);
    row.wait.as_mut().unwrap().class = Some(ExecutionGrant);
    let rows = [row];
    let index = index(&rows);
    let (memory, compiling) = (Contended::Shortage(ExecutionGrant), Contended::Shortage(CompilationAdmission));
    assert!(!nobody_waits_for(&index, true, &memory, None) && nobody_waits_for(&index, true, &compiling, None));
    assert!(!nobody_waits_for(&index, false, &compiling, None), "somebody can be missing");
}

#[test]
fn a_client_is_only_still_waited_for_if_the_request_that_showed_it_last_waits() {
    let row = waiter("61", 5);
    let client = Contended::Client(row.wait_for_client().unwrap());
    let rows = [row];
    let index = index(&rows);
    let ended = |last_shown_by: &Point| nobody_waits_for(&index, true, &client, Some(&last_shown_by.key));
    assert!(!ended(&rows[0]));
    assert!(ended(&waiter("70", 5)), "every request of an application waits for it for a moment");
}

#[test]
fn quiet_time_is_the_same_for_polls_and_for_recorded_reads() {
    let quiet = quiet_before_the_end(IncidentLimit::Wait(WaitLimit::WAIT));
    assert_eq!(quiet, Duration::from_millis(QUIET_MS));
    let of_a_session = quiet_before_the_end(IncidentLimit::HOLDS_CLEANUP_BACK);
    assert_eq!(of_a_session, Duration::ZERO, "a session that is gone holds nothing back");
}
