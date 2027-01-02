use super::*;
use crate::{
    blocking::{
        made_up_engine::{Point, in_transaction, request, waits_on},
        watch_pauses, watched,
    },
    ledger::{HoursBefore, Ledger, LedgerPages, began_in, scope_of_polls, usual_run, with_run},
};
use culprit_model::{
    Result,
    ledger::{DayPage, HourPage, UtcHour},
};
use culprit_protocol::{SourcePartition, activity::ActivityWaitClass};

const MINUTE: u64 = 60_000;
const DATABASE: &str = "shop";

/// A request with this statement, that began `ran` minutes ago.
fn runs(id: &str, hash: &str, ran: u64) -> Point {
    let mut row = in_transaction(request(id), "one");
    row.elapsed_ms = Some(Counter::new(ran * MINUTE));
    row.query_hash = Some(hash.into());
    row
}

fn waits_for_a_lock(mut row: Point, minutes: u64) -> Point {
    waits_on(&mut row, vec![]);
    row.wait.as_mut().unwrap().elapsed_ms = Some(Counter::new(minutes * MINUTE));
    row
}

fn pauses(mut row: Point) -> Point {
    waits_on(&mut row, vec![]);
    row.waiting_on_lock = Some(false);
    row.wait.as_mut().unwrap().class = Some(ActivityWaitClass::OwnPause);
    row
}

fn statement(hash: &str) -> RunKey {
    RunKey::Statement { hash: hash.into() }
}

fn usual(minutes: u64) -> UsualRun {
    let longest_ms = Counter::new(minutes * MINUTE);
    UsualRun { longest_ms, extent: WorkExtent::Exact, of: UsualRunOf::Work, limit_ms: 2 * longest_ms.get() as u32 }
}

/// In the first hour of 13 November.
fn began_at_midnight(key: RunKey) -> EarlierRuns {
    EarlierRuns { key, began: UtcHour::containing(&UtcInstant::parse("2026-11-13T00:00:00Z").unwrap()) }
}

#[derive(Default)]
struct Pages(Vec<HourPage>);

impl LedgerPages for Pages {
    fn hours(&self, scope: &str, hours: HoursBefore) -> Result<Vec<HourPage>> {
        let wanted: BTreeSet<_> = hours.iter().collect();
        Ok(self.0.iter().filter(|page| page.scope == scope && wanted.contains(&page.hour)).cloned().collect())
    }

    fn days(&self, _: &str, _: crate::ledger::DaysBefore) -> Result<Vec<DayPage>> {
        Ok(vec![])
    }
}

impl Pages {
    fn save(&mut self, run: &LongRequest) {
        let at = self.0.iter().position(|page| page.hour == began_in(&run.seen_at, run.longest_ms));
        let page = at.map(|at| self.0.remove(at));
        self.0.extend(with_run(page.clone(), &scope_of_polls(DATABASE), run).unwrap().or(page));
    }

    fn known(&self, wanted: BTreeSet<EarlierRuns>, at: &UtcInstant) -> BTreeMap<EarlierRuns, UsualRun> {
        let window = HoursBefore { before: UtcHour(UtcHour::containing(at).0 + 1), hours: 11 * 24 };
        let ledger = [Ledger::open(self, &scope_of_polls(DATABASE), window).unwrap()];
        wanted.into_iter().filter_map(|run| Some((run.clone(), usual_run(&ledger, &run.key, run.began)?))).collect()
    }
}

/// Polls of one server, one after the other, with a ledger that has the runs that ended.
#[derive(Default)]
struct Polls {
    last: Option<PollWatch>,
    pages: Pages,
}

impl Polls {
    /// The requests that this poll finds too long.
    fn take(&mut self, minute: u64, complete: bool, rows: &[Point]) -> Vec<String> {
        let (day, hour, minute) = (13 + minute / 1_440, minute / 60 % 24, minute % 60);
        let at = UtcInstant::parse(&format!("2026-11-{day}T{hour:02}:{minute:02}:00Z")).unwrap();
        let before = self.last.take();
        let known = self.pages.known(runs_to_look_up(rows, before.as_ref(), &at), &at);
        let policy = ActivityPolicy::default();
        let mut watch = watched(before.as_ref(), (&SourcePartition::Target, &"a".repeat(64)), &at, complete);
        watch_pauses(rows, complete, before.as_ref(), &mut watch);
        let limits = RunLimits::with_earlier_runs(&policy, &known);
        let long = long_requests(rows, complete, before.as_ref(), limits, &mut watch);
        assert!(watch.is_valid());
        for run in ended_runs(before.as_ref(), &watch) {
            self.pages.save(run);
        }
        let too_long = |row: &&Point| {
            let limit = running_limit_ms(row, &policy, &long);
            limit.is_some_and(|limit| row.elapsed_ms.is_some_and(|ran| ran.get() >= u64::from(limit)))
        };
        self.last = Some(watch);
        rows.iter().filter(too_long).map(|row| row.key.session.id.clone()).collect()
    }

    /// What the ledger says about the statement after one run that took `minutes`, as `rows` show it.
    fn after(rows: impl Fn(u64) -> Point, minutes: u64) -> Option<u64> {
        let mut polls = Self::default();
        for minute in 0..minutes {
            polls.take(minute, true, &[rows(minute)]);
        }
        polls.take(minutes, true, &[]);
        let at = polls.last.unwrap().at;
        let wanted = EarlierRuns { key: statement("0A"), began: UtcHour::containing(&at) };
        let known = polls.pages.known([wanted].into(), &at);
        known.values().next().map(|run| run.longest_ms.get() / MINUTE)
    }
}

#[test]
fn the_ledger_gets_the_longest_time_that_a_poll_saw_of_a_run_that_ended() {
    assert_eq!(Polls::after(|minute| runs("60", "0A", minute), 8), Some(7));
}

#[test]
fn a_run_that_mostly_waited_for_a_lock_says_nothing_about_the_next_one() {
    let blocked = |from: u64| {
        move |minute: u64| match minute.checked_sub(from) {
            Some(waited) => waits_for_a_lock(runs("60", "0A", minute), waited),
            None => runs("60", "0A", minute),
        }
    };
    assert_eq!(Polls::after(blocked(1), 10), None);
    assert_eq!(Polls::after(blocked(7), 10), Some(9), "only the end of it");
}

#[test]
fn a_request_that_pauses_between_its_rounds_never_says_how_long_its_work_takes() {
    let job = |minute: u64| match minute % 2 {
        0 => pauses(runs("60", "0A", minute)),
        _ => runs("60", "0A", minute),
    };
    assert_eq!(Polls::after(job, 10), None);
    let first_round = |minute: u64| match minute {
        0..5 => runs("60", "0A", minute),
        _ => pauses(runs("60", "0A", minute)),
    };
    assert_eq!(Polls::after(first_round, 10), None, "it goes on after its first round");
}

#[test]
fn an_incomplete_poll_ends_no_run() {
    let mut polls = Polls::default();
    polls.take(1, true, &[runs("60", "0A", 2)]);
    polls.take(2, false, &[]);
    assert!(polls.pages.0.is_empty());
    polls.take(3, true, &[runs("60", "0A", 4)]);
    assert_eq!(polls.last.as_ref().unwrap().long.len(), 1);
    polls.take(4, true, &[]);
    assert_eq!(polls.pages.0.len(), 1);
}

/// What the poll left out may still run. Nobody waits for it for ever, and nothing is remembered twice.
#[test]
fn an_incomplete_poll_keeps_what_it_did_not_list_for_a_while() {
    let mut polls = Polls::default();
    let kept = |polls: &Polls| {
        let long = polls.last.iter().flat_map(|watch| &watch.long);
        long.map(|one| (one.request.session.id.clone(), one.longest_ms.get() / MINUTE)).collect::<Vec<_>>()
    };
    polls.take(1, true, &[runs("60", "0A", 2), runs("61", "0B", 5)]);
    polls.take(2, false, &[runs("60", "0A", 3)]);
    assert_eq!(kept(&polls), [("61".into(), 5), ("60".into(), 3)]);
    polls.take(1 + QUIET_MS / MINUTE, false, &[]);
    assert_eq!(kept(&polls), [("60".into(), 3)]);
}

/// It runs for a minute in each hour, and for 40 minutes in one hour of the night.
#[test]
fn a_job_that_is_longer_each_night_opens_incidents_in_at_most_two_nights() {
    // At two there are only two earlier runs, so the first long one is already taken for a normal one.
    for (night, with_incident) in [(2, vec![0]), (20, vec![0, 1])] {
        let mut polls = Polls::default();
        let mut nights = BTreeSet::new();
        for hour in 0..8 * 24_u64 {
            let lasts = if hour % 24 == night { 40 } else { 2 };
            for minute in 0..lasts {
                let row = runs(&hour.to_string(), "0A", minute);
                if !polls.take(hour * 60 + minute, true, &[row]).is_empty() {
                    nights.insert(hour / 24);
                }
            }
            polls.take(hour * 60 + lasts, true, &[]);
        }
        assert_eq!(nights.into_iter().collect::<Vec<_>>(), with_incident, "at {night}");
        let start = 8 * 24 * 60;
        let mut is_long = |ran: &u64| !polls.take(start + ran, true, &[runs("99", "0A", *ran)]).is_empty();
        assert_eq!((1..=90).find(|ran| is_long(ran)), Some(78), "twice the 39 minutes that the polls saw");
    }
}

/// What a request runs is looked up when a poll first sees it, and the first answer counts for the whole run.
#[test]
fn the_first_look_that_finds_an_earlier_run_decides() {
    let policy = ActivityPolicy::default();
    let mut last: Option<PollWatch> = None;
    let mut look = |minute: u32, hash: &str, known: &[(&str, u64)]| {
        let rows = [runs("60", hash, u64::from(minute))];
        let at = UtcInstant::parse(&format!("2026-11-13T00:{minute:02}:00Z")).unwrap();
        let known: BTreeMap<_, _> =
            known.iter().map(|(hash, minutes)| (began_at_midnight(statement(hash)), usual(*minutes))).collect();
        let mut watch = watched(last.as_ref(), (&SourcePartition::Target, &"a".repeat(64)), &at, true);
        let asks = runs_to_look_up(&rows, last.as_ref(), &at);
        let limits = RunLimits::with_earlier_runs(&policy, &known);
        let long = long_requests(&rows, true, last.as_ref(), limits, &mut watch);
        let limit = running_limit_ms(&rows[0], &policy, &long).map(|limit| u64::from(limit) / MINUTE);
        last = Some(watch);
        (asks.into_iter().map(|run| run.key).collect::<Vec<_>>(), limit)
    };
    assert_eq!(look(1, "0A", &[]), (vec![statement("0A")], Some(5)));
    assert_eq!(look(2, "0A", &[]), (vec![], Some(5)), "it was asked already");
    assert_eq!(look(3, "0B", &[("0B", 10)]), (vec![statement("0B")], Some(20)));
    assert_eq!(look(4, "0C", &[("0C", 90)]), (vec![], Some(20)));
}

#[test]
fn a_request_that_nobody_can_recognize_has_the_limit_for_unknown_ones() {
    let mut polls = Polls::default();
    let row = |ran| runs("60", "00", ran);
    assert!(polls.take(4, true, &[row(4)]).is_empty());
    assert_eq!(polls.take(5, true, &[row(5)]), ["60"]);
    let kept = &polls.last.unwrap().long;
    assert_eq!((kept.len(), kept[0].keys.len(), kept[0].usual.as_ref()), (1, 0, None), "it says nothing of other runs");
}

#[test]
fn more_long_requests_than_there_is_room_for_leave_out_the_shortest() {
    let rows: Vec<_> = (0..70).map(|id| runs(&id.to_string(), "0A", 100 - id)).collect();
    let mut watch = watched(
        None,
        (&SourcePartition::Target, &"a".repeat(64)),
        &UtcInstant::parse("2026-11-13T00:00:00Z").unwrap(),
        true,
    );
    let long = long_requests(&rows, true, None, (&ActivityPolicy::default()).into(), &mut watch);
    assert_eq!((long.len(), watch.long.len()), (70, MAX_LONG_REQUESTS));
    assert_eq!(watch.long[0].longest_ms.get(), 100 * MINUTE);
}

#[test]
fn a_case_lists_its_last_runs_and_counts_the_others() {
    let policy = ActivityPolicy::default();
    let mut case: Option<LongRuns> = None;
    for id in 0..40_u32 {
        let row = runs(&id.to_string(), "0A", 45);
        let at = UtcInstant::parse(&format!("2026-11-13T00:{id:02}:00Z")).unwrap();
        let began = began_in(&at, row.elapsed_ms.unwrap());
        let mut watch = watched(None, (&SourcePartition::Target, &"a".repeat(64)), &at, true);
        let known = [(EarlierRuns { key: statement("0A"), began }, usual(20))].into();
        let long = long_requests([&row], true, None, RunLimits::with_earlier_runs(&policy, &known), &mut watch);
        let next = too_long_again(case.as_ref(), &[&row], &long, &watch);
        assert!(next.is_valid());
        assert!(case.as_ref().is_none_or(|before| before.may_become(&next, true) && !before.may_become(&next, false)));
        case = Some(next);
    }
    let case = case.unwrap();
    assert_eq!((case.runs.len(), case.left_out, case.count()), (MAX_LISTED_RUNS, 8, 40));
    assert_eq!((case.keys.as_slice(), &case.usual), ([statement("0A")].as_slice(), &Some(usual(20))));
}

#[test]
fn an_incident_says_what_it_was_compared_with() {
    let case = |usual: Option<UsualRun>| {
        let row = runs("60", "0A", 43);
        let mut watch = watched(
            None,
            (&SourcePartition::Target, &"a".repeat(64)),
            &UtcInstant::parse("2026-11-13T00:50:00Z").unwrap(),
            true,
        );
        let known: BTreeMap<_, _> = usual.map(|run| (began_at_midnight(statement("0A")), run)).into_iter().collect();
        let policy = ActivityPolicy::default();
        let long = long_requests([&row], true, None, RunLimits::with_earlier_runs(&policy, &known), &mut watch);
        how_long(&too_long_again(None, &[&row], &long, &watch))
    };
    let said = |usual| case(usual).iter().map(Message::render).collect::<Vec<_>>();
    assert_eq!(
        said(Some(usual(18))),
        ["The activity polls saw it run for 43 min. The longest earlier run took 18 min."]
    );
    assert_eq!(
        said(Some(UsualRun { extent: WorkExtent::AtLeast, ..usual(18) })),
        ["The activity polls saw it run for 43 min. The longest earlier run took at least 18 min."]
    );
    let of_caller = |of| said(Some(UsualRun { extent: WorkExtent::AtLeast, of, ..usual(18) }));
    assert_eq!(
        of_caller(UsualRunOf::CallerAtThisHour),
        [
            "The activity polls saw it run for 43 min. The longest request that the same login and program sent at about this \
          hour, with the same procedure or statement in it, took at least 18 min."
        ]
    );
    assert_eq!(
        of_caller(UsualRunOf::Caller),
        ["The activity polls saw it run for 43 min. The longest request of the same login and program with the same \
          procedure or statement in it took at least 18 min."]
    );
    assert_eq!(said(None), ["The activity polls saw it run for 43 min. No earlier run is known."]);
}

/// The first poll that sees these requests.
fn long(rows: &[Point]) -> (Vec<LongRequest>, PollWatch) {
    let at = UtcInstant::parse("2026-11-13T00:50:00Z").unwrap();
    let mut watch = watched(None, (&SourcePartition::Target, &"a".repeat(64)), &at, true);
    let long = long_requests(rows, true, None, (&ActivityPolicy::default()).into(), &mut watch);
    (long, watch)
}

fn sessions(work: &SameWork<'_, u8, Point>) -> (Option<u8>, Vec<String>) {
    (work.continues, work.runs.iter().map(|row| row.key.session.id.clone()).collect())
}

#[test]
fn runs_of_the_same_statement_are_one_case_and_a_request_without_a_key_stays_alone() {
    let rows =
        [runs("60", "0A", 9), runs("61", "0B", 30), runs("62", "0A", 20), runs("63", "00", 8), runs("64", "00", 7)];
    let (long, _) = long(&rows);
    let work = same_work(&rows.iter().collect::<Vec<_>>(), &long, std::iter::empty::<OpenRuns<'_, u8>>());
    let mut found: Vec<_> = work.iter().map(|work| sessions(work).1.join(" ")).collect();
    found.sort();
    assert_eq!(found, ["61", "62 60", "63", "64"]);
    assert!(work.iter().all(|work| work.longest.key == work.runs[0].key));
}

#[test]
fn a_case_goes_on_with_another_run_and_two_cases_never_share_one() {
    let first = runs("60", "0A", 9);
    let (seen, watch) = long(std::slice::from_ref(&first));
    let case = too_long_again(None, &[&first], &seen, &watch);
    let unknown = runs("70", "00", 9);
    let (seen, watch) = long(std::slice::from_ref(&unknown));
    let alone = too_long_again(None, &[&unknown], &seen, &watch);
    let open = || {
        [(1, &first, &case), (2, &unknown, &alone)].map(|(id, row, case)| OpenRuns {
            id,
            request: &row.key,
            case: Some(case),
        })
    };
    let rows = [runs("61", "0A", 9), runs("71", "00", 9), runs("70", "00", 10)];
    let (seen, _) = long(&rows);
    let work = same_work(&rows.iter().collect::<Vec<_>>(), &seen, open());
    let mut found: Vec<_> = work.iter().map(sessions).collect();
    found.sort();
    assert_eq!(found, [(None, vec!["71".to_string()]), (Some(1), vec!["61".into()]), (Some(2), vec!["70".into()])]);
}

/// A request can run two things that were cases of their own until then.
#[test]
fn a_request_that_belongs_to_two_open_cases_goes_on_with_one_of_them() {
    let rows = [runs("60", "0A", 9), runs("61", "0B", 9)];
    let (seen, watch) = long(&rows);
    let cases = rows.each_ref().map(|row| too_long_again(None, &[row], &seen, &watch));
    let both = [LongRequest {
        request: runs("62", "0A", 9).key,
        keys: vec![statement("0A"), statement("0B")],
        ..seen[0].clone()
    }];
    let row = runs("62", "0A", 9);
    let open = [1_u8, 2].into_iter().zip(&rows).zip(&cases);
    let open = open.map(|((id, row), case)| OpenRuns { id, request: &row.key, case: Some(case) });
    let work = same_work(&[&row], &both, open);
    assert_eq!(work.iter().map(sessions).collect::<Vec<_>>(), [(Some(1), vec!["62".to_string()])]);
}

#[test]
fn a_case_is_over_after_an_hour_without_a_run_that_takes_too_long() {
    let row = runs("60", "0A", 9);
    let (seen, watch) = long(std::slice::from_ref(&row));
    let case = too_long_again(None, &[&row], &seen, &watch);
    let after = |minutes: u64| {
        let reached = culprit_protocol::blocking::WatchMark {
            polls: watch.reached.polls + 1,
            covered_ms: Counter::new(watch.reached.covered_ms.get() + minutes * MINUTE),
        };
        runs_are_over(&case, &PollWatch { reached, ..watch.clone() })
    };
    assert_eq!([0, 59, 60].map(after), [false, false, true]);
    let nobody_knows_it = LongRuns { keys: vec![], ..case.clone() };
    assert!(runs_are_over(&nobody_knows_it, &watch));
}

#[test]
fn a_question_that_came_too_late_is_asked_again_about_the_second_run_and_not_about_the_third() {
    let case = |count: u32| {
        let row = runs("60", "0A", 9);
        let (seen, watch) = long(std::slice::from_ref(&row));
        LongRuns { left_out: count - 1, ..too_long_again(None, &[&row], &seen, &watch) }
    };
    let late = Some(&DiagnosticAnalysisIssue::NativeContextGone);
    let asks =
        |count, has_answer, issue| asks_about_another_run(Some(&case(count - 1)), &case(count), has_answer, issue);
    assert_eq!([2, 3, 4, 5].map(|count| asks(count, false, late)), [true, false, true, false]);
    assert!(!asks(2, true, late), "it has an answer");
    assert!(!asks(2, false, None), "the first question is still open");
    assert!(!asks_about_another_run(Some(&case(2)), &case(2), false, late), "the same run in the next poll");
    assert!(!asks_about_another_run(None, &case(1), false, late));
}

#[test]
fn a_case_says_how_many_runs_took_too_long() {
    let rows = [runs("60", "0A", 9), runs("61", "0A", 43)];
    let (seen, watch) = long(&rows);
    let case = too_long_again(None, &rows.iter().collect::<Vec<_>>(), &seen, &watch);
    let said: Vec<_> = how_long(&case).iter().map(Message::render).collect();
    assert_eq!(
        said,
        [
            "The activity polls saw it run for 43 min. No earlier run is known.",
            "The polls saw 2 runs of the same work that took too long.",
        ]
    );
}
