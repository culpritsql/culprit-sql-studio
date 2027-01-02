use super::{
    super::{OlderAmounts, tests::*},
    *,
};
use crate::query_family::recorded::TEXT_RULES;
use culprit_model::{
    WaitClass,
    ledger::{Covered, HourPage},
};

mod failures;

const MINUTE: f64 = 60_000.0;
const LOCKS: WorkMeasure = WorkMeasure::Wait { class: WaitClass::Lock };
const WAIT: HeavyMeasure = HeavyMeasure::Wait { class: WaitClass::Lock };

fn id() -> StatementId {
    with_text("UPDATE dirty_days")
}

fn work(hour: i64, own: f64, whole: f64) -> HourPage {
    let entries = [(own_key(&id(), WAIT), sum(own * MINUTE)), (whole_key(&id(), WAIT), sum(whole * MINUTE))];
    at(hour, page(1, Covered::whole(), &entries))
}

fn judge(pages: Vec<HourPage>, hour: i64) -> HeavyHourState {
    let limit = HeavyHour::LIMIT;
    limit.judge(&open(pages, limit.window(UtcHour(hour))), &id(), WAIT)
}

/// Three hours with one minute each, then this one.
fn after_quiet_hours(last: HourPage) -> HeavyHourState {
    judge(vec![work(96, 1.0, 100.0), work(97, 1.0, 100.0), work(98, 1.0, 100.0), last], 99)
}

/// An hour with one minute of 100 in each of the 24 hours before it, and with what is known of older ones.
fn after_a_day(hour: i64, minutes: f64, older: &[(i64, f64)]) -> HeavyHourState {
    let pages = (hour - 24..hour).map(|hour| work(hour, 1.0, 100.0)).chain([work(hour, minutes, 100.0)]);
    let older = older.iter().map(|&(hour, minutes)| (UtcHour(hour), minutes * MINUTE)).collect();
    let limit = HeavyHour::LIMIT;
    let ledger = open(pages.collect(), limit.window(UtcHour(hour))).with_older(amounts(older));
    limit.judge(&ledger, &id(), WAIT)
}

/// Of days whose hours are gone.
fn amounts(older: Vec<(UtcHour, f64)>) -> OlderAmounts {
    OlderAmounts { amounts: [(own_key(&id(), WAIT), older)].into(), ..Default::default() }
}

/// Whether it opens an incident, and when it was last like this.
fn last(state: HeavyHourState) -> (bool, Option<UtcHour>) {
    let is_incident = state.is_incident();
    let HeavyHourState::Heavy { earlier, .. } = state else { panic!("{state:?}") };
    assert!(earlier.is_valid(), "{earlier:?}");
    (is_incident, earlier.last.as_ref().map(UtcHour::containing))
}

fn hour_at(time: &str) -> i64 {
    UtcHour::containing(&culprit_model::UtcInstant::parse(time).unwrap()).0
}

fn opened(state: HeavyHourState) -> bool {
    state.is_incident()
}

fn compared(state: HeavyHourState) -> (HourOfWork, HourCompared, u16) {
    let HeavyHourState::Heavy { work, earlier } = state else { panic!("{state:?}") };
    (work, earlier.compared, earlier.read)
}

#[test]
fn a_quarter_of_the_hour_that_was_never_so_much_before_is_an_incident() {
    let state = after_quiet_hours(work(99, 6.0, 24.0));
    let expected = HourOfWork { own: 6.0 * MINUTE, whole: 24.0 * MINUTE, extent: WorkExtent::Exact };
    let HeavyHourState::Heavy { earlier, .. } = &state else { panic!("{state:?}") };
    assert_eq!((earlier.highest, &earlier.last), (MINUTE, &None));
    assert_eq!(compared(state.clone()), (expected, HourCompared::Unusual, 3));
    assert!(opened(state));
}

#[test]
fn each_of_the_three_conditions_is_needed() {
    // Not a quarter, less than six minutes, and not twice as much as before.
    assert_eq!(after_quiet_hours(work(99, 6.0, 24.1)), HeavyHourState::Light);
    assert_eq!(after_quiet_hours(work(99, 5.9, 6.0)), HeavyHourState::Light);
    let grown =
        |highest| judge(vec![work(80, highest, 100.0), work(97, 1.0, 9.0), work(98, 1.0, 9.0), work(99, 9.0, 9.0)], 99);
    assert!(opened(grown(4.5)));
    assert_eq!(compared(grown(4.6)).1, HourCompared::Usual);
    assert!(!opened(grown(4.6)));
}

#[test]
fn without_three_earlier_hours_nobody_knows_what_is_normal() {
    let pages = vec![work(97, 1.0, 100.0), work(98, 1.0, 100.0), work(99, 60.0, 60.0)];
    let work_of_hour = HourOfWork { own: 60.0 * MINUTE, whole: 60.0 * MINUTE, extent: WorkExtent::Exact };
    assert_eq!(compared(judge(pages.clone(), 99)), (work_of_hour, HourCompared::TooFewHours, 2));
    // An hour that is 25 hours old doesn't count, and one that is 24 hours old does.
    let with = |hour| [vec![work(hour, 1.0, 100.0)], pages.clone()].concat();
    assert!(!opened(judge(with(74), 99)));
    assert!(opened(judge(with(75), 99)));
}

/// Three hours of so many minutes each, in which the statement needed half a minute. Then the first `seconds` of this one.
fn running(usual: f64, seconds: u16, own: f64, whole: f64) -> HeavyHourState {
    let last = HourPage { covered: part(0, seconds), ..work(99, own, whole) };
    judge(vec![work(96, 0.5, usual), work(97, 0.5, usual), work(98, 0.5, usual), last], 99)
}

/// On a quiet database, a job is seen while it still runs. In the first minutes of a busy hour, the same work is a large
/// share too, but it won't be one in the end.
#[test]
fn a_running_hour_needs_a_quarter_of_what_an_hour_usually_has() {
    let expected = HourOfWork { own: 6.0 * MINUTE, whole: 16.0 * MINUTE, extent: WorkExtent::Exact };
    let quiet = running(20.0, 300, 6.0, 16.0);
    assert_eq!(compared(quiet.clone()), (expected, HourCompared::Unusual, 3));
    assert!(opened(quiet));
    assert_eq!(running(120.0, 300, 6.0, 16.0), HeavyHourState::Unknown);
    assert!(opened(running(120.0, 1_500, 30.0, 80.0)));
}

#[test]
fn a_running_hour_opens_at_each_limit_and_not_below_it() {
    assert!(opened(running(24.0, 600, 6.0, 10.0)) && !opened(running(24.1, 600, 6.0, 10.0)), "of a usual hour");
    assert!(opened(running(10.0, 600, 6.0, 24.0)) && !opened(running(10.0, 600, 6.0, 24.1)), "of this one so far");
    assert!(!opened(running(10.0, 600, 5.9, 10.0)), "six minutes");
    let state = |highest| {
        let last = HourPage { covered: part(0, 600), ..work(99, 9.0, 9.0) };
        judge(vec![work(96, highest, 9.0), work(97, 1.0, 9.0), work(98, 1.0, 9.0), last], 99)
    };
    assert!(opened(state(4.5)) && !opened(state(4.6)), "twice as much as before");
}

#[test]
fn a_running_hour_is_never_quiet_and_needs_three_whole_hours_before_it() {
    assert_eq!(running(10.0, 3_300, 0.0, 10.0), HeavyHourState::Unknown);
    let last = HourPage { covered: part(0, 600), ..work(99, 60.0, 60.0) };
    let after = |hours: Vec<HourPage>| judge([hours, vec![last.clone()]].concat(), 99);
    let two = vec![work(97, 1.0, 9.0), work(98, 1.0, 9.0)];
    assert_eq!(after(two.clone()), HeavyHourState::Unknown);
    let of_half = |hour| HourPage { covered: part(0, 1_800), ..work(hour, 1.0, 9.0) };
    assert_eq!(after([vec![of_half(96)], two.clone()].concat()), HeavyHourState::Unknown);
    assert!(opened(after([vec![work(96, 1.0, 9.0)], two].concat())));
}

#[test]
fn a_usual_hour_is_the_one_in_the_middle() {
    let of = |totals: &[f64]| {
        let hours = (99 - totals.len() as i64..).zip(totals).map(|(hour, &total)| work(hour, 0.0, total));
        let pages = hours.chain([work(99, 1.0, 1.0)]).collect();
        HeavyHour::LIMIT
            .usual_hour(&open(pages, HeavyHour::LIMIT.window(UtcHour(99))), &whole_key(&id(), WAIT))
            .map(|ms| ms / MINUTE)
    };
    assert_eq!(of(&[10.0, 20.0]), None);
    assert_eq!(of(&[1_000.0, 10.0, 20.0]), Some(20.0));
    assert_eq!(of(&[1_000.0, 40.0, 10.0, 20.0]), Some(30.0));
}

/// Nobody read some minutes of it, but its end was read. So nothing more will come.
#[test]
fn an_hour_with_a_gap_says_at_least_so_much_once_it_is_over() {
    let extent = |until| {
        let mut covered = part(0, 600);
        covered.add(&part(1_200, until));
        let last = HourPage { covered, ..work(99, 30.0, 60.0) };
        let state = judge(vec![work(96, 1.0, 9.0), work(97, 1.0, 9.0), work(98, 1.0, 9.0), last], 99);
        compared(state).0.extent
    };
    assert_eq!((extent(3_000), extent(3_600)), (WorkExtent::Exact, WorkExtent::AtLeast));
}

/// The server itself can lose a part of its records. The incident then must not read as if this were all.
#[test]
fn a_running_hour_says_at_least_so_much_if_the_server_lost_a_part() {
    let extent = |lost: Option<LedgerKey>| {
        let mut last = HourPage { covered: part(0, 600), ..work(99, 30.0, 60.0) };
        if let Some(value) = lost.and_then(|key| last.entries.get_mut(&key)) {
            *value = sum_at_least(value.size());
        }
        let state = judge(vec![work(96, 1.0, 9.0), work(97, 1.0, 9.0), work(98, 1.0, 9.0), last], 99);
        compared(state).0.extent
    };
    assert_eq!(extent(None), WorkExtent::Exact);
    assert_eq!(extent(Some(own_key(&id(), WAIT))), WorkExtent::AtLeast);
    assert_eq!(extent(Some(whole_key(&id(), WAIT))), WorkExtent::AtLeast);
}

/// The ranking compares it with its hours before then, although the whole hour can still become larger.
#[test]
fn a_quarter_of_what_a_running_hour_has_so_far_is_a_large_part() {
    let is_large = |own, whole, covered| {
        let limit = HeavyHour::LIMIT;
        let last = HourPage { covered, ..work(99, own, whole) };
        limit.is_large_so_far(&open(vec![last], limit.window(UtcHour(99))), &id(), LOCKS)
    };
    assert!(is_large(15.0, 60.0, part(0, 600)) && !is_large(14.9, 60.0, part(0, 600)));
    assert!(!is_large(0.0, 0.0, part(0, 600)), "nobody waited so far");
    assert!(!is_large(15.0, 60.0, Covered::whole()), "the hour is over");
}

/// The history of the limits has pages of its own for the same hour, and so has a file or a sequence that was read in its
/// last second. That it was read up to the end says nothing about the statements.
#[test]
fn what_another_source_read_of_the_hour_does_not_end_it() {
    let mut of_limits = part(0, 600);
    of_limits.add(&part(1_200, 3_600));
    for (measure, covered) in [(LedgerMeasure::SecondsRead, of_limits), (LedgerMeasure::Used, part(3_599, 3_600))] {
        let limits = HourPage {
            source: "limits".into(),
            text_rules: None,
            measured: [measure].into(),
            ..at(99, page(1, covered, &[]))
        };
        let last = HourPage { covered: part(0, 600), ..work(99, 30.0, 60.0) };
        let state = judge(vec![work(96, 1.0, 9.0), work(97, 1.0, 9.0), work(98, 1.0, 9.0), last, limits], 99);
        assert_eq!(compared(state).0.extent, WorkExtent::Exact);
    }
}

/// The share can only fall below the limit if the hour gets more than a usual one and more than four times the work of the
/// statement. Then the incident stays, and the hour still counts as one of its hours.
#[test]
fn how_often_a_share_falls_below_the_limit_after_it_opened_an_incident() {
    let (usual, mut below) = (40.0, vec![]);
    let mut opened_early = 0;
    for own in [6.0, 9.0, 10.0, 15.0, 20.0] {
        for whole in [20.0, 40.0, 60.0, 80.0, 100.0] {
            if !opened(running(usual, 900, own, own)) {
                assert!(own < usual / 4.0, "{own}");
                continue;
            }
            opened_early += 1;
            let last =
                judge(vec![work(96, 0.5, usual), work(97, 0.5, usual), work(98, 0.5, usual), work(99, own, whole)], 99);
            if !opened(last) {
                assert!(whole > usual && whole > 4.0 * own, "{own} of {whole}");
                below.push((own, whole));
            }
        }
    }
    assert_eq!((opened_early, below.len()), (15, 6));
}

#[test]
fn an_hour_that_opened_an_incident_while_it_ran_is_not_a_quiet_one() {
    let quiet = |hour| work(hour, 1.0, 100.0);
    let marked = |hour| HourPage { large_so_far: [own_key(&id(), WAIT)].into(), ..work(hour, 10.0, 100.0) };
    assert_eq!(over(vec![quiet(100), quiet(101), quiet(102)], 100..=102), Some(UtcHour(100)));
    assert_eq!(over(vec![quiet(100), quiet(101), marked(102)], 100..=102), None);
    // It doesn't make the next hours normal either.
    let after = |hour: HourPage| {
        let last = work(99, 15.0, 60.0);
        compared(judge(vec![work(94, 1.0, 9.0), work(95, 1.0, 9.0), work(96, 1.0, 9.0), hour, last], 99)).1
    };
    assert_eq!(after(work(97, 10.0, 100.0)), HourCompared::Usual);
    assert_eq!(after(marked(97)), HourCompared::Unusual);
}

#[test]
fn an_hour_that_lost_its_start_can_open_an_incident_but_is_never_quiet_or_normal() {
    let lost = |page: HourPage| HourPage { skipped: true, ..page };
    let state = after_quiet_hours(lost(work(99, 6.0, 24.0)));
    let expected = HourOfWork { own: 6.0 * MINUTE, whole: 24.0 * MINUTE, extent: WorkExtent::AtLeast };
    assert_eq!(compared(state.clone()), (expected, HourCompared::Unusual, 3));
    assert!(opened(state));
    // What is missing can have been more, so the hour isn't a quiet one either.
    assert_eq!(after_quiet_hours(lost(work(99, 5.9, 6.0))), HeavyHourState::Unknown);
    assert_eq!(after_quiet_hours(lost(work(99, 6.0, 24.1))), HeavyHourState::Unknown);
    let quiet = |hour| work(hour, 1.0, 100.0);
    assert_eq!(over(vec![quiet(100), lost(quiet(101)), quiet(102)], 100..=102), None);
    assert_eq!(over(vec![quiet(100), lost(quiet(101)), quiet(102), quiet(103)], 100..=103), Some(UtcHour(100)));
    let of_two = vec![quiet(96), quiet(97), lost(quiet(98)), work(99, 60.0, 60.0)];
    assert_eq!(compared(judge(of_two, 99)).1, HourCompared::TooFewHours);
}

#[test]
fn of_an_hour_that_lost_a_part_only_far_more_than_before_is_certain() {
    let says = |minutes, change: fn(&mut HourPage)| {
        let mut last = work(99, minutes, 100.0);
        change(&mut last);
        let limit = HeavyHour::LIMIT;
        let ledger =
            open(vec![work(96, 4.0, 9.0), work(97, 4.0, 9.0), work(98, 4.0, 9.0), last], limit.window(UtcHour(99)));
        limit.compare(&ledger, &id(), LOCKS).map(|compared| (compared.earlier.compared, compared.is_incident))
    };
    assert_eq!(says(30.0, |_| ()), Some((HourCompared::Unusual, true)));
    assert_eq!(says(7.0, |_| ()), Some((HourCompared::Usual, false)));
    assert_eq!(says(30.0, |page| page.skipped = true), Some((HourCompared::Unusual, true)));
    assert_eq!(says(7.0, |page| page.skipped = true), None);
    assert_eq!(says(30.0, |page| page.covered = part(0, 1800)), Some((HourCompared::Unusual, true)));
    assert_eq!(says(7.0, |page| page.covered = part(0, 1800)), None);
}

/// The incident that so much of this opened. When it did and with how much makes no difference to its end.
fn incident(statement: StatementId, measures: &[HeavyMeasure]) -> HeavyStatement {
    let (extent, hour) = (WorkExtent::Exact, UtcHour(0).start().unwrap());
    let of = |&measure: &HeavyMeasure| HeavyWork {
        measure,
        own: 1,
        whole: 2,
        extent,
        highest_before: 0,
        hours_read: 24,
        last: None,
        is_unusual: true,
    };
    let work = measures.iter().map(of).collect();
    HeavyStatement { statement, text_rules: TEXT_RULES, hour, so_far: None, queries: vec![], work }
}

fn over(pages: Vec<HourPage>, hours: std::ops::RangeInclusive<i64>) -> Option<UtcHour> {
    let window = HoursBefore { before: UtcHour(hours.end() + 1), hours: (hours.end() - hours.start() + 1) as u16 };
    let counted = UtcHour(*hours.start())..window.before;
    quiet_after(&open(pages, window), &incident(id(), &[WAIT]), counted).map(|quiet| quiet.start)
}

#[test]
fn three_quiet_hours_end_it() {
    let quiet = |hour| work(hour, 1.0, 100.0);
    assert_eq!(over(vec![quiet(100), quiet(101)], 100..=101), None);
    assert_eq!(over(vec![quiet(100), quiet(101), quiet(102)], 100..=102), Some(UtcHour(100)));
    // Another heavy hour starts the count again.
    let interrupted = vec![quiet(100), quiet(101), work(102, 60.0, 60.0), quiet(103), quiet(104)];
    assert_eq!(over(interrupted.clone(), 100..=104), None);
    assert_eq!(over([interrupted.clone(), vec![quiet(105)]].concat(), 100..=105), Some(UtcHour(103)));
    // Only the given hours count, whatever else the ledger has.
    let window = HoursBefore { before: UtcHour(106), hours: 6 };
    let ledger = open([interrupted, vec![quiet(105)]].concat(), window);
    let over = |hours| quiet_after(&ledger, &incident(id(), &[WAIT]), hours);
    assert_eq!(over(UtcHour(104)..UtcHour(106)), None);
}

#[test]
fn work_that_stays_high_stays_the_same_incident() {
    assert_eq!(over((100..110).map(|hour| work(hour, 30.0, 60.0)).collect(), 100..=109), None);
}

#[test]
fn an_hour_that_nobody_read_neither_ends_it_nor_starts_the_count_again() {
    let quiet = |hour| work(hour, 1.0, 100.0);
    assert_eq!(over(vec![quiet(100), quiet(103)], 100..=104), None);
    assert_eq!(over(vec![quiet(100), quiet(103), quiet(105)], 100..=105), Some(UtcHour(100)));
}

#[test]
fn a_statement_that_was_too_small_to_keep_is_below_the_limit() {
    let without = |most: f64| {
        let mut page = at(99, page(1, Covered::whole(), &[(whole_key(&id(), WAIT), sum(60.0 * MINUTE))]));
        left_out(&mut page, LOCKS.into(), sum(most * MINUTE));
        page
    };
    assert_eq!(after_quiet_hours(without(5.0)), HeavyHourState::Light);
    // With this much left out, it isn't certain any more that it was small.
    assert_eq!(after_quiet_hours(without(50.0)), HeavyHourState::Unknown);
}

/// The hour of a statement with some minutes under its own ID and some that only have its hash.
fn split(hour: i64, own: f64, without_text: f64, whole: f64) -> HourPage {
    let mut page = work(hour, own, whole);
    page.entries.insert(own_key(&hash_only(), WAIT), sum(without_text * MINUTE));
    page
}

/// Every one of the 24 hours before the last one.
fn day_before(hour: impl Fn(i64) -> HourPage) -> Vec<HourPage> {
    (75..99).map(hour).collect()
}

#[test]
fn a_text_that_arrives_late_is_no_increase() {
    let last = work(99, 30.0, 60.0);
    for (own, without_text) in [(0.0, 30.0), (10.0, 20.0)] {
        let before = day_before(|hour| split(hour, own, without_text, 60.0));
        assert_eq!(compared(judge([before, vec![last.clone()]].concat(), 99)).1, HourCompared::Usual);
    }
    // The part without a text was too small to explain it.
    let before = day_before(|hour| split(hour, 5.0, 10.0, 60.0));
    assert!(opened(judge([before, vec![last]].concat(), 99)));
}

#[test]
fn two_texts_with_one_hash_are_compared_each_with_its_own_hours() {
    let both = |hour, one, other| {
        let mut page = work(hour, one, 100.0);
        page.entries.insert(own_key(&with_text("SELECT 2"), WAIT), sum(other * MINUTE));
        page
    };
    // The other one always needed that much, so it can't hide that this one is new.
    let pages = [day_before(|hour| both(hour, 0.0, 60.0)), vec![both(99, 60.0, 1.0)]].concat();
    assert!(opened(judge(pages, 99)));
    // Nor does it make an increase of what this one always did.
    let pages = [day_before(|hour| both(hour, 60.0, 1.0)), vec![both(99, 60.0, 60.0)]].concat();
    assert_eq!(compared(judge(pages, 99)).1, HourCompared::Usual);
}

#[test]
fn the_same_work_under_other_text_rules_starts_nothing() {
    let earlier = |hour| {
        let mut page = at(hour, page(1, Covered::whole(), &[(whole_key(&id(), WAIT), sum(60.0 * MINUTE))]));
        page.entries.insert(own_key(&with_text("its text as it was before"), WAIT), sum(30.0 * MINUTE));
        page
    };
    let after = |text_rules| {
        let before = day_before(|hour| HourPage { text_rules, ..earlier(hour) });
        judge([before, vec![work(99, 30.0, 60.0)]].concat(), 99)
    };
    assert_eq!(compared(after(Some(OTHER_RULES))).1, HourCompared::Usual);
    assert!(opened(after(Some(TEXT_RULES))), "with the same rules, it's another statement");
}

#[test]
fn a_new_statement_needs_twenty_of_the_24_hours_before_it() {
    let after = |lost: Range<usize>| {
        let mut before = day_before(|hour| work(hour, 0.0, 60.0));
        before.drain(lost);
        judge([before, vec![work(99, 30.0, 60.0)]].concat(), 99)
    };
    assert!(opened(after(0..0)) && opened(after(3..4)) && opened(after(5..9)));
    let work_of_hour = HourOfWork { own: 30.0 * MINUTE, whole: 60.0 * MINUTE, extent: WorkExtent::Exact };
    assert_eq!(compared(after(5..10)), (work_of_hour, HourCompared::TooFewHours, 19));
    // A daily job ran 22 to 24 hours before.
    for lost in 0..3 {
        assert_eq!(compared(after(lost..lost + 1)), (work_of_hour, HourCompared::TooFewHours, 23), "{lost}");
    }
}

#[test]
fn an_hour_in_doubt_does_not_end_it() {
    let doubtful = |hour| split(hour, 1.0, 30.0, 60.0);
    assert_eq!(over(vec![doubtful(100), doubtful(101), doubtful(102)], 100..=102), None);
    let small = |hour| split(hour, 1.0, 2.0, 60.0);
    assert_eq!(over(vec![small(100), small(101), small(102)], 100..=102), Some(UtcHour(100)));
}

#[test]
fn an_incident_with_two_kinds_of_work_ends_when_both_are_quiet() {
    let both = |hour, locks, elapsed: f64| {
        let mut page = work(hour, locks, 60.0);
        for (key, minutes) in
            [(own_key(&id(), WorkMeasure::Elapsed), elapsed), (whole_key(&id(), WorkMeasure::Elapsed), 60.0)]
        {
            page.measured.insert(key.measure);
            page.entries.insert(key, sum(minutes * MINUTE));
        }
        page
    };
    let ended = |elapsed: [f64; 3]| {
        let pages: Vec<_> = (100..).zip(elapsed).map(|(hour, elapsed)| both(hour, 1.0, elapsed)).collect();
        let window = HoursBefore { before: UtcHour(103), hours: 3 };
        quiet_after(&open(pages, window), &incident(id(), &[WAIT, HeavyMeasure::Elapsed]), UtcHour(100)..UtcHour(103))
    };
    assert_eq!(ended([1.0, 1.0, 1.0]), Some(UtcHour(100)..UtcHour(103)));
    assert_eq!(ended([1.0, 30.0, 1.0]), None);
}

#[test]
fn the_largest_part_of_the_hour_comes_first() {
    let mut last = work(99, 20.0, 60.0);
    for (key, minutes) in [(own_key(&id(), WorkMeasure::Elapsed), 50.0), (whole_key(&id(), WorkMeasure::Elapsed), 60.0)]
    {
        last.measured.insert(key.measure);
        last.entries.insert(key, sum(minutes * MINUTE));
    }
    let ledger = open(vec![work(98, 1.0, 60.0), last], HeavyHour::LIMIT.window(UtcHour(99)));
    let heavy = heavy_work(&ledger, &id(), HourIncident::that_looks_at(WAIT));
    let measures: Vec<_> = heavy.iter().map(|work| (work.measure, work.own, work.is_unusual)).collect();
    assert_eq!(measures, [(HeavyMeasure::Elapsed, 3_000, false), (WAIT, 1_200, false)]);
    assert!(heavy_work(&ledger, &with_text("SELECT 2"), HourIncident::that_looks_at(WAIT)).is_empty());
}

#[test]
fn a_weekly_job_is_an_incident_only_the_first_time() {
    let second = hour_at("2030-05-13T23:00:00Z");
    let first = second - 7 * 24;
    assert_eq!(last(after_a_day(first, 40.0, &[])), (true, None));
    assert_eq!(last(after_a_day(second, 40.0, &[(first, 40.0)])), (false, Some(UtcHour(first))));
    // The clock changed, and it started when the next day had begun.
    assert_eq!(last(after_a_day(second + 1, 40.0, &[(first, 40.0)])), (false, Some(UtcHour(first))));
}

#[test]
fn a_job_at_the_end_of_the_month_is_no_incident() {
    let (may, june) = (hour_at("2030-05-31T22:00:00Z"), hour_at("2030-06-30T22:00:00Z"));
    assert_eq!(last(after_a_day(june, 40.0, &[(may, 40.0)])), (false, Some(UtcHour(may))));
}

#[test]
fn a_problem_that_comes_back_after_ten_days_is_an_incident_that_names_the_last_time() {
    let now = hour_at("2030-05-16T10:00:00Z");
    let earlier = [(now - 20 * 24, 60.0), (now - 10 * 24, 40.0), (now - 9 * 24, 20.0)];
    assert_eq!(last(after_a_day(now, 40.0, &earlier)), (true, Some(UtcHour(now - 10 * 24))));
}

#[test]
fn twice_as_much_as_on_its_schedule_is_an_incident() {
    let now = hour_at("2030-05-16T10:00:00Z");
    let week_ago = now - 7 * 24;
    assert_eq!(last(after_a_day(now, 40.0, &[(week_ago, 20.1)])), (false, Some(UtcHour(week_ago))));
    assert_eq!(last(after_a_day(now, 40.0, &[(week_ago, 20.0)])), (true, None));
    // An hour off its schedule had more, but that says nothing about the job.
    let more = [(week_ago, 20.0), (now - 3 * 24, 40.0)];
    assert_eq!(last(after_a_day(now, 40.0, &more)), (true, Some(UtcHour(now - 3 * 24))));
}

#[test]
fn of_two_runs_of_a_job_the_last_one_is_named() {
    let now = hour_at("2030-05-22T10:00:00Z");
    let runs = [(now - 14 * 24, 40.0), (now - 7 * 24, 40.0), (now - 3 * 24, 40.0)];
    assert_eq!(last(after_a_day(now, 40.0, &runs)), (false, Some(UtcHour(now - 7 * 24))));
}

#[test]
fn only_what_is_unusual_needs_an_earlier_time() {
    let now = hour_at("2030-05-16T10:00:00Z");
    let limit = HeavyHour::LIMIT;
    let judged = |pages: Vec<HourPage>| {
        let older = amounts(vec![(UtcHour(now - 7 * 24), 40.0 * MINUTE)]);
        let ledger = open(pages, limit.window(UtcHour(now))).with_older(older);
        let state = limit.judge(&ledger, &id(), WAIT);
        (compared(state.clone()).1, last(state).1)
    };
    assert_eq!(judged(vec![work(now, 40.0, 60.0)]), (HourCompared::TooFewHours, None));
    let high = (now - 24..=now).map(|hour| work(hour, 40.0, 60.0)).collect();
    assert_eq!(judged(high), (HourCompared::Usual, None));
}

/// Two weeks of hours with a hundredth of a limit, and then so much of a whole. A new kind is tested by being in the list.
#[test]
fn each_kind_opens_from_its_limits_on_and_not_below_them() {
    for kind in HourIncident::all() {
        let HeavyHour { share, least, .. } = kind.limit;
        for &measure in kind.looks_at {
            let hour = |hour, own: f64, whole: f64| {
                let (own_key, whole_key) = (own_key(&id(), measure), whole_key(&id(), measure));
                let measured = [own_key.measure, whole_key.measure].into();
                let entries = [(own_key, sum(own)), (whole_key, sum(whole))];
                HourPage { measured, ..at(hour, page(1, Covered::whole(), &entries)) }
            };
            let opens = |own, whole| {
                let last = 24 * 14;
                let before = (0..last).map(|at| hour(at, least / 100.0, whole));
                let ledger = open(before.chain([hour(last, own, whole)]).collect(), kind.limit.window(UtcHour(last)));
                kind.limit.judge(&ledger, &id(), measure).is_incident()
            };
            let whole = 10.0 * least / share;
            let what = (kind.trigger, measure);
            assert!(opens(whole * share, whole) && opens(least, least), "{what:?} at its limits");
            assert!(!opens(whole * share * 0.99, whole), "{what:?} with a smaller part");
            assert!(!opens(least * 0.99, least), "{what:?} with too little");
        }
    }
}
