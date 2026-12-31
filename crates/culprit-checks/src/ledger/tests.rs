use super::{room::nothing, *};
use crate::query_family::recorded::{TEXT_RULES, text_digest};
use culprit_model::{
    Digest, UtcInstant, WaitClass,
    cause::CauseSubject,
    ledger::{LedgerValue, LeftOut, NotRead, Rest, TextRules},
    workload::{
        family::{StatementId, WorkExtent},
        share::WorkMeasure,
    },
};

mod came_back;
mod one_statement;
mod without_text;

pub(super) const LOCKS: LedgerMeasure = LedgerMeasure::Work(WorkMeasure::Wait { class: WaitClass::Lock });
pub(super) const AT_ONCE: LedgerMeasure = LedgerMeasure::WaitingAtOnce;
pub(super) const USED: LedgerMeasure = LedgerMeasure::Used;

pub(super) fn thing(name: &str) -> CauseSubject {
    CauseSubject::Shared { resource: name.into() }
}

pub(super) fn key(name: &str, measure: LedgerMeasure) -> LedgerKey {
    LedgerKey { subject: thing(name), by: None, measure }
}

pub(super) fn sum(amount: f64) -> LedgerValue {
    LedgerValue::Sum { amount, extent: WorkExtent::Exact }
}

pub(super) fn sum_at_least(amount: f64) -> LedgerValue {
    LedgerValue::Sum { amount, extent: WorkExtent::AtLeast }
}

pub(super) fn highest(value: f64) -> LedgerValue {
    LedgerValue::Highest { value }
}

/// Read in this minute of the next hour, from evidence that nobody else has.
pub(super) fn page(minute: u32, covered: Covered, entries: &[(LedgerKey, LedgerValue)]) -> HourPage {
    HourPage {
        scope: "database-1".into(),
        source: "made-up".into(),
        hour: UtcHour(100),
        epoch: "first".into(),
        text_rules: Some(TEXT_RULES),
        read_at: UtcInstant::parse(&format!("2030-05-06T05:{minute:02}:00Z")).unwrap(),
        input: Digest::sha256(format!("{minute} {covered:?} {entries:?}").as_bytes()),
        covered,
        skipped: false,
        measured: [LOCKS, AT_ONCE, USED].into(),
        entries: entries.iter().cloned().collect(),
        left_out: BTreeMap::new(),
        partly_listed: Default::default(),
        large_so_far: Default::default(),
        matching_calls: BTreeMap::new(),
        plans: BTreeMap::new(),
        followed: BTreeMap::new(),
        events: BTreeMap::new(),
    }
}

/// The whole hour was read, but it isn't certain how much of the number was it.
pub(super) fn between(least: f64, most: f64) -> Reading {
    Reading::Read { least: sum(least), most, rest: Rest::Nothing }
}

pub(super) fn statement(id: StatementId) -> LedgerKey {
    LedgerKey { subject: CauseSubject::Statement { id }, by: None, measure: LOCKS }
}

pub(super) fn hash_only() -> StatementId {
    StatementId::HashOnly { hash: "0A".into(), schema: None }
}

pub(super) fn with_text(text: &str) -> StatementId {
    StatementId::HashAndText { hash: "0A".into(), schema: None, text_digest: text_digest(text) }
}

/// Rules that gave the texts other digests.
pub(super) const OTHER_RULES: TextRules = TextRules { comparison: TEXT_RULES.comparison + 1, ..TEXT_RULES };

pub(super) fn part(from: u16, until: u16) -> Covered {
    Covered::part(from, until).unwrap()
}

pub(super) fn left_out(page: &mut HourPage, measure: LedgerMeasure, value: LedgerValue) {
    page.left_out.insert(measure, LeftOut { subjects: 1, value, highest: value.size(), unidentified: nothing(value) });
}

pub(super) struct Saved(pub Vec<HourPage>, pub Vec<DayPage>);

impl LedgerPages for Saved {
    fn hours(&self, scope: &str, hours: HoursBefore) -> Result<Vec<HourPage>> {
        let wanted: BTreeSet<_> = hours.iter().collect();
        Ok(self.0.iter().filter(|page| page.scope == scope && wanted.contains(&page.hour)).cloned().collect())
    }

    fn days(&self, scope: &str, days: DaysBefore) -> Result<Vec<DayPage>> {
        let wanted: BTreeSet<_> = days.iter().collect();
        Ok(self.1.iter().filter(|page| page.scope == scope && wanted.contains(&page.day)).cloned().collect())
    }
}

pub(super) fn at(hour: i64, page: HourPage) -> HourPage {
    HourPage { hour: UtcHour(hour), ..page }
}

fn hour(hour: i64, amount: f64) -> HourPage {
    at(hour, page(1, Covered::whole(), &[(key("a", LOCKS), sum(amount))]))
}

pub(super) fn open(pages: Vec<HourPage>, window: HoursBefore) -> Ledger {
    Ledger::open(&Saved(pages, vec![]), "database-1", window).unwrap()
}

fn readings(pages: Vec<HourPage>, before: i64, hours: u16) -> Vec<Reading> {
    let window = HoursBefore { before: UtcHour(before), hours };
    open(pages, window).hours(&key("a", LOCKS)).map(|(_, reading)| reading).collect()
}

const NO_PAGE: Reading = Reading::NotRead(NotRead::NoPage);

#[test]
fn every_hour_of_the_window_is_listed_and_a_missing_one_is_never_zero() {
    let quiet = at(98, page(1, Covered::whole(), &[]));
    let found = readings(vec![hour(97, 5.0), quiet, hour(100, 7.0), hour(95, 1.0)], 100, 4);
    // The hour itself and the one before the window aren't part of it.
    assert_eq!(found, [NO_PAGE, Reading::known(sum(5.0)), Reading::known(sum(0.0)), NO_PAGE]);
}

#[test]
fn hours_from_before_a_new_start_are_not_compared() {
    let other = HourPage { epoch: "second".into(), ..hour(99, 7.0) };
    let found = readings(vec![hour(98, 5.0), other], 100, 2);
    assert_eq!(found, [Reading::NotRead(NotRead::EarlierEpoch), Reading::known(sum(7.0))]);
}

#[test]
fn a_shared_thing_adds_up_what_all_its_sources_saw() {
    let other =
        |hour_of: i64, amount| HourPage { source: "other".into(), epoch: "own".into(), ..hour(hour_of, amount) };
    let found = readings(vec![hour(98, 5.0), other(98, 2.0), hour(99, 4.0)], 100, 2);
    // The other source is missing in the last hour, so it can have been more.
    assert_eq!(found, [Reading::known(sum(7.0)), Reading::at_least(sum(4.0))]);
    // A source that never measures it can't be missing.
    let unrelated = HourPage { measured: [AT_ONCE].into(), entries: BTreeMap::new(), ..other(98, 2.0) };
    assert_eq!(readings(vec![hour(98, 5.0), unrelated], 99, 1), [Reading::known(sum(5.0))]);
}

#[test]
fn a_ledger_says_what_it_has_seen_and_since_when() {
    let window = HoursBefore { before: UtcHour(100), hours: 24 };
    let second = at(97, page(1, Covered::whole(), &[(key("b", LOCKS), sum(1.0)), (key("c", AT_ONCE), highest(3.0))]));
    let ledger = Ledger::open(&Saved(vec![hour(99, 5.0), second], vec![]), "database-1", window).unwrap();
    let names = |measure| ledger.keys(measure).into_iter().map(|key| key.subject.clone()).collect::<Vec<_>>();
    assert_eq!((names(LOCKS), names(AT_ONCE)), (vec![thing("a"), thing("b")], vec![thing("c")]));
    assert_eq!(ledger.watched_since(LOCKS), Some(UtcHour(97)));
    assert_eq!(ledger.watched_since(LedgerMeasure::Failures), None);
    assert_eq!(ledger.covered(LOCKS, UtcHour(97)).collect::<Vec<_>>(), [("made-up", &Covered::whole())]);
    assert_eq!(ledger.covered(LedgerMeasure::Failures, UtcHour(97)).count(), 0);
    let elsewhere = Ledger::open(&Saved(vec![hour(99, 5.0)], vec![]), "database-2", window).unwrap();
    assert_eq!((elsewhere.keys(LOCKS).len(), elsewhere.watched_since(LOCKS)), (0, None));
}

#[test]
fn the_hours_before_the_window_are_only_known_as_far_as_they_were_read() {
    let window = HoursBefore { before: UtcHour(101), hours: 2 };
    let older = OlderAmounts {
        amounts: [(key("a", LOCKS), vec![(UtcHour(97), 4.0), (UtcHour(95), 3.0), (UtcHour(40), 9.0)])].into(),
        read: [(LOCKS, [UtcHour(98), UtcHour(95), UtcHour(94)].into())].into(),
        ..OlderAmounts::default()
    };
    let ledger = open(vec![hour(99, 5.0)], window).with_older(older);
    let found: Vec<_> = ledger.hours_with_older(&key("a", LOCKS)).map(|(hour, reading)| (hour.0, reading)).collect();
    let known = |amount| Reading::known(sum(amount));
    let expected = [
        (94, known(0.0)),
        (95, known(3.0)),
        (96, NO_PAGE),
        (97, Reading::at_least(sum(4.0))),
        (98, known(0.0)),
        (99, known(5.0)),
        (100, NO_PAGE),
    ];
    assert_eq!(found, expected);
    let without = open(vec![hour(99, 5.0)], window);
    assert_eq!(without.hours_with_older(&key("a", LOCKS)).count(), 2);
}

/// The hours of the fourth day after 1970.
fn hours_of_day(read: impl IntoIterator<Item = i64>, amount: f64) -> Vec<HourPage> {
    read.into_iter().map(|of_day| hour(96 + of_day, amount)).collect()
}

fn days(saved: &Saved, before: i64, days: u16) -> Vec<(Reading, u32)> {
    let window = DaysBefore { before: UtcDay(before), days };
    let ledger = DailyLedger::open(saved, "database-1", window).unwrap();
    ledger.days(&key("a", LOCKS)).map(|(_, reading, read)| (reading, read.count())).collect()
}

#[test]
fn a_day_is_the_same_before_and_after_its_hours_are_gone() {
    let whole = (hours_of_day(0..24, 2.0), 24, Reading::known(sum(48.0)), Reading::known(sum(48.0)));
    // Only as long as its hours are there can a later read add the missing ones.
    let never = Reading::Read { least: sum(40.0), most: 40.0, rest: Rest::Lost };
    let part = (hours_of_day(0..20, 2.0), 20, Reading::at_least(sum(40.0)), never);
    for (hours, count, open, gone) in [whole, part] {
        let expected = (open, count);
        let closed = day(hours.clone()).unwrap();
        assert_eq!(days(&Saved(hours.clone(), vec![]), 5, 2), [(NO_PAGE, 0), expected]);
        assert_eq!(days(&Saved(vec![], vec![closed.clone()]), 5, 2), [(NO_PAGE, 0), (gone, count)]);
        // While the hours are still there, they say it. Nothing counts twice.
        let old = DayPage { entries: BTreeMap::new(), ..closed };
        assert_eq!(days(&Saved(hours, vec![old]), 5, 1), [expected]);
    }
}

#[test]
fn a_day_knows_when_it_had_most() {
    let mut hours = hours_of_day(0..24, 1.0);
    for (of_day, amount) in [(3, 10.0), (4, 5.0), (5, 5.1)] {
        hours[of_day] = hour(96 + of_day as i64, amount);
    }
    let level = LedgerValue::Level { first: 1.0, last: 1.0, lowest: 1.0, highest: 1.0, limit: None };
    hours[7].entries.insert(key("a", USED), level);
    hours[8].entries.insert(LedgerKey { by: Some(thing("b")), ..key("a", LOCKS) }, sum(20.0));
    // Before it started over, nobody can compare it.
    hours[0] = HourPage { epoch: "zero".into(), ..hour(96, 50.0) };
    let busiest = day(hours).unwrap().busiest;
    assert_eq!(busiest.keys().collect::<Vec<_>>(), [&key("a", LOCKS)]);
    let of_day = busiest[&key("a", LOCKS)];
    let mut expected = HoursOfDay::default();
    [3, 5].into_iter().for_each(|hour| expected.insert(hour));
    assert_eq!((of_day.amount, of_day.hours), (10.0, expected));
}

#[test]
fn a_day_has_only_the_hours_after_a_new_start() {
    let mut hours = hours_of_day(0..24, 2.0);
    hours[..10].iter_mut().for_each(|page| page.epoch = "zero".into());
    hours.reverse();
    assert_eq!(days(&Saved(hours, vec![]), 5, 1), [(Reading::at_least(sum(28.0)), 14)]);
    let earlier = day(hours_of_day(0..24, 2.0)).unwrap();
    let later = DayPage { day: UtcDay(5), epoch: "second".into(), ..earlier.clone() };
    let restarted = Saved(vec![], vec![earlier, later]);
    assert_eq!(days(&restarted, 6, 2)[0], (Reading::NotRead(NotRead::EarlierEpoch), 0));
}

#[test]
fn a_day_of_several_sources_has_the_hours_that_all_of_them_read() {
    let mut pages = hours_of_day(0..24, 2.0);
    let other = |page: HourPage| HourPage { source: "other".into(), ..page };
    pages.extend(hours_of_day(12..24, 1.0).into_iter().map(other));
    assert_eq!(days(&Saved(pages.clone(), vec![]), 5, 1), [(Reading::at_least(sum(60.0)), 12)]);
    let level = LedgerValue::Level { first: 1.0, last: 1.0, lowest: 1.0, highest: 1.0, limit: None };
    pages.iter_mut().for_each(|page| page.entries = [(key("a", USED), level)].into());
    let window = DaysBefore { before: UtcDay(5), days: 1 };
    let ledger = DailyLedger::open(&Saved(pages, vec![]), "database-1", window).unwrap();
    let used = key("a", USED);
    let found: Vec<_> = ledger.days(&used).map(|(of_day, reading, read)| (of_day, reading, read.count())).collect();
    assert_eq!(found, [(UtcDay(4), Reading::known(level), 24)], "one source is enough for a level");
    assert_eq!(ledger.keys(USED).len(), 1);
}

#[test]
fn a_measure_that_a_part_of_the_day_does_not_have_leaves_the_day_open() {
    let mut hours = hours_of_day(0..24, 2.0);
    hours[3].measured.remove(&LOCKS);
    hours[3].entries.clear();
    hours[4].skipped = true;
    let mut left = hours.clone();
    assert_eq!(days(&Saved(hours, vec![]), 5, 1), [(Reading::at_least(sum(46.0)), 22)]);
    // An hour that had no room for the subject makes its sum a lower limit.
    left[5].entries.clear();
    left_out(&mut left[5], LOCKS, sum(1.0));
    assert_eq!(days(&Saved(left, vec![]), 5, 1), [(Reading::at_least(sum_at_least(44.0)), 22)]);
}

#[test]
fn eleven_days_have_hours_with_today() {
    for newest in [UtcHour(20 * 24), UtcHour(20 * 24 + 23)] {
        assert_eq!(first_open_hour(newest), UtcHour(10 * 24));
    }
}
