use super::{super::tests::*, *};
use crate::ledger::day;
use culprit_model::ledger::{Covered, HourPage, LedgerValue};
use std::cell::RefCell;

const FROM: &str = "1970-02-10T05:20:00Z";

fn interval() -> TelemetryInterval {
    TelemetryInterval { native_id: "71".into(), from: FROM.into(), until: "1970-02-10T05:40:00Z".into() }
}

/// So many hours before the interval.
fn before(hours: i64, amount: f64) -> HourPage {
    let own = UtcHour::containing(&UtcInstant::parse(FROM).unwrap());
    at(own.earlier(hours).0, page(1, Covered::whole(), &[(key("a", LOCKS), sum(amount))]))
}

fn read(hours: Vec<HourPage>, days: Vec<culprit_model::ledger::DayPage>) -> EarlierPages {
    read_earlier(&Saved(hours, days), ["database-1"], &interval()).unwrap()
}

/// How many hours before the interval, and how much.
fn older(read: &EarlierPages) -> Vec<(i64, f64)> {
    let own = before(0, 0.0).hour;
    let [older] = &read.older[..] else { return Vec::new() };
    let mut amounts: Vec<_> =
        older.amounts[&key("a", LOCKS)].iter().map(|(hour, had)| (own.0 - hour.0, *had)).collect();
    amounts.sort_by_key(|(hours, _)| *hours);
    amounts
}

#[test]
fn the_day_before_is_read_whole_and_the_weeks_before_it_as_amounts() {
    let read = read([0, 1, 24, 25, 200, 288].map(|hours| before(hours, hours as f64 + 1.0)).into(), vec![]);
    let own = before(0, 0.0).hour;
    let mut whole: Vec<_> = read.hours.iter().map(|page| own.0 - page.hour.0).collect();
    whole.sort();
    assert_eq!(whole, [0, 1, 24], "its own hour can have been read in part");
    assert_eq!(older(&read), [(25, 26.0), (200, 201.0), (288, 289.0)]);
}

#[test]
fn a_closed_day_has_the_hours_that_were_about_as_high_as_its_highest() {
    // The day is twenty days before, and the interval is in the sixth hour of its own.
    let amounts = [(0, 10.0), (1, 40.0), (2, 50.0), (3, 25.0), (4, 26.0)];
    let hours = amounts.map(|(of_day, amount)| before(20 * 24 + 5 - of_day, amount));
    let read = read(vec![], vec![day(hours).unwrap()]);
    assert_eq!(older(&read), [(481, 50.0), (483, 50.0), (484, 50.0)]);
}

#[test]
fn an_hour_whose_parts_named_a_statement_differently_has_the_sum_of_both() {
    let (one, by_hash) = (with_text("SELECT 1"), hash_only());
    let mut hour = before(30, 0.0);
    hour.entries = [(statement(one.clone()), sum(5.0)), (statement(by_hash.clone()), sum(6.0))].into();
    hour.followed = [(one, FollowedAs::Statement { id: by_hash.clone() })].into();
    let expected = [(statement(by_hash), vec![(hour.hour, 11.0)])];
    assert_eq!(read(vec![hour], vec![]).older[0].amounts, expected.into());
}

#[test]
fn hours_with_nothing_of_it_and_levels_are_left_out() {
    let level = LedgerValue::Level { first: 1.0, last: 1.0, lowest: 1.0, highest: 1.0, limit: None };
    let mut other = before(40, 0.0);
    other.entries.insert(key("a", USED), level);
    let read = read(vec![other], vec![]);
    assert!(read.older.iter().all(|older| older.amounts.is_empty()), "{read:?}");
}

#[test]
fn only_an_hour_that_was_read_as_a_whole_can_have_nothing() {
    let read_of = |change: fn(&mut HourPage)| {
        let mut hour = before(30, 1.0);
        change(&mut hour);
        let read = read(vec![hour], vec![]);
        read.older[0].read.keys().copied().collect::<Vec<_>>()
    };
    assert_eq!(read_of(|_| ()), [LOCKS, AT_ONCE, USED]);
    assert_eq!(read_of(|hour| hour.covered = part(0, 1_800)), []);
    assert_eq!(read_of(|hour| hour.text_rules = Some(OTHER_RULES)), [], "it had other names for the statements");
    let lost: fn(&mut HourPage) = |hour| {
        hour.entries.insert(key("a", LOCKS), sum_at_least(1.0));
    };
    assert_eq!(read_of(lost), [AT_ONCE, USED]);
    // Of a closed day, only the busiest hours are known.
    assert_eq!(read(vec![], vec![day([before(20 * 24, 1.0)]).unwrap()]).older[0].read, BTreeMap::new());
}

#[test]
fn what_was_read_before_a_new_start_stays_apart() {
    let restarted = HourPage { epoch: "zero".into(), ..before(300 - 24, 5.0) };
    let read = read(vec![before(30, 1.0), restarted], vec![]);
    let epochs: Vec<_> = read.older.iter().map(|older| (older.epoch.as_str(), older.amounts.len())).collect();
    assert_eq!(epochs, [("first", 1), ("zero", 1)]);
}

#[test]
fn an_interval_without_a_time_is_compared_with_nothing() {
    let interval = TelemetryInterval { from: "yesterday".into(), ..interval() };
    let read = read_earlier(&Saved(vec![before(1, 1.0)], vec![]), ["database-1"], &interval).unwrap();
    assert_eq!(read, EarlierPages::default());
}

struct Counted {
    largest: RefCell<u16>,
}

impl LedgerPages for Counted {
    fn hours(&self, _: &str, hours: HoursBefore) -> Result<Vec<HourPage>> {
        let mut largest = self.largest.borrow_mut();
        *largest = hours.hours.max(*largest);
        Ok(vec![])
    }
    fn days(&self, _: &str, _: DaysBefore) -> Result<Vec<culprit_model::ledger::DayPage>> {
        Ok(vec![])
    }
}

#[test]
fn no_more_than_a_day_of_pages_is_in_memory_at_once() {
    let saved = Counted { largest: RefCell::new(0) };
    read_earlier(&saved, ["database-1"], &interval()).unwrap();
    assert_eq!(saved.largest.into_inner(), 25);
}
