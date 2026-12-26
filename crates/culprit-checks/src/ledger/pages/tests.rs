use super::{super::tests::*, *};
use crate::query_family::recorded::TEXT_RULES;
use culprit_model::{
    UtcInstant,
    ledger::{Covered, SeenEvent, UtcHour},
};

fn locks(minute: u32, covered: Covered, amount: f64) -> HourPage {
    page(minute, covered, &[(key("a", LOCKS), sum(amount))])
}

fn of(page: &HourPage, name: &str, measure: LedgerMeasure) -> Option<LedgerValue> {
    page.entries.get(&key(name, measure)).copied()
}

#[test]
fn separate_parts_of_an_hour_add_up() {
    let mut hour = locks(1, part(0, 600), 5.0);
    assert_eq!(take(&mut hour, locks(2, part(600, 1200), 7.0)), Taken::Added);
    assert_eq!((of(&hour, "a", LOCKS), hour.covered.parts()), (Some(sum(12.0)), &[(0, 1200)][..]));
    assert!(hour.is_valid());
}

#[test]
fn the_same_evidence_or_a_part_of_it_never_counts_twice() {
    let first = locks(1, part(0, 600), 5.0);
    let mut hour = first.clone();
    take(&mut hour, locks(2, part(600, 1200), 7.0));
    let before = hour.clone();
    // Delivered again after a restart, and read again for a part that is known.
    for again in [first, locks(2, part(600, 1200), 7.0), locks(3, part(0, 300), 2.0)] {
        assert_eq!(take(&mut hour, again), Taken::Unchanged);
    }
    assert_eq!(hour, before);
}

#[test]
fn a_later_reading_of_everything_replaces_the_earlier_one() {
    let mut hour = locks(2, part(0, 600), 5.0);
    assert_eq!(take(&mut hour, locks(3, part(0, 900), 8.0)), Taken::Replaced);
    // A correction of the same part.
    assert_eq!(take(&mut hour, locks(4, part(0, 900), 6.0)), Taken::Replaced);
    assert_eq!(of(&hour, "a", LOCKS), Some(sum(6.0)));
    // It arrived late, but it's older.
    assert_eq!(take(&mut hour, locks(1, part(0, 900), 4.0)), Taken::Unchanged);
    assert_eq!(of(&hour, "a", LOCKS), Some(sum(6.0)));
}

#[test]
fn a_part_that_overlaps_is_not_added_and_the_hour_says_so() {
    let mut hour = locks(1, part(0, 600), 5.0);
    assert_eq!(take(&mut hour, locks(2, part(300, 1200), 7.0)), Taken::Skipped);
    assert_eq!((of(&hour, "a", LOCKS), hour.skipped), (Some(sum(5.0)), true));
    assert_eq!(hour.covered.parts(), [(0, 600)]);
    // A later reading of the whole hour makes up for it.
    assert_eq!(take(&mut hour, locks(3, Covered::whole(), 20.0)), Taken::Replaced);
    assert!(!hour.skipped);
}

#[test]
fn numbers_from_after_a_new_start_replace_those_before_it() {
    let restarted = |minute, amount| HourPage { epoch: "second".into(), ..locks(minute, part(900, 1200), amount) };
    let mut hour = locks(2, part(0, 600), 5.0);
    assert_eq!(take(&mut hour, restarted(1, 3.0)), Taken::Unchanged);
    assert_eq!(take(&mut hour, restarted(3, 1.0)), Taken::Replaced);
    assert_eq!((of(&hour, "a", LOCKS), hour.covered.parts()), (Some(sum(1.0)), &[(900, 1200)][..]));
}

#[test]
fn a_sum_that_one_part_can_have_left_out_is_marked() {
    let mut hour = page(1, part(0, 600), &[(key("a", LOCKS), sum(5.0)), (key("b", LOCKS), sum(4.0))]);
    let mut second = page(2, part(600, 1200), &[(key("a", LOCKS), sum(1.0)), (key("c", LOCKS), sum(3.0))]);
    left_out(&mut second, LOCKS, sum(2.0));
    take(&mut hour, second);
    assert_eq!(of(&hour, "a", LOCKS), Some(sum(6.0)));
    assert_eq!((of(&hour, "b", LOCKS), of(&hour, "c", LOCKS)), (Some(sum(4.0)), Some(sum(3.0))));
    // The first part left nothing out, so `c` is new.
    let partly = |hour: &HourPage| hour.partly_listed.iter().cloned().collect::<Vec<_>>();
    assert_eq!(partly(&hour), [key("b", LOCKS)]);
    assert_eq!((hour.left_out[&LOCKS].subjects, hour.left_out[&LOCKS].value), (1, sum(2.0)));

    let mut third = page(3, part(1200, 1800), &[(key("d", LOCKS), sum(9.0))]);
    left_out(&mut third, LOCKS, sum(5.0));
    take(&mut hour, third);
    assert_eq!(of(&hour, "d", LOCKS), Some(sum(9.0)));
    assert_eq!(partly(&hour), ["a", "b", "c", "d"].map(|name| key(name, LOCKS)));
    assert_eq!((hour.left_out[&LOCKS].subjects, hour.left_out[&LOCKS].value), (2, sum(7.0)));
    assert!(hour.is_valid());
    // What a later part doesn't measure at all isn't in the hour any more.
    let mut fourth = page(4, part(1800, 2400), &[]);
    fourth.measured = [AT_ONCE].into();
    take(&mut hour, fourth);
    assert!(hour.partly_listed.is_empty() && hour.is_valid());
}

/// Every part of the hour can bring other statements.
#[test]
fn only_an_hour_that_is_over_is_cut_down_to_its_main_statements() {
    let of = |minute: u32, from: u16| {
        let entries: Vec<_> =
            (0..30).map(|nth| (key(&format!("{minute} {nth}"), LOCKS), sum(f64::from(minute * 100 + nth)))).collect();
        page(minute, part(from, from + 1_200), &entries)
    };
    let mut hour = of(1, 0);
    take(&mut hour, of(2, 1_200));
    assert_eq!((hour.entries.len(), hour.left_out.len()), (60, 0));
    take(&mut hour, of(3, 2_400));
    assert_eq!(hour.entries.len(), MOST_WORKERS);
    assert_eq!(hour.left_out[&LOCKS].subjects as usize, 90 - MOST_WORKERS);
    assert!(hour.entries.keys().all(|key| *key != self::key("1 0", LOCKS)), "it did least");
    assert!(hour.is_valid());

    // Everything else that somebody measured, such as how full each file is, stays.
    let of = |minute: u32, from| {
        let mut page = of(minute, from);
        page.measured = [AT_ONCE].into();
        page.entries =
            page.entries.into_keys().map(|key| (LedgerKey { measure: AT_ONCE, ..key }, highest(1.0))).collect();
        page
    };
    let mut hour = of(1, 0);
    take(&mut hour, of(2, 1_200));
    take(&mut hour, of(3, 2_400));
    assert_eq!((hour.is_whole(), hour.entries.len()), (true, 90));
}

#[test]
fn a_day_keeps_a_marked_sum_as_a_lower_limit() {
    let mut hour = page(1, Covered::whole(), &[(key("a", LOCKS), sum(5.0)), (key("b", LOCKS), sum(4.0))]);
    left_out(&mut hour, LOCKS, sum(2.0));
    hour.partly_listed.insert(key("b", LOCKS));
    let day = day([at(100, hour)]).unwrap();
    assert_eq!(day.entries[&key("a", LOCKS)], sum(5.0));
    assert_eq!(day.entries[&key("b", LOCKS)], sum_at_least(4.0));
}

#[test]
fn a_highest_value_and_a_level_do_not_add_up() {
    let level = |first, last, limit| LedgerValue::Level { first, last, lowest: last, highest: first, limit };
    let values = |at_once, used| [(key("a", AT_ONCE), highest(at_once)), (key("a", USED), used)];
    let mut hour = page(2, part(600, 1200), &values(6.0, level(5.0, 4.0, Some(9.0))));
    take(&mut hour, page(3, part(1200, 1800), &values(2.0, level(3.0, 1.0, None))));
    // It arrived last, but it's about the first minutes.
    take(&mut hour, page(1, part(0, 600), &values(7.0, level(8.0, 6.0, Some(7.0)))));
    assert_eq!(of(&hour, "a", AT_ONCE), Some(highest(7.0)));
    let expected = LedgerValue::Level { first: 8.0, last: 1.0, lowest: 1.0, highest: 8.0, limit: Some(9.0) };
    assert_eq!(of(&hour, "a", USED), Some(expected));
}

#[test]
fn a_measure_that_only_one_part_has_says_nothing_about_the_hour() {
    let mut hour = locks(1, part(0, 600), 5.0);
    let mut second = page(2, part(600, 1200), &[(key("a", AT_ONCE), highest(2.0))]);
    second.measured = [AT_ONCE].into();
    take(&mut hour, second);
    assert_eq!((hour.measured.clone(), of(&hour, "a", LOCKS)), ([AT_ONCE].into(), None));
    assert!(hour.is_valid());
}

#[test]
fn only_the_three_main_causes_of_a_number_are_kept() {
    let by = |name: &str, amount| (LedgerKey { by: Some(thing(name)), ..key("a", LOCKS) }, sum(amount));
    let causes = |hour: &HourPage| {
        let causes = hour.entries.iter().filter_map(|(key, value)| Some((key.by.clone()?, value.size())));
        causes.collect::<Vec<_>>()
    };
    let mut hour = page(1, part(0, 600), &[(key("a", LOCKS), sum(9.0)), by("w", 4.0), by("x", 3.0), by("y", 2.0)]);
    take(&mut hour, page(2, part(600, 1200), &[(key("a", LOCKS), sum(9.0)), by("y", 3.0), by("z", 6.0)]));
    assert_eq!(causes(&hour), [(thing("w"), 4.0), (thing("y"), 5.0), (thing("z"), 6.0)]);
    // The number itself stays whole.
    assert_eq!(of(&hour, "a", LOCKS), Some(sum(18.0)));
    assert!(hour.is_valid());
}

#[test]
fn what_nobody_can_name_adds_up_like_the_rest() {
    let with = |minute, covered, value: LedgerValue, highest, unidentified| {
        let mut page = page(minute, covered, &[]);
        page.left_out.insert(value_measure(value), LeftOut { subjects: 2, value, highest, unidentified });
        page
    };
    let left = |page: &HourPage, measure| {
        let LeftOut { value, highest, unidentified, .. } = page.left_out[&measure];
        (value, highest, unidentified)
    };
    let mut hour = with(1, part(0, 600), sum(5.0), 4.0, sum(2.0));
    take(&mut hour, with(2, part(600, 1200), sum(4.0), 3.0, sum_at_least(1.0)));
    // One and the same can have been the largest one in both parts.
    assert_eq!(left(&hour, LOCKS), (sum(9.0), 7.0, sum_at_least(3.0)));
    let mut hour = with(1, part(0, 600), highest(5.0), 5.0, highest(2.0));
    take(&mut hour, with(2, part(600, 1200), highest(4.0), 4.0, highest(1.0)));
    assert_eq!(left(&hour, AT_ONCE), (highest(5.0), 5.0, highest(2.0)));
}

fn value_measure(value: LedgerValue) -> LedgerMeasure {
    if value.combined() == Combined::Sum { LOCKS } else { AT_ONCE }
}

#[test]
fn parts_with_different_text_rules_have_none_together() {
    let of = |minute, from, text_rules| HourPage { text_rules, ..locks(minute, part(from, from + 600), 5.0) };
    let (now, other) = (Some(TEXT_RULES), Some(OTHER_RULES));
    for (second, expected) in [(now, now), (other, None), (None, None)] {
        let mut hour = of(1, 0, now);
        take(&mut hour, of(2, 600, second));
        assert_eq!(hour.text_rules, expected);
        let day = day([at(100, of(1, 0, now)), at(101, of(1, 0, second)), at(102, of(1, 0, now))]).unwrap();
        assert_eq!(day.text_rules, expected);
    }
}

#[test]
fn queries_match_in_an_hour_only_if_they_do_in_each_of_its_parts() {
    let id = || StatementId::HashAndText { hash: "0A".into(), schema: None, text_digest: "0".repeat(64) };
    let query = |name: &str| Digest::sha256(name.as_bytes());
    let of = |minute, from, calls: f64, matching: &[(&str, f64)]| {
        let mut page = page(minute, part(from, from + 600), &[]);
        page.measured.insert(CALLS);
        if calls > 0.0 {
            page.entries.insert(LedgerKey::calls_of(id()), sum(calls));
        }
        if !matching.is_empty() {
            page.matching_calls.insert(id(), matching.iter().map(|&(name, own)| (query(name), own)).collect());
        }
        assert!(page.is_valid());
        page
    };
    let both = |part: HourPage| {
        let mut hour = of(1, 0, 20.0, &[("a", 10.0), ("b", 10.0)]);
        assert_eq!(take(&mut hour, part), Taken::Added);
        assert!(hour.is_valid());
        hour.matching_calls.remove(&id()).map(|queries| queries.into_iter().collect::<Vec<_>>())
    };
    assert_eq!(both(of(2, 600, 12.0, &[("a", 6.0)])), Some(vec![(query("a"), 16.0)]));
    assert_eq!(both(of(2, 600, 12.0, &[("c", 6.0)])), None);
    assert_eq!(both(of(2, 600, 12.0, &[])), None);
    assert_eq!(both(of(2, 600, 0.0, &[])).map(|queries| queries.len()), Some(2), "it didn't run there");
    let mut left_out = of(2, 600, 0.0, &[]);
    super::super::tests::left_out(&mut left_out, CALLS, sum(3.0));
    assert_eq!(both(left_out), None, "it can be one of those that were left out");
    let mut not_counted = of(2, 600, 0.0, &[]);
    not_counted.measured.remove(&CALLS);
    assert_eq!(both(not_counted), None);
}

/// The deadlocks of an hour, each with its second, and the incident that tells it.
fn deadlocks(minute: u32, covered: Covered, seconds: &[(u32, Option<&str>)]) -> HourPage {
    let event = |&(second, incident): &(u32, Option<&str>)| {
        let at = UtcInstant::from_millis(UtcHour(100).0 * 3_600_000 + i64::from(second) * 1_000).unwrap();
        let incident = incident.map(|name| Digest::sha256(name.as_bytes()));
        (Digest::sha256(&second.to_le_bytes()), SeenEvent { at, incident })
    };
    HourPage {
        measured: [AT_ONCE].into(),
        events: [(thing("rows"), seconds.iter().map(event).collect())].into(),
        ..page(minute, covered, &[(key("rows", AT_ONCE), highest(2.0 + f64::from(minute)))])
    }
}

#[test]
fn an_event_counts_once_whatever_was_read_before() {
    let of = |page: &HourPage| page.events.values().map(BTreeMap::len).sum::<usize>();
    let mut hour = deadlocks(5, part(10, 21), &[(10, None), (20, None)]);
    // A part that is known can have one that nobody saw, and so can one that overlaps it.
    assert_eq!(take(&mut hour, deadlocks(6, part(15, 16), &[(15, None)])), Taken::Added);
    assert_eq!(take(&mut hour, deadlocks(4, part(20, 40), &[(20, None), (30, None)])), Taken::Added);
    assert_eq!((of(&hour), hour.covered.parts()), (4, &[(10, 40)][..]));
    assert_eq!(hour.entries.values().map(|value| value.size()).collect::<Vec<_>>(), [8.0], "the most of all three");
    let before = hour.clone();
    assert_eq!(
        take(&mut hour, deadlocks(3, Covered::whole(), &[(10, None), (15, None), (30, None)])),
        Taken::Unchanged
    );
    assert_eq!(hour, before);
    assert!(hour.is_valid());
}

#[test]
fn an_event_keeps_the_first_incident_that_told_it() {
    let incident = |page: &HourPage| page.events.values().flat_map(BTreeMap::values).next().unwrap().incident.clone();
    let mut hour = deadlocks(1, part(10, 11), &[(10, None)]);
    for (name, taken) in [("first", Taken::Added), ("second", Taken::Unchanged)] {
        assert_eq!(take(&mut hour, deadlocks(1, part(10, 12), &[(10, Some(name))])), taken);
        assert_eq!(incident(&hour), Some(Digest::sha256(b"first")));
    }
}

#[test]
fn events_go_with_their_subject_and_with_their_day() {
    let mut hour = deadlocks(1, part(10, 11), &[(10, None)]);
    let mut thinned = hour.clone();
    keep_largest(&mut thinned, 0);
    assert!(thinned.events.is_empty() && thinned.is_valid());
    assert!(crate::ledger::has_details(&hour));
    crate::ledger::forget_details(&mut hour, &[]);
    assert!(hour.events.is_empty() && hour.entries.len() == 1 && hour.is_valid());
}
