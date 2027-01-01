use super::*;
use crate::diagnostic_revision::Recorded;

const FIVE_AN_HOUR: Often = Often::new(5, 1);

/// Minutes after midnight.
fn at(minute: i64) -> UtcInstant {
    let first = UtcInstant::parse("2026-10-01T00:00:00Z").unwrap().datetime();
    UtcInstant::from_datetime(first + TimeDelta::minutes(minute)).unwrap()
}

fn failed(minutes: &[i64]) -> Vec<Moment> {
    minutes.iter().map(|minute| Moment::at(&at(*minute))).collect()
}

fn scope() -> String {
    "a".repeat(64)
}

/// Some reads of a log, each with what it showed and when it was. Whether the last one shows enough, and what is left.
fn read(reads: &[(i64, &[i64])]) -> (bool, Vec<Seldom>) {
    let (mut all, mut enough) = (Vec::new(), false);
    for (minute, found) in reads {
        let (scope, trouble, read_at) = (scope(), "b".repeat(64), at(*minute));
        let (moments, _) = Seldom::joined(&all, &scope, &trouble, &failed(found));
        enough = FIVE_AN_HOUR.is_reached_by(&moments);
        if enough {
            Seldom::forget(&mut all, &scope, &trouble);
        } else {
            Seldom::remember(&mut all, FIVE_AN_HOUR, Seldom { scope, trouble, moments, read_at: read_at.clone() });
        }
        Seldom::follow(&mut all, &read_at);
        assert!(Seldom::are_valid(all.iter()), "{all:?}");
    }
    (enough, all)
}

#[test]
fn five_within_an_hour_are_enough_and_five_in_two_days_are_not() {
    let reached = |minutes: &[i64]| FIVE_AN_HOUR.is_reached_by(&failed(minutes));
    assert!(reached(&[0, 10, 20, 30, 59]));
    assert!(!reached(&[0, 10, 20, 30, 60]), "the hour is over");
    assert!(!reached(&[0, 600, 1_200, 1_800, 2_400]));
    assert!(!reached(&[0, 10, 20, 30]));
    assert!(reached(&[0, 600, 1_200, 1_201, 1_202, 1_203, 1_204]), "earlier ones don't hide them");
    let unknown = vec![Moment::on_the_servers_clock(None); 5];
    assert!(FIVE_AN_HOUR.is_reached_by(&unknown), "nobody can say that they are far apart");
}

#[test]
fn five_that_three_reads_bring_come_together() {
    assert!(read(&[(5, &[1, 2]), (10, &[6]), (15, &[11, 12])]).0);
    assert!(!read(&[(5, &[1, 2]), (10, &[6]), (15, &[11])]).0);
    let (enough, left) = read(&[(5, &[1, 2]), (10, &[6]), (15, &[11, 12]), (20, &[16])]);
    assert!(!enough && left[0].moments == failed(&[16]), "the ones of an incident don't count for the next one");
}

#[test]
fn an_entry_that_two_reads_show_counts_once() {
    let (enough, left) = read(&[(5, &[1, 2]), (10, &[1, 2, 6]), (15, &[1, 2, 6, 11]), (20, &[1, 2, 6, 11])]);
    assert!(!enough);
    assert_eq!(left[0].moments, failed(&[1, 2, 6, 11]));
}

#[test]
fn only_the_last_hour_waits_for_the_next_ones() {
    let (_, left) = read(&[(5, &[1, 2]), (70, &[62, 65])]);
    assert_eq!(left[0].moments, failed(&[62, 65]));
    assert!(!read(&[(5, &[1, 2]), (70, &[61, 62, 65])]).0);
}

#[test]
fn a_read_after_a_pause_of_the_collector_still_adds_to_them() {
    assert!(read(&[(5, &[1, 2]), (300, &[6, 7, 8])]).0);
    let two_days = HOURS_TO_COME_BACK * 60;
    let nothing_new = |minute| read(&[(5, &[1, 2]), (10, &[1, 2]), (minute, &[1, 2])]).1;
    assert_eq!(nothing_new(two_days).len(), 1);
    assert_eq!(nothing_new(two_days + 6), [], "a read that shows the same again doesn't keep them");
}

#[test]
fn a_read_that_shows_none_of_the_known_ones_may_lack_some() {
    let known = read(&[(5, &[1, 2])]).1;
    let lacks_some = |found: &[i64]| Seldom::joined(&known, &scope(), &"b".repeat(64), &failed(found)).1;
    assert!(!lacks_some(&[2, 6]));
    assert!(lacks_some(&[6]));
    let another = Seldom::joined(&known, &scope(), &"c".repeat(64), &failed(&[6]));
    assert_eq!(another, (failed(&[6]), true), "only the same trouble counts");
}

#[test]
fn the_ones_that_were_read_first_make_room_and_a_damaged_one_is_refused() {
    let one = |number: usize| Seldom {
        scope: scope(),
        trouble: format!("{number:064x}"),
        moments: failed(&[1]),
        read_at: at(number as i64),
    };
    let mut all: Vec<_> = (0..65).map(one).collect();
    assert!(!Seldom::are_valid(all.iter()));
    Seldom::follow(&mut all, &at(100));
    assert!(Seldom::are_valid(all.iter()));
    assert_eq!((all[0].clone(), all.len()), (one(1), 64));
    let so_many = |count: i64| Seldom { moments: failed(&(0..count).collect::<Vec<_>>()), ..one(1) };
    assert!(Seldom::are_valid([&so_many(15)].into_iter()));
    for damaged in [
        Seldom { scope: "a".into(), ..one(1) },
        Seldom { trouble: "b".into(), ..one(1) },
        Seldom { moments: vec![], ..one(1) },
        Seldom { moments: failed(&[2, 1]), ..one(1) },
        so_many(16),
    ] {
        assert!(!Seldom::are_valid([&damaged].into_iter()), "{damaged:?}");
        assert!(!Recorded::are_valid(&[Recorded::Seldom(Box::new(damaged))]));
    }
}
