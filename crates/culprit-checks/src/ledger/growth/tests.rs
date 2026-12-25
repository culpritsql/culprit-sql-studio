use super::{super::tests::*, *};
use HourCompared::{TooFewHours, Unusual, Usual};
use culprit_model::ledger::NotRead;

const DOUBLED: Growth = Growth { times: 2.0, earlier_hours: 3 };
const UNREAD: Reading = Reading::NotRead(NotRead::NoPage);

fn known(amount: f64) -> Reading {
    Reading::known(sum(amount))
}

/// With how many of the earlier hours were read, and the most in one of them.
fn after(hour: Reading, before: &[Reading]) -> (HourCompared, u16, f64) {
    let earlier = DOUBLED.compare(hour, before.iter().copied(), false).unwrap();
    assert!(earlier.is_valid() && usize::from(earlier.hours) == before.len());
    (earlier.compared, earlier.read, earlier.highest)
}

#[test]
fn an_hour_has_grown_when_it_is_far_above_the_highest_earlier_one() {
    let before = [known(50.0), known(10.0), known(20.0)];
    assert_eq!(after(known(100.0), &before), (Unusual, 3, 50.0));
    assert_eq!(after(known(99.0), &before), (Usual, 3, 50.0));
    // It can only have been more.
    assert_eq!(after(Reading::at_least(sum(100.0)), &before), (Unusual, 3, 50.0));
    assert_eq!(after(between(0.0, 100.0), &before), (Usual, 3, 50.0));
    assert_eq!(DOUBLED.compare(UNREAD, before.into_iter(), false), None);
    let quiet = [known(0.0); 3];
    assert_eq!(after(known(1.0), &quiet), (Unusual, 3, 0.0));
    assert_eq!(after(known(0.0), &quiet), (Usual, 3, 0.0));
}

#[test]
fn three_whole_hours_are_needed_to_know_what_is_normal() {
    let before = |more: &[Reading]| [&[known(1.0), known(2.0)], more].concat();
    assert_eq!(after(known(100.0), &before(&[])), (TooFewHours, 2, 2.0));
    assert_eq!(after(known(100.0), &before(&[UNREAD, Reading::at_least(sum(3.0))])), (TooFewHours, 2, 3.0));
    assert_eq!(after(known(100.0), &before(&[known(3.0)])), (Unusual, 3, 3.0));
    assert_eq!(after(known(100.0), &before(&[between(0.0, 3.0)])), (Unusual, 3, 3.0));
}

#[test]
fn an_earlier_hour_that_is_only_partly_known_can_be_the_highest() {
    let before = |more| [known(1.0), known(2.0), known(3.0), more];
    assert_eq!(after(known(100.0), &before(Reading::at_least(sum(60.0)))), (Usual, 3, 60.0));
    assert_eq!(after(known(100.0), &before(between(0.0, 60.0))), (Usual, 4, 60.0));
    assert_eq!(after(known(100.0), &before(UNREAD)), (Unusual, 3, 3.0));
}

#[test]
fn something_new_needs_every_earlier_hour() {
    let before = |more: &[Reading]| [&[known(0.0); 3], more].concat();
    assert_eq!(after(known(100.0), &before(&[known(0.0)])), (Unusual, 4, 0.0));
    // It can have run in the hour that nobody read, and in the one that nobody read completely.
    for gap in [UNREAD, Reading::at_least(sum(0.0))] {
        assert_eq!(after(known(100.0), &before(&[gap])), (TooFewHours, 3, 0.0));
    }
    // Once it was seen, it isn't new.
    assert_eq!(after(known(100.0), &before(&[UNREAD, known(1.0)])), (Unusual, 4, 1.0));
    // Whether it ran isn't certain in this hour, but how much it was at most is.
    assert_eq!(after(known(100.0), &before(&[between(0.0, 40.0)])), (Unusual, 4, 40.0));
    assert_eq!(after(known(100.0), &before(&[between(0.0, 60.0)])), (Usual, 4, 60.0));
}

#[test]
fn what_was_there_in_an_hour_that_does_not_count_is_not_new() {
    let after = |was_there| {
        let before = [known(0.0), known(0.0), known(0.0), UNREAD];
        let earlier = DOUBLED.compare(known(100.0), before.into_iter(), was_there).unwrap();
        (earlier.compared, earlier.hours, earlier.read)
    };
    assert_eq!(after(false), (TooFewHours, 4, 3));
    assert_eq!(after(true), (Unusual, 4, 3), "three hours are enough to know what is normal");
}
