use super::{super::tests::*, *};
use culprit_model::ledger::NotRead;

const DOUBLED: Growth = Growth { times: 2.0, earlier_hours: 3 };
const UNREAD: Reading = Reading::NotRead(NotRead::NoPage);

fn known(amount: f64) -> Reading {
    Reading::known(sum(amount))
}

fn after(hour: Reading, before: &[Reading]) -> Grown {
    DOUBLED.compare(hour, before.iter().copied())
}

#[test]
fn an_hour_has_grown_when_it_is_far_above_the_highest_earlier_one() {
    let before = [known(50.0), known(10.0), known(20.0)];
    assert_eq!(after(known(100.0), &before), Grown::Yes { highest_before: 50.0 });
    assert_eq!(after(known(99.0), &before), Grown::No { highest_before: 50.0 });
    // It can only have been more.
    assert_eq!(after(Reading::at_least(sum(100.0)), &before), Grown::Yes { highest_before: 50.0 });
    assert_eq!(after(between(0.0, 100.0), &before), Grown::No { highest_before: 50.0 });
    assert_eq!(after(UNREAD, &before), Grown::Unknown);
    let quiet = [known(0.0); 3];
    assert_eq!(after(known(1.0), &quiet), Grown::Yes { highest_before: 0.0 });
    assert_eq!(after(known(0.0), &quiet), Grown::No { highest_before: 0.0 });
}

#[test]
fn three_whole_hours_are_needed_to_know_what_is_normal() {
    let before = |more: &[Reading]| [&[known(1.0), known(2.0)], more].concat();
    assert_eq!(after(known(100.0), &before(&[])), Grown::TooFewHours { read: 2 });
    assert_eq!(after(known(100.0), &before(&[UNREAD, Reading::at_least(sum(3.0))])), Grown::TooFewHours { read: 2 });
    assert_eq!(after(known(100.0), &before(&[known(3.0)])), Grown::Yes { highest_before: 3.0 });
    assert_eq!(after(known(100.0), &before(&[between(0.0, 3.0)])), Grown::Yes { highest_before: 3.0 });
}

#[test]
fn an_earlier_hour_that_is_only_partly_known_can_be_the_highest() {
    let before = |more| [known(1.0), known(2.0), known(3.0), more];
    assert_eq!(after(known(100.0), &before(Reading::at_least(sum(60.0)))), Grown::No { highest_before: 60.0 });
    assert_eq!(after(known(100.0), &before(between(0.0, 60.0))), Grown::No { highest_before: 60.0 });
    assert_eq!(after(known(100.0), &before(UNREAD)), Grown::Yes { highest_before: 3.0 });
}

#[test]
fn something_new_needs_every_earlier_hour() {
    let before = |more: &[Reading]| [&[known(0.0); 3], more].concat();
    assert_eq!(after(known(100.0), &before(&[known(0.0)])), Grown::Yes { highest_before: 0.0 });
    // It can have run in the hour that nobody read, and in the one that nobody read completely.
    for gap in [UNREAD, Reading::at_least(sum(0.0))] {
        assert_eq!(after(known(100.0), &before(&[gap])), Grown::TooFewHours { read: 3 });
    }
    // Once it was seen, it isn't new.
    assert_eq!(after(known(100.0), &before(&[UNREAD, known(1.0)])), Grown::Yes { highest_before: 1.0 });
    // Whether it ran isn't certain in this hour, but how much it was at most is.
    assert_eq!(after(known(100.0), &before(&[between(0.0, 40.0)])), Grown::Yes { highest_before: 40.0 });
    assert_eq!(after(known(100.0), &before(&[between(0.0, 60.0)])), Grown::No { highest_before: 60.0 });
}
