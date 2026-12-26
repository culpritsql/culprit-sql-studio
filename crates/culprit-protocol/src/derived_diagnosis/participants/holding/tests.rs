use super::super::{
    DerivedParticipants,
    tests::{FIRST, LATER, case, read_back, seen},
};
use super::*;
use culprit_model::derived_diagnosis::DerivedParticipantRole as Role;

fn bytes(amount: u64, total: Option<u64>) -> HeldAmount {
    HeldAmount::new(Counter::new(amount), total.map(Counter::new), HeldUnit::Bytes)
}

fn holder() -> DerivedParticipant {
    seen("58", Role::Holder, FIRST, None)
}

#[test]
fn a_part_can_not_be_larger_than_the_whole() {
    assert_eq!(bytes(30, Some(100)).ratio(), Some(0.3));
    assert_eq!(bytes(100, Some(100)).ratio(), Some(1.0));
    let read_a_moment_apart = bytes(101, Some(100));
    assert_eq!((read_a_moment_apart.total, read_a_moment_apart.ratio()), (None, None));
    assert_eq!(bytes(0, Some(0)).ratio(), None);
    let claimed =
        |total| DerivedHolding::Measured(HeldAmount { total: Some(Counter::new(total)), ..bytes(30, None) }).is_valid();
    assert!(claimed(30) && !claimed(29));
}

/// A reason that names no amount would put 3 MB beside 300 MB.
#[test]
fn whoever_is_said_to_have_held_a_part_needs_a_word_on_how_much() {
    let held = holder().supported(&DerivedStatementSupport::HeldScarceResource);
    assert!(DerivedParticipants::default().add(held.clone()).is_err());
    for known in [DerivedHolding::NotMeasured, DerivedHolding::Measured(bytes(30, Some(100)))] {
        let case = case([held.clone().holding(known.clone())]);
        assert!(case.is_valid());
        assert_eq!(read_back(&case).entries[0].sightings[0].held, Some(known));
    }
    let other_reason = holder().supported(&DerivedStatementSupport::OwnTransaction);
    assert!(DerivedParticipants::default().add(other_reason).is_ok());
    // The case has let go of the look for which the reason counts.
    let mut later = held;
    later.sightings[0].observed_at = LATER.into();
    assert!(DerivedParticipants::default().add(later).is_ok());
}

#[test]
fn the_line_about_the_small_holders_has_to_fit_itself() {
    let line = |holders, most_each, together| DerivedSmallHolders {
        observed_at: FIRST.into(),
        holders,
        most_each: Counter::new(most_each),
        together: bytes(together, Some(100)),
    };
    let is_valid = |small| {
        let case = DerivedParticipants { small_holders: Some(small), ..case([holder()]) };
        case.is_valid()
    };
    assert!(is_valid(line(1, 3, 3)));
    assert!(!is_valid(line(0, 0, 0)));
    assert!(!is_valid(line(2, 4, 3)), "one of them can't have had more than all of them");
    assert!(!is_valid(DerivedSmallHolders { observed_at: "yesterday".into(), ..line(1, 3, 3) }));
}
