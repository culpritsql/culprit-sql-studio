use super::super::{
    DerivedHolding, HeldUnit, MAX_END_COUNTS,
    tests::{FIRST, LATER, case, read_back, seen},
};
use super::*;
use culprit_model::Counter;

fn bytes(amount: u64, total: u64) -> HeldAmount {
    HeldAmount { amount: Counter::new(amount), total: Some(Counter::new(total)), unit: HeldUnit::Bytes }
}

fn counted(role: Role, at: &str, count: u32) -> DerivedEndCount {
    let most_unlisted = Some(Counter::new(24));
    let (when, together) = (DerivedWhen::look(at), Some(bytes(30, 100)));
    DerivedEndCount { when, role, count, together, at_least: false, most_unlisted }
}

fn with(counted_ends: Vec<DerivedEndCount>) -> DerivedParticipants {
    let holder = |id: &str| seen(id, Role::Holder, FIRST, None).holding(DerivedHolding::Measured(bytes(3, 100)));
    DerivedParticipants { counted_ends, ..case([holder("58"), holder("59")]) }
}

#[test]
fn a_count_is_about_more_than_the_list_shows() {
    let saved = with(vec![counted(Role::Holder, FIRST, 3)]);
    assert!(saved.is_valid());
    assert_eq!(read_back(&saved), saved);
    for (counted, why) in [
        (counted(Role::Holder, FIRST, 2), "all of them are listed"),
        (counted(Role::Holder, LATER, 3), "nobody of that look is listed"),
        (counted(Role::HeadBlocker, FIRST, 3), "nobody of the list had that part"),
        (DerivedEndCount { together: Some(bytes(101, 100)), ..counted(Role::Holder, FIRST, 3) }, "more than all of it"),
        (
            DerivedEndCount { most_unlisted: Some(Counter::new(31)), ..counted(Role::Holder, FIRST, 3) },
            "one had more than all of them",
        ),
    ] {
        assert!(!with(vec![counted]).is_valid(), "{why}");
    }
}

#[test]
fn only_whoever_can_be_the_end_of_a_wait_is_counted() {
    for (role, is_counted) in [
        (Role::HeadBlocker, true),
        (Role::LastKnownBlocker, true),
        (Role::Holder, true),
        (Role::Contributor, true),
        (Role::IntermediateBlocker, false),
        (Role::Affected, false),
        (Role::Ended, false),
        (Role::Context, false),
    ] {
        let case = case([seen("58", role, FIRST, Some(false))]);
        assert_eq!(case.lists_a_part_of(&counted(role, FIRST, 3)), is_counted, "{role:?}");
    }
}

#[test]
fn a_case_keeps_the_counts_of_a_few_looks() {
    let same = |count| with(vec![counted(Role::Holder, FIRST, 3); count]);
    assert!(same(MAX_END_COUNTS).is_valid());
    assert!(!same(MAX_END_COUNTS + 1).is_valid());
}
