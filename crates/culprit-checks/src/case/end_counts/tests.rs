use super::super::{
    holders::tests::{amount, holder, waiter},
    tests::{FIRST, LATER, case, saved, seen},
};
use super::*;
use crate::{blocking::made_up_engine::ANYBODY, case::JudgedCase};
use culprit_protocol::derived_diagnosis::participants::{DerivedHolding, HeldUnit, MAX_PARTICIPANTS};

fn holders(count: u32, held: &DerivedHolding, at: &str) -> Vec<DerivedParticipant> {
    (0..count).map(|n| holder(&(100 + n).to_string(), held.clone(), 10, at)).collect()
}

fn headline(judged: &JudgedCase) -> String {
    saved(judged.verdict.headline.as_ref().unwrap())
}

fn counts(judged: &JudgedCase) -> Vec<(Role, u32)> {
    judged.participants.counted_ends.iter().map(|counted| (counted.role, counted.count)).collect()
}

/// So SQL Server's queue for query memory was full: 160 sessions with about 1.8 MB each, and nobody with more. An answer
/// that counted its own list said that 31 of them held 62 MB.
#[test]
fn the_answer_counts_everybody_who_held_a_part_and_lists_a_few() {
    let judged = case(holders(160, &amount(1_812), FIRST).into_iter().chain([waiter()])).judge(ANYBODY);
    assert!(judged.participants.is_valid());
    assert_eq!(judged.participants.entries.len(), MAX_PARTICIPANTS);
    assert_eq!(counts(&judged), [(Role::Holder, 160)]);
    let headline = headline(&judged);
    assert!(headline.contains(" and 157 more kept 1 request waiting"), "{headline}");
    assert!(headline.contains("Together they held 283 MB of 1.0 GB."), "{headline}");
}

/// The read listed five, and says that there were more than it could count.
#[test]
fn a_count_that_can_be_too_small_says_at_least() {
    let counted = |at_least| {
        let mut case = case(holders(5, &amount(1_812), FIRST).into_iter().chain([waiter()]));
        let together = Counter::new(160 * 1_812 * 1_024);
        let together = Some(HeldAmount::new(together, Some(Counter::new(1 << 30)), HeldUnit::Bytes));
        let when = DerivedWhen::look(FIRST);
        let everybody =
            DerivedEndCount { when, role: Role::Holder, count: 160, together, at_least, most_unlisted: None };
        case.participants.counted_ends = vec![everybody];
        headline(&case.judge(ANYBODY))
    };
    let exact = counted(false);
    assert!(exact.contains(" and 157 more kept") && exact.contains("Together they held 283 MB of 1.0 GB."), "{exact}");
    let least = counted(true);
    assert!(least.contains(" and at least 157 more kept"), "{least}");
    assert!(least.contains("Together they held at least 283 MB of 1.0 GB."), "{least}");
}

/// The one before it kept only 31 of them.
#[test]
fn an_answer_that_is_made_again_still_counts_everybody() {
    let first = case(holders(160, &amount(1_812), FIRST).into_iter().chain([waiter()])).judge(ANYBODY);
    let mut again = Case::default();
    again.merge(first.participants.clone()).unwrap();
    again.merge(case(holders(5, &amount(1_812), LATER)).participants).unwrap();
    let again = again.judge(ANYBODY);
    assert_eq!(again.participants.counted_ends, first.participants.counted_ends);
    assert_eq!(headline(&again), headline(&first), "nobody was seen waiting at the later look");
}

#[test]
fn a_whole_list_needs_no_number_beside_it() {
    let judged = case(holders(5, &amount(1_812), FIRST).into_iter().chain([waiter()])).judge(ANYBODY);
    assert_eq!(counts(&judged), []);
    assert!(headline(&judged).contains(" and 2 more kept"), "{}", headline(&judged));
}

/// What the others had together would look like the amount of all.
#[test]
fn nobody_says_what_they_had_together_if_one_of_them_was_not_measured() {
    let some = holders(39, &amount(1_812), FIRST).into_iter();
    let unknown = holder("7", DerivedHolding::NotMeasured, 1, FIRST);
    let judged = case(some.chain([unknown, waiter()])).judge(ANYBODY);
    assert_eq!(counts(&judged), [(Role::Holder, 40)]);
    assert_eq!(judged.participants.counted_ends[0].together, None);
    let headline = headline(&judged);
    assert!(headline.contains(" and 37 more kept") && !headline.contains("Together"), "{headline}");
}

#[test]
fn sessions_that_others_waited_for_are_counted_as_well() {
    let blockers = (0..60).map(|n| seen(&(100 + n).to_string(), Role::LastKnownBlocker, FIRST, None));
    let judged = case(blockers.chain([waiter()])).judge(ANYBODY);
    assert_eq!(counts(&judged), [(Role::LastKnownBlocker, 60)]);
    assert!(headline(&judged).contains(" and 57 more"), "{}", headline(&judged));
}

#[test]
fn only_whoever_shares_a_known_time_is_counted_together() {
    for (when, role, counts) in [
        (DerivedWhen::look(FIRST), Role::Holder, true),
        (DerivedWhen::look(FIRST), Role::HeadBlocker, true),
        (DerivedWhen::look(FIRST), Role::IntermediateBlocker, false),
        (DerivedWhen::Unknown, Role::Holder, false),
    ] {
        assert_eq!(can_be_counted(&when, role), counts, "{when:?} {role:?}");
    }
}

/// Three times more sessions had it a minute later. Nobody may read that number beside the first look.
#[test]
fn a_number_belongs_to_one_look_and_one_part() {
    let mut case = Case::default();
    let counted = [(FIRST, Role::Holder, 50), (LATER, Role::Holder, 150), (LATER, Role::LastKnownBlocker, 40)];
    let counted = counted.map(|(at, role, count)| DerivedEndCount {
        when: DerivedWhen::look(at),
        role,
        count,
        together: None,
        at_least: false,
        most_unlisted: None,
    });
    case.participants.counted_ends = counted.to_vec();
    for known in &counted {
        assert_eq!(case.end_count(known.role, &known.when), Some(known));
    }
    assert_eq!(case.end_count(Role::LastKnownBlocker, &DerivedWhen::look(FIRST)), None);
}
