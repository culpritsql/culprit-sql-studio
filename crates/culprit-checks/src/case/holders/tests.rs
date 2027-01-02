use super::super::tests::{FIRST, LATER, affected, case, from_row, row, seen};
use super::*;
use crate::{blocking::made_up_engine::ANYBODY, case::JudgedCase};
use culprit_protocol::derived_diagnosis::participants::{DerivedSightingWait, HeldUnit, MAX_PARTICIPANTS};

const KIB: u64 = 1024;

pub(in crate::case) fn amount(kibibytes: u64) -> DerivedHolding {
    let bytes = |kibibytes: u64| Counter::new(kibibytes * KIB);
    DerivedHolding::Measured(HeldAmount::new(bytes(kibibytes), Some(bytes(1_069_704)), HeldUnit::Bytes))
}

/// The same amount, of which the server doesn't say itself that the others waited for it.
pub(in crate::case) fn likely(kibibytes: u64) -> DerivedHolding {
    DerivedHolding::Concluded(amount(kibibytes).measured().unwrap().clone())
}

fn waited(mut entry: DerivedParticipant, elapsed_ms: u64) -> DerivedParticipant {
    entry.sightings[0].wait =
        Some(DerivedSightingWait { wait_type: None, resources: vec![], elapsed_ms: Some(Counter::new(elapsed_ms)) });
    entry
}

/// It has memory, and it waits for its client.
pub(in crate::case) fn holder(session: &str, held: DerivedHolding, elapsed_ms: u64, at: &str) -> DerivedParticipant {
    waited(from_row(&row(session), Role::Holder, at, None), elapsed_ms).holding(held)
}

pub(in crate::case) fn waiter() -> DerivedParticipant {
    waited(affected("66"), 50_000)
}

fn listed(judged: &JudgedCase) -> Vec<&str> {
    judged.participants.entries.iter().map(DerivedParticipant::id).collect()
}

fn who_held(judged: &JudgedCase) -> Vec<&str> {
    let held = judged.participants.entries.iter().filter(|entry| entry.is(Role::Holder));
    held.map(DerivedParticipant::id).collect()
}

#[test]
fn what_the_server_named_itself_replaces_what_was_only_likely() {
    let more = |known: &DerivedHolding, later: &DerivedHolding| more_of(Some(known.clone()), Some(later.clone()));
    assert_eq!(more(&likely(9), &amount(5)), Some(amount(5)));
    assert_eq!(more(&amount(5), &likely(9)), Some(amount(5)));
    assert_eq!(more(&likely(5), &likely(9)), Some(likely(9)));
    assert_eq!(more(&amount(5), &amount(9)), Some(amount(9)));
    assert_eq!(more(&DerivedHolding::NotMeasured, &likely(5)), Some(likely(5)));
    assert_eq!(more_of(None, Some(likely(5))), Some(likely(5)));
}

/// Two requests with 319,424 KB each beside many with 3 MB, in the order of how long each had waited for its client.
fn both_queues_full(small: usize, places: [usize; 2]) -> Vec<DerivedParticipant> {
    let mut large = places.iter().zip(["58", "59"]);
    let mut next = large.next();
    let holders = (1..=small + 2).map(|place| {
        let waited_ms = 5_000 - 10 * place as u64;
        match next {
            Some((at, session)) if *at == place => {
                next = large.next();
                holder(session, amount(319_424), waited_ms, FIRST)
            }
            _ => holder(&(1_000 + place).to_string(), amount(3_184), waited_ms, FIRST),
        }
    });
    holders.chain([waiter()]).collect()
}

/// So SQL Server showed it three times within a minute and a half, with both of its queues for query memory full. By the
/// wait alone, one of the two large holders was never listed, and at the second read neither was.
#[test]
fn the_largest_holders_come_first_however_long_the_small_ones_wait() {
    for (small, places) in [(135, [20, 52]), (126, [43, 82]), (126, [1, 37])] {
        let judged = case(both_queues_full(small, places)).judge(ANYBODY);
        assert!(judged.participants.is_valid());
        assert_eq!(listed(&judged).len(), MAX_PARTICIPANTS);
        assert_eq!(listed(&judged)[..3], ["66", "58", "59"], "{places:?}");
        assert_eq!(who_held(&judged), ["58", "59"], "nobody with 3 MB is blamed");
        let headline = judged.verdict.headline.as_ref().unwrap().render();
        assert!(headline.contains("58") && headline.contains("59") && !headline.contains("more"), "{headline}");
        assert!(headline.contains("Together they held 624 MB of 1.0 GB."), "{headline}");
        let line = judged.participants.small_holders.as_ref().unwrap();
        assert_eq!((line.holders as usize, line.most_each), (small, Counter::new(3_184 * KIB)));
        assert_eq!(line.together.amount, Counter::new(small as u64 * 3_184 * KIB));
        let reasons: Vec<_> = judged.verdict.confidence.reasons.iter().map(|reason| reason.to_string()).collect();
        assert!(reasons[1].contains(&format!("{small} other requests held 3.1 MB each at most")), "{reasons:?}");
    }
}

/// However many have the same amount, the one who waited stays in the case that is about it.
#[test]
fn of_holders_with_equal_amounts_none_stands_out() {
    let holders = (0..40_u64).map(|n| holder(&(100 + n).to_string(), amount(3_184), 1_000 + n, FIRST));
    let judged = case(holders.chain([waiter()])).judge(ANYBODY);
    assert_eq!(judged.participants.small_holders, None);
    assert_eq!(listed(&judged)[..3], ["66", "139", "138"], "who waited longer comes first");
    assert_eq!(who_held(&judged).len(), MAX_PARTICIPANTS - 1);
}

#[test]
fn without_a_measurement_the_order_and_the_parts_stay_as_they_were() {
    let holders = |held: Option<DerivedHolding>| {
        let holders = (0..40_u64).map(|n| {
            let plain = waited(seen(&(100 + n).to_string(), Role::Holder, FIRST, None), 1_000 + n);
            held.clone().map_or(plain.clone(), |held| plain.holding(held))
        });
        case(holders.chain([waiter()])).judge(ANYBODY)
    };
    let (unsaid, not_measured) = (holders(None), holders(Some(DerivedHolding::NotMeasured)));
    assert_eq!(listed(&not_measured), listed(&unsaid));
    assert_eq!(who_held(&not_measured), who_held(&unsaid));
    assert_eq!(not_measured.verdict, unsaid.verdict);
    assert_eq!(not_measured.participants.small_holders, None);
}

#[test]
fn a_tenth_of_the_largest_amount_still_stands_out() {
    let judged = |other| {
        let entries = [holder("58", amount(1_000), 10, FIRST), holder("59", amount(other), 10, FIRST), waiter()];
        case(entries).judge(ANYBODY)
    };
    assert_eq!(who_held(&judged(100)), ["58", "59"]);
    assert_eq!(judged(100).participants.small_holders, None);
    assert_eq!(who_held(&judged(99)), ["58"]);
    assert_eq!(judged(99).participants.small_holders.unwrap().holders, 1);
}

/// If the many have more than the few, whoever ends one of the few gets next to nothing back.
#[test]
fn a_few_stand_out_only_if_they_have_more_than_all_the_small_ones() {
    let judged = |small: u64| {
        let small = (0..small).map(|n| holder(&(100 + n).to_string(), amount(50), 10, FIRST));
        case(small.chain([holder("58", amount(1_000), 10, FIRST), waiter()])).judge(ANYBODY)
    };
    assert_eq!(who_held(&judged(19)), ["58"]);
    assert_eq!(who_held(&judged(20)).len(), 21);
    assert_eq!(judged(20).participants.small_holders, None);
}

#[test]
fn each_look_is_judged_for_itself_and_the_line_is_about_the_latest() {
    let look = |at, [one, other]: [u64; 2]| {
        [holder("58", amount(one), 10, at), holder("59", amount(other), 10, at), holder("60", amount(1), 10, at)]
    };
    let entries = look(FIRST, [1_000, 5]).into_iter().chain(look(LATER, [5, 1_000]));
    let judged = case(entries.chain([waiter()])).judge(ANYBODY);
    let part = |session: &str| {
        let entry = judged.participants.get(session).unwrap();
        entry.roles.iter().map(|then| then.roles.first().copied().unwrap()).collect::<Vec<_>>()
    };
    assert_eq!(part("58"), [Role::Holder, Role::Context]);
    assert_eq!(part("59"), [Role::Context, Role::Holder]);
    let line = judged.participants.small_holders.unwrap();
    assert_eq!((line.observed_at.as_str(), line.holders), (LATER, 2));
}

/// An answer that is made again starts from what the one before it kept, and most of the small ones are gone there.
#[test]
fn an_answer_that_is_made_again_still_counts_all_small_holders() {
    let first = case(both_queues_full(135, [20, 52])).judge(ANYBODY);
    let mut again = Case::default();
    again.merge(first.participants.clone()).unwrap();
    let again = again.judge(ANYBODY);
    assert_eq!(again.participants.small_holders, first.participants.small_holders);
    assert_eq!(who_held(&again), ["58", "59"]);
}

#[test]
fn of_two_readings_of_one_moment_the_larger_amount_stays() {
    let (some, more, unknown) = (Some(amount(1)), Some(amount(2)), Some(DerivedHolding::NotMeasured));
    for (known, later, stays) in [
        (&some, &more, &more),
        (&more, &some, &more),
        (&unknown, &some, &some),
        (&some, &unknown, &some),
        (&None, &unknown, &unknown),
        (&unknown, &None, &unknown),
    ] {
        assert_eq!(more_of(known.clone(), later.clone()), *stays, "{known:?} and {later:?}");
    }
}

/// The line of the small ones names three. Of the 160 whom the server counted, 157 are left for the headline.
#[test]
fn whoever_is_told_with_the_small_ones_is_taken_out_of_the_number_of_that_part_only() {
    let held = [("58", 319_424), ("59", 319_424), ("60", 3_000), ("61", 3_000), ("62", 3_000)];
    let mut found = case(held.map(|(session, kibibytes)| holder(session, amount(kibibytes), 10, FIRST)));
    let counted = |role, count| DerivedEndCount {
        when: DerivedWhen::look(FIRST),
        role,
        count,
        together: None,
        at_least: false,
        most_unlisted: None,
    };
    found.participants.counted_ends = vec![counted(Role::Holder, 160), counted(Role::LastKnownBlocker, 50)];
    found.set_small_holders_apart();
    assert_eq!(found.participants.small_holders.as_ref().unwrap().holders, 3);
    assert_eq!(found.participants.counted_ends, [counted(Role::Holder, 157), counted(Role::LastKnownBlocker, 50)]);
}
