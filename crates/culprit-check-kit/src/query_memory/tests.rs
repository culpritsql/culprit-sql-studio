use super::*;
use culprit_model::coverage::{UnlistedQueryMemory, UnlistedReservations};
use culprit_protocol::{ActivityWaitOwner, activity::MemoryQueue, derived_diagnosis::participants::DerivedActor};

const AT: &str = "2026-11-13T11:00:00Z";

fn queue(id: &str) -> NativeIdentity {
    NativeIdentity::new(id)
}

fn named(id: &str) -> MemoryQueue {
    MemoryQueue { identity: queue(id), is_concluded: false }
}

fn query(id: Option<&str>, bytes: u64) -> QueryMemory {
    QueryMemory { queue: id.map(named), reserved_bytes: Counter::new(bytes) }
}

fn had(bytes: u64) -> Reservation {
    Reservation::of(&queue("large"), &[query(Some("large"), bytes)], Some(Counter::new(1_000))).unwrap()
}

#[test]
fn only_memory_of_the_queue_in_which_the_other_one_waits_counts() {
    let of =
        |queries: &[QueryMemory]| Reservation::of(&queue("large"), queries, None).map(|had| had.held().amount.get());
    assert_eq!(of(&[query(Some("large"), 300), query(Some("large"), 20), query(Some("small"), 5)]), Some(320));
    assert_eq!(of(&[query(Some("small"), 300)]), None);
    assert_eq!(of(&[query(None, 300)]), None, "nobody knows whether they compete");
    assert_eq!(of(&[query(Some("large"), 0)]), None, "it waits itself");
}

#[test]
fn a_queue_that_the_server_does_not_name_is_known_only_if_there_is_just_one() {
    let named = [query(Some("large"), 0)];
    let (waits, has) = ([query(Some("large"), 0)], [query(Some("large"), 300)]);
    let (small_waits, small_has) = ([query(Some("small"), 0)], [query(Some("small"), 5)]);
    let large = queue("large");
    let unnamed = [query(None, 0)];
    assert_eq!(awaited_queue(&named, [&small_waits[..], &small_has[..]]), Some(&large));
    assert_eq!(awaited_queue(&unnamed, [&waits[..], &has[..]]), Some(&large));
    assert_eq!(
        awaited_queue(&[], [&waits[..], &has[..], &small_has[..]]),
        Some(&large),
        "nobody waits in the other one"
    );
    assert_eq!(awaited_queue(&[], [&waits[..], &has[..], &small_waits[..], &small_has[..]]), None);
    assert_eq!(awaited_queue(&[], [&has[..], &small_waits[..]]), None);
    assert_eq!(awaited_queue(&[], []), None);
}

#[test]
fn whoever_waits_for_its_client_holds_the_others_up_and_whoever_works_only_contributes() {
    assert_eq!(had(300).roles(), [Role::Contributor]);
    assert_eq!(had(300).waiting_for_client(true).roles(), [Role::Contributor, Role::Holder]);
}

#[test]
fn the_count_has_everybody_and_the_largest_of_those_who_are_not_listed() {
    let (idle, busy, small) = (had(300).waiting_for_client(true), had(200), had(30));
    let large = queue("large");
    let gap = |at_least| {
        let counted = UnlistedReservations::of(&large, [40, 50].map(Counter::new)).into_iter().collect();
        UnlistedQueryMemory { counted, at_least, others_are_hidden: false, unread_queues: None }.gap()
    };
    let (exact, least) = (gap(false), gap(true));
    let counts = |listed: &[&Reservation], left_out: &[&Reservation], gap: &Option<QueryMemoryGap>| {
        let having = Having {
            when: DerivedWhen::look(AT),
            awaited: &large,
            listed: listed.to_vec(),
            left_out: left_out.to_vec(),
            gap: gap.as_ref(),
        };
        let numbers = |count: DerivedEndCount| {
            let bytes = count.together.unwrap().amount.get();
            (count.role, count.count, bytes, count.at_least, count.most_unlisted.map(Counter::get))
        };
        having.counts().into_iter().map(numbers).collect::<Vec<_>>()
    };
    assert_eq!(counts(&[&idle, &busy], &[], &None), []);
    let only_holder_listed = counts(&[&idle, &busy], &[&small], &None);
    assert_eq!(only_holder_listed, [(Role::Contributor, 3, 530, false, Some(30))]);
    assert_eq!(counts(&[&idle, &busy], &[&small], &exact), [(Role::Contributor, 5, 620, false, Some(50))]);
    assert_eq!(
        counts(&[&idle], &[&idle, &idle], &exact),
        [(Role::Contributor, 5, 990, false, Some(300)), (Role::Holder, 3, 900, false, Some(300))]
    );
    let more = counts(&[&idle], &[], &least);
    assert_eq!(more, [(Role::Contributor, 3, 390, true, None)], "nobody knows the largest of all");
}

#[test]
fn memory_of_an_unknown_queue_can_be_the_awaited_one() {
    let queries = [Some("large"), Some("small"), None].map(|name| QueryMemory {
        queue: name.map(named),
        reserved_bytes: Counter::new(if name == Some("small") { 100 } else { 10 }),
    });
    assert_eq!(had_at_most(Some(&queue("large")), &queries).get(), 20);
    assert_eq!(had_at_most(None, &queries).get(), 120);
    assert_eq!(had_at_most(Some(&queue("other")), &queries[..2]).get(), 0);
}

/// The case has room for a few of them, and the count has to be about somebody whom it lists.
#[test]
fn a_count_stands_only_beside_somebody_who_is_listed() {
    let (large, busy) = (queue("large"), had(200));
    let counted = |listed: Vec<&Reservation>, mut taken: DerivedParticipants| {
        let when = DerivedWhen::look(AT);
        Having { when, awaited: &large, listed, left_out: vec![&busy], gap: None }.count_in(&mut taken);
        taken.counted_ends.len()
    };
    let mut one = DerivedParticipants::default();
    let actor = DerivedActor::WaitOwner(ActivityWaitOwner::Session { id: "58".into(), generation: None });
    let shown = DerivedParticipant::new(Some(actor), DerivedWhen::look(AT), busy.roles().iter().copied());
    one.entries.push(shown);
    assert_eq!(counted(vec![&busy], one), 1);
    assert_eq!(counted(vec![], DerivedParticipants::default()), 0);
}
