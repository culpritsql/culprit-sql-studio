use super::super::retained;
use super::*;
use crate::blocking::made_up_engine::event_receipt;
use culprit_check_kit::test_support::profile::{PROFILE, engine};
use culprit_model::deadlock::classify_in;
use culprit_protocol::derived_diagnosis::{explanation::IncidentExplanation, participants::MAX_PARTICIPANTS};

/// Two sessions of the reports lock rows of this table in opposite order. The server rolls back the first one.
fn pair(session: usize, table: &str) -> Deadlock {
    let process = |session: usize, victim: bool| DeadlockProcess {
        id: format!("process{session}"),
        session: Some(session.to_string()),
        victim,
        statement: Some(format!("UPDATE {table} SET state = 1")),
        application: Some("billing".into()),
        ..Default::default()
    };
    let lock = |holder: usize, waiter: usize| DeadlockResource {
        id: format!("lock{holder}"),
        kind: "keylock".into(),
        object: Some(table.into()),
        holders: vec![LockHolder { process: format!("process{holder}"), mode: Some("X".into()) }],
        waiters: vec![LockHolder { process: format!("process{waiter}"), mode: Some("X".into()) }],
        ..Default::default()
    };
    let processes = vec![process(session, true), process(session + 1, false)];
    let at = Some("2026-10-11T11:00:00Z".into());
    let locks = vec![lock(session + 1, session), lock(session, session + 1)];
    let mut deadlock = Deadlock::new("fixture", at, processes, locks);
    classify_in(&PROFILE, &mut deadlock);
    deadlock
}

fn incident(deadlocks: Vec<Deadlock>) -> IncidentExplanation {
    let said = retained(deadlocks, engine(), &event_receipt()).unwrap();
    assert!(said.participants.is_valid());
    said
}

fn claims(incident: &IncidentExplanation) -> Vec<String> {
    incident.claims.iter().map(|(_, said)| said.render()).collect()
}

#[test]
fn a_report_with_several_deadlocks_counts_them_and_says_who_was_rolled_back_against_whom() {
    let mut deadlocks = vec![pair(50, "shop.items")];
    deadlocks.extend((0..9).map(|nth| pair(100 + 2 * nth, "shop.orders")));
    let said = incident(deadlocks);
    assert_eq!(said.victim_summary.as_ref().unwrap().render(), "10 separate deadlocks at the same moment.");
    let [orders, items] = &claims(&said)[..] else { panic!("two kinds: {:?}", claims(&said)) };
    let largest = "9 of them have the same statements and locks. Who was rolled back against whom: \
        session 100 (billing) against session 101 (billing); session 102 (billing) against session 103 (billing); \
        session 104 (billing) against session 105 (billing); and 6 more. For example: ";
    assert!(orders.starts_with(largest), "{orders}");
    let alone = "One of them. Who was rolled back against whom: session 50 (billing) against session 51 (billing). ";
    assert!(items.starts_with(alone), "{items}");
    // Each kind has a story of its own, and the first one of a kind tells it.
    assert!(orders.contains("shop.orders") && !orders.contains("shop.items"), "{orders}");
    assert!(items.contains("shop.items") && !items.contains("shop.orders"), "{items}");
}

#[test]
fn a_report_with_one_deadlock_says_what_it_always_said() {
    let one = pair(100, "shop.orders");
    let said = incident(vec![one.clone()]);
    assert_eq!(said.victim_summary, one.messages.headline);
    assert_eq!(claims(&said), [one.explanation]);
}

#[test]
fn a_report_with_many_kinds_names_the_largest_ones_and_counts_the_rest() {
    let tables = ["a", "b", "c", "d", "e", "f", "g"];
    let deadlocks = tables.iter().enumerate().flat_map(|(nth, table)| {
        (0..=nth).map(move |more| pair(1000 * (nth + 1) + 2 * more, &format!("shop.{table}")))
    });
    let said = claims(&incident(deadlocks.collect()));
    assert_eq!(said.len(), MOST_NAMED_KINDS + 1);
    for (claim, count) in said.iter().zip([7, 6, 5, 4, 3]) {
        assert!(claim.starts_with(&format!("{count} of them have the same")), "{claim}");
    }
    assert_eq!(said[MOST_NAMED_KINDS], "3 more of them have other statements or locks.");
}

/// A storm has more sessions than an incident has room for.
#[test]
fn the_list_of_who_took_part_has_one_deadlock_of_each_kind_and_says_how_many_are_missing() {
    let mut deadlocks: Vec<_> = (0..80).map(|nth| pair(100 + 2 * nth, "shop.orders")).collect();
    deadlocks.push(pair(50, "shop.items"));
    let participants = incident(deadlocks).participants;
    let listed: Vec<_> = participants.entries.iter().map(|entry| entry.id()).collect();
    assert_eq!(listed[..4], ["100", "101", "50", "51"]);
    assert!(listed.len() <= MAX_PARTICIPANTS);
    assert_eq!(participants.omitted_entries as usize, 2 * 81 - listed.len());
}

/// The order in which the server writes them says nothing.
#[test]
fn two_deadlocks_are_alike_if_only_their_sessions_differ() {
    let turned = |mut deadlock: Deadlock| {
        deadlock.processes.reverse();
        deadlock.resources.reverse();
        deadlock
    };
    let one = pair(100, "shop.orders");
    let kinds = |other: Deadlock| Kinds::of(&[one.clone(), other]).0.len();
    assert_eq!(kinds(pair(102, "shop.orders")), 1);
    assert_eq!(kinds(turned(pair(102, "shop.orders"))), 1);
    assert_eq!(kinds(pair(102, "shop.items")), 2);
    let mut another_statement = pair(102, "shop.orders");
    another_statement.processes[1].statement = Some("DELETE FROM shop.orders".into());
    assert_eq!(kinds(another_statement), 2);
    let mut another_lock = pair(102, "shop.orders");
    another_lock.resources[0].waiters[0].mode = Some("U".into());
    assert_eq!(kinds(another_lock), 2);
}
