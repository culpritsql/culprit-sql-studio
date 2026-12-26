use crate::blocking::{
    ListedSessions, Waits, has_most_of,
    made_up_engine::{
        Point, idle_session, index, request, session_owner, waited_for, waits_for_memory, waits_on, with_memory,
        with_memory_in,
    },
};
use culprit_protocol::{ActivityWaitClass, blocking::Contended};

fn behind(id: &str, owner: &str) -> Point {
    let mut row = request(id);
    waits_on(&mut row, vec![session_owner(&request::<std::convert::Infallible>(owner))]);
    row
}

#[test]
fn only_the_end_of_its_own_chain_is_named_by_a_lock_case() {
    let rows = [behind("60", "61"), behind("61", "51"), request("51"), behind("70", "52"), request("52")];
    let index = index(&rows);
    let waits = Waits::for_locks(&index, true);
    assert!(waits.end_with(&rows[0], &rows[2]) && waits.end_with(&rows[1], &rows[2]));
    assert!(!waits.end_with(&rows[0], &rows[1]), "it waits for a lock itself");
    assert!(!waits.end_with(&rows[0], &rows[4]) && !waits.end_with(&rows[3], &rows[2]), "that is another case");
    assert!(!waits.end_with(&rows[2], &rows[2]), "nobody waits in a case that the request shows itself");
}

#[test]
fn a_session_whose_waiters_are_only_counted_shows_its_case_itself() {
    let rows: [Point; 2] = [waited_for(request("51"), 3, 2_000), waited_for(idle_session("52"), 0, 0)];
    let index = index(&rows);
    let waits =
        Waits::for_locks(&index, true).with_counts(&index, ListedSessions { every_holder: true, of_one_node: true });
    assert!(waits.end_with(&rows[0], &rows[0]));
    assert!(!waits.end_with(&rows[1], &rows[1]));
}

#[test]
fn a_case_about_memory_names_only_those_who_have_the_most() {
    let mut rows: Vec<Point> = (0..9).map(|id| with_memory(request(&(50 + id).to_string()), 900 - id)).collect();
    rows.push(request("70"));
    rows.push(waits_for_memory("71"));
    rows.push(with_memory_in(request("72"), Some("small"), 9_000));
    let index = index(&rows);
    let named = |class| {
        let has_most = |row: &&Point| has_most_of(&index, &Contended::Shortage(class), row);
        rows.iter().filter(has_most).map(|row| row.key.session.id.as_str()).collect::<Vec<_>>()
    };
    // The one who waits says for which memory, so whoever has more of another one isn't meant.
    assert_eq!(named(ActivityWaitClass::ExecutionGrant), ["50", "51", "52", "53", "54", "55", "56", "57"]);
    assert!(named(ActivityWaitClass::LogRateGovernance).is_empty(), "nobody has a log rate by having memory");
}
