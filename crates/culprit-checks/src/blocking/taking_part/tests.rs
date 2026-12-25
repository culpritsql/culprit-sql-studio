use super::*;
use crate::blocking::made_up_engine::{
    Point, idle_session, in_transaction, index, receipt, request, session_owner, waits_on,
};
use culprit_model::{NativeIdentity, plan::DefinitionPayload, wait_resources::WaitResourceKind};
use culprit_protocol::{UnknownWaitOwner, derived_diagnosis::participants::DerivedParticipantStatement};

const AT: &str = "2026-11-13T11:00:00.1Z";

fn read(rows: &[Point], complete: bool, key: &ActivityKey, page: Option<&ObservedWaitResource>) -> DerivedParticipants {
    let index = index(rows);
    let receipts: Vec<_> = rows.iter().map(receipt).collect();
    let receipts = rows.iter().zip(&receipts).map(|(row, receipt)| (row.key.clone(), receipt)).collect();
    let seen = SeenAt { index: &index, receipts: &receipts, at: AT, sees_every_session: complete };
    let taken = taking_part(&seen, key, page).unwrap();
    assert!(taken.is_valid());
    taken
}

fn behind(id: &str, owner: ActivityWaitOwner, waited_ms: u64) -> Point {
    let mut row = request(id);
    waits_on(&mut row, vec![owner]);
    row.wait.as_mut().unwrap().elapsed_ms = Some(Counter::new(waited_ms));
    row
}

fn session(id: &str) -> ActivityWaitOwner {
    session_owner(&request::<std::convert::Infallible>(id))
}

/// The server names the session by its number only.
fn invisible(id: &str) -> ActivityWaitOwner {
    ActivityWaitOwner::Session { id: id.into(), generation: None }
}

fn page(id: &str) -> ObservedWaitResource {
    ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new(id) }
}

fn on_page(mut row: Point, id: &str, latch: &str) -> Point {
    row.waiting_on_lock = Some(false);
    let wait = row.wait.as_mut().unwrap();
    (wait.identified_resources, wait.native_type) = (vec![page(id)], Some(latch.into()));
    row
}

fn roles<'t>(taken: &'t DerivedParticipants, role: Role) -> Vec<&'t str> {
    taken.entries.iter().filter(|one| one.is(role)).map(DerivedParticipant::id).collect()
}

fn edges(taken: &DerivedParticipants) -> Vec<(&str, Option<&str>)> {
    taken.edges.iter().map(|edge| (edge.waiter.as_str(), edge.blocker_id())).collect()
}

/// Three updates wait in a row, and the session at the end ran nothing any more.
fn chain() -> Vec<Point> {
    vec![
        behind("60", session("61"), 900),
        behind("61", session("62"), 1_500),
        behind("62", session("51"), 2_000),
        in_transaction(idle_session("51"), "9001"),
    ]
}

#[test]
fn a_chain_names_everybody_with_what_each_of_them_did() {
    let rows = chain();
    let taken = read(&rows, true, &rows[0].key, None);
    assert_eq!(taken.entries.len(), 4);
    assert_eq!(roles(&taken, Role::Affected), ["60", "62", "61"], "the one the case is about comes first");
    assert_eq!(roles(&taken, Role::HeadBlocker), ["51"]);
    assert_eq!(roles(&taken, Role::IntermediateBlocker), ["62", "61"]);
    assert_eq!(edges(&taken), [("60", Some("61")), ("61", Some("62")), ("62", Some("51"))]);
    let head = taken.get("51").unwrap();
    assert_eq!((head.sightings[0].waited, head.unseen), (Some(false), None));
    assert_eq!(head.sightings[0].transaction.as_ref().unwrap().id.as_deref(), Some("9001"));
    assert!(head.statements.is_empty(), "nothing is known of what it ran");
    let middle = &taken.get("62").unwrap().statements;
    assert!(matches!(middle.as_slice(), [DerivedParticipantStatement::Suffered { .. }]), "what it runs waits");
    assert_eq!((taken.omitted_entries, taken.omitted_edges), (0, 0));
}

#[test]
fn a_running_head_shows_its_statement_as_what_it_ran_then_and_not_as_the_cause() {
    let rows = [behind("60", session("51"), 900), request("51")];
    let taken = read(&rows, true, &rows[0].key, None);
    let head = taken.get("51").unwrap();
    assert!(matches!(head.statements.as_slice(), [DerivedParticipantStatement::Current { .. }]));
}

#[test]
fn a_read_that_left_somebody_out_knows_no_head() {
    let rows = chain();
    let taken = read(&rows, false, &rows[0].key, None);
    assert_eq!(roles(&taken, Role::LastKnownBlocker), ["51"]);
    assert_eq!(taken.get("51").unwrap().sightings[0].waited, None);
    assert!(roles(&taken, Role::HeadBlocker).is_empty());
}

/// Nobody moves up to the head of the chain because the real one is missing.
#[test]
fn eighteen_sessions_behind_one_that_no_login_sees_keep_it_as_the_blocker() {
    let waits = |id: u32| {
        let latch = if id < 63 { "PAGE_SHARED" } else { "PAGE_EXCLUSIVE" };
        on_page(behind(&id.to_string(), invisible("1200"), u64::from(id)), "2:1:128", latch)
    };
    let rows: Vec<_> = (60..78).map(waits).collect();
    let taken = read(&rows, true, &rows[4].key, Some(&page("2:1:128")));
    assert_eq!((taken.entries.len(), roles(&taken, Role::Affected).len(), taken.edges.len()), (19, 18, 18));
    assert_eq!(taken.entries[0].id(), "64");
    assert!(roles(&taken, Role::HeadBlocker).is_empty() && roles(&taken, Role::IntermediateBlocker).is_empty());
    let [blocker] = roles(&taken, Role::LastKnownBlocker)[..] else { panic!("one blocker") };
    let blocker = taken.get(blocker).unwrap();
    assert_eq!((blocker.id(), blocker.unseen), ("1200", Some(DerivedUnseen::NotVisible)));
    assert!(blocker.sightings.is_empty() && blocker.statements.is_empty());
    let [shared] = taken.shared_waits.as_slice() else { panic!("one page") };
    assert_eq!((shared.resource.native.id.as_str(), shared.longest_ms), ("2:1:128", Some(Counter::new(77))));
    let counted: Vec<_> = shared.by_type.iter().map(|one| (one.wait_type.as_str(), one.waiters)).collect();
    assert_eq!(counted, [("PAGE_EXCLUSIVE", 15), ("PAGE_SHARED", 3)]);
}

#[test]
fn a_blocker_without_a_row_says_whether_the_read_found_its_session() {
    let unseen = |owner: ActivityWaitOwner| {
        let rows = [behind("60", owner, 900)];
        read(&rows, true, &rows[0].key, None).get("51").unwrap().unseen
    };
    assert_eq!(unseen(invisible("51")), Some(DerivedUnseen::NotVisible));
    assert_eq!(unseen(session("51")), Some(DerivedUnseen::NotListed));
    let rows = [behind("60", session("51"), 900), request("51")];
    assert_eq!(read(&rows, true, &rows[0].key, None).get("51").unwrap().unseen, None);
}

/// Others wait for the page too, and no wait connects them.
#[test]
fn everybody_who_waits_for_the_page_takes_part_and_nobody_else() {
    let waits = |id: &str, on: &str| {
        let mut row = on_page(behind(id, session("51"), 10), on, "PAGE_SHARED");
        row.wait.as_mut().unwrap().owners.clear();
        row
    };
    let rows = [waits("60", "2:1:128"), waits("61", "2:1:128"), waits("62", "2:1:900"), request("70")];
    let taken = read(&rows, true, &rows[0].key, Some(&page("2:1:128")));
    assert_eq!(roles(&taken, Role::Affected), ["60", "61"]);
    assert_eq!((taken.entries.len(), taken.edges.len(), taken.shared_waits.len()), (2, 0, 1));
}

#[test]
fn a_request_that_waits_for_nobody_takes_part_alone() {
    let rows = [request("60"), request("61")];
    let taken = read(&rows, true, &rows[0].key, None);
    assert_eq!(roles(&taken, Role::Affected), ["60"]);
    assert_eq!(taken.entries.len(), 1);
}

#[test]
fn a_server_that_does_not_know_the_blocker_leaves_the_end_of_the_wait_open() {
    let owner = ActivityWaitOwner::Unknown { native_id: "-5".into(), reason: UnknownWaitOwner::Other };
    let rows = [behind("60", owner, 900)];
    let taken = read(&rows, true, &rows[0].key, None);
    assert_eq!(taken.entries.len(), 1);
    assert_eq!(edges(&taken), [("60", None)]);
}

/// Which of its two requests the others wait for isn't known, so neither statement stands next to the blocker.
#[test]
fn a_blocker_that_runs_two_requests_lends_the_statement_of_neither() {
    let mut second = request("51");
    second.key.request.as_mut().unwrap().generation = "request-51-b".into();
    second.key.request.as_mut().unwrap().id = "2".into();
    let rows = [behind("60", session("51"), 900), request("51"), second];
    let taken = read(&rows, true, &rows[0].key, None);
    let blocker = taken.get("51").unwrap();
    assert!(blocker.is(Role::HeadBlocker) && blocker.statements.is_empty() && blocker.unseen.is_none());
}

#[test]
fn a_hundred_waiters_leave_room_for_the_head_and_are_counted() {
    let mut rows: Vec<_> = (100..200).map(|id| behind(&id.to_string(), session("51"), id)).collect();
    rows.push(in_transaction(idle_session("51"), "9001"));
    let taken = read(&rows, true, &rows[0].key, None);
    assert_eq!(taken.entries.len() + taken.omitted_entries as usize, 101);
    assert_eq!(taken.edges.len() + taken.omitted_edges as usize, 100);
    assert_eq!((taken.entries[0].id(), taken.entries[1].id(), taken.entries[2].id()), ("100", "51", "199"));
    assert_eq!(taken.edges.len(), taken.entries.len() - 1, "every listed waiter keeps its edge");
}

#[test]
fn long_statements_take_the_place_of_other_waiters_and_never_that_of_the_head() {
    let long = |id: u32| {
        let mut row = behind(&id.to_string(), session("51"), 900);
        row.statement = DefinitionPayload::from_redacted_text("SELECT 1 ".repeat(900));
        row
    };
    let rows: Vec<_> = (60..90).map(long).chain([request("51")]).collect();
    let taken = read(&rows, true, &rows[0].key, None);
    assert_eq!(roles(&taken, Role::HeadBlocker), ["51"]);
    assert!(taken.omitted_entries > 0);
    assert_eq!(taken.entries.len() + taken.omitted_entries as usize, 31);
}

#[test]
fn a_transaction_that_began_before_its_request_says_so() {
    let began = |age: Option<u64>| {
        let mut head = in_transaction(request("51"), "9001");
        head.transaction_age_ms = age.map(Counter::new);
        let rows = [behind("60", session("51"), 900), head];
        let taken = read(&rows, true, &rows[0].key, None);
        taken.get("51").unwrap().sightings[0].transaction.as_ref().unwrap().began
    };
    assert_eq!(began(Some(9_000)), Some(DerivedTransactionStart::BeforeRequest));
    assert_eq!(began(Some(1_000)), Some(DerivedTransactionStart::DuringRequest));
    assert_eq!((began(Some(4_000)), began(None)), (None, None));
}

/// The poll of an engine that names no blocker, and the later question that does.
#[test]
fn a_later_read_counts_only_if_the_first_one_named_no_blocker() {
    let waits = |owners: Vec<ActivityWaitOwner>| {
        let mut row = request("60");
        waits_on(&mut row, owners);
        let rows = [row, request("51")];
        read(&rows, true, &rows[0].key, None)
    };
    let (nameless, named) = (waits(vec![]), waits(vec![session("51")]));
    let chosen = |first: &DerivedParticipants, later: &DerivedParticipants| {
        first_that_names_a_blocker(first.clone(), later.clone()).edges.len()
    };
    assert_eq!((chosen(&nameless, &named), chosen(&named, &nameless), chosen(&nameless, &nameless)), (1, 1, 0));
    assert_eq!(first_that_names_a_blocker(DerivedParticipants::default(), nameless.clone()), nameless);
}
