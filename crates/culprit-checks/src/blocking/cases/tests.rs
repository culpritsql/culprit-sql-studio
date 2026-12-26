use super::*;
use crate::blocking::made_up_engine::{
    Point, idle_session, in_transaction, index, request, session_owner, waited_for, waits_on,
};
use crate::blocking::{ListedSessions, stopped_waiting};
use culprit_model::{ActivityScopeBasis, Counter, MaintenanceKind, StatementMaintenance};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityWaitOwner, TransactionWaitOwner, UnknownWaitOwner, collector_fleet::ActivityPolicy,
};

fn session(id: &str) -> ActivityWaitOwner {
    session_owner(&request::<std::convert::Infallible>(id))
}

fn waiter(id: &str, owner: Option<ActivityWaitOwner>, waited_ms: u64) -> Point {
    let mut row = request(id);
    waits_on(&mut row, owner.into_iter().collect());
    row.elapsed_ms = Some(Counter::new(waited_ms + 20));
    row.wait.as_mut().unwrap().elapsed_ms = Some(Counter::new(waited_ms));
    row
}

fn behind(id: &str, owner: &str) -> Point {
    waiter(id, Some(session(owner)), 1_000)
}

fn idle(id: &str, transaction: &str) -> Point {
    in_transaction(idle_session(id), transaction)
}

fn unnamed() -> Option<ActivityWaitOwner> {
    Some(ActivityWaitOwner::Unknown { native_id: "-5".into(), reason: UnknownWaitOwner::Other })
}

/// What stays of a case between two reads.
#[derive(Clone, Debug, PartialEq)]
struct Case {
    id: usize,
    request: ActivityKey,
    head: Option<WaitHead>,
    shown_by: ActivityKey,
}

impl Case {
    /// The number, who opened it, the transaction of its head, and who showed it last.
    fn told(&self) -> (usize, &str, Option<&str>, &str) {
        let transaction = self.head.as_ref().and_then(|head| head.transaction.as_deref());
        (self.id, &self.request.session.id, transaction, &self.shown_by.session.id)
    }
}

/// The time between two reads.
const A_MINUTE_MS: u64 = 60_000;

fn open(case: &Case) -> OpenCase<'_, &Case> {
    OpenCase {
        id: case,
        request: &case.request,
        head: case.head.as_ref(),
        last_shown_by: Some(&case.shown_by),
        last_shown_ms_ago: A_MINUTE_MS,
    }
}

/// Continues the cases of the last read, and gives new ones the next number.
fn read(rows: &[Point], before: &[Case]) -> Vec<Case> {
    let index = index(rows);
    let cases = Waits::for_locks(&index, true).cases(before.iter().map(open));
    let mut last = before.iter().map(|case| case.id).max().unwrap_or(0);
    let mut kept = Vec::new();
    for case in cases {
        let shown_by = case.shown_by.key.clone();
        kept.push(match case.continues {
            Some(before) => Case { shown_by, ..before.clone() },
            None => {
                last += 1;
                Case { id: last, request: shown_by.clone(), head: case.head, shown_by }
            }
        });
    }
    kept
}

fn only(cases: &[Case]) -> &Case {
    let [case] = cases else { panic!("one case, not {}", cases.len()) };
    case
}

#[test]
fn eighteen_sessions_behind_one_are_one_case_that_names_whom_they_wait_for() {
    let mut rows: Vec<_> = (60..77).map(|id| behind(&id.to_string(), "51")).collect();
    rows.extend([waiter("80", Some(session("60")), 5_000), idle("51", "9001")]);
    let cases = read(&rows, &[]);
    assert_eq!(only(&cases).told(), (1, "80", Some("9001"), "80"), "the one that waited longest shows it");
    assert_eq!(cases[0].head.as_ref().unwrap().owner, session("51"));
}

#[test]
fn a_case_goes_on_with_the_same_head_whoever_waits_then() {
    let first = read(&[behind("60", "51"), behind("61", "51"), idle("51", "9001")], &[]);
    let next = read(&[behind("70", "51"), idle("51", "9001")], &first);
    assert_eq!(only(&next).told(), (1, "60", Some("9001"), "70"));
    // The head has to wait itself now, and somebody still waits behind it.
    let queued = in_transaction(behind("51", "40"), "9001");
    let grown = read(&[behind("60", "51"), queued, idle("40", "9003")], &next);
    assert_eq!(only(&grown).id, 1);
}

#[test]
fn a_new_transaction_of_the_same_session_is_a_new_case() {
    let first = read(&[behind("60", "51"), idle("51", "9001")], &[]);
    let next = read(&[behind("60", "51"), idle("51", "9002")], &first);
    assert_eq!(only(&next).told(), (2, "60", Some("9002"), "60"));
}

#[test]
fn a_case_ends_only_when_a_complete_read_shows_that_nobody_waits_behind_its_head() {
    let first = read(&[behind("60", "51"), idle("51", "9001")], &[]);
    let case = open(only(&first));
    let ended = |rows: &[Point], complete: bool| Waits::for_locks(&index(rows), complete).exclude(&case);
    assert!(ended(&[idle("51", "9001")], true), "the head can stay as long as nobody waits for it");
    assert!(ended(&[], true) && !ended(&[], false));
    assert!(ended(&[behind("61", "40"), idle("40", "9003")], true), "they wait for somebody else");
    assert!(!ended(&[behind("61", "40")], true), "40 may wait for 51, because the read didn't see it");
    assert!(!ended(&[waiter("61", unnamed(), 10)], true));
    let mut hidden = request("70");
    hidden.blocking_status = ActivityBlockingStatus::Unknown;
    assert!(!ended(&[hidden], true), "the read doesn't know whether this one waits");
}

#[test]
fn a_read_that_misses_the_head_carries_the_case_on_with_the_waiter_it_saw_last() {
    let first = read(&[behind("60", "51"), idle("51", "9001")], &[]);
    assert_eq!(only(&read(&[waiter("60", unnamed(), 2_000)], &first)).id, 1);
    let other = read(&[waiter("61", unnamed(), 2_000)], &first);
    assert_eq!(only(&other).id, 2, "nothing connects another waiter with the head");
}

#[test]
fn a_case_without_a_known_head_ends_with_its_request() {
    let first = read(&[waiter("60", unnamed(), 1_000)], &[]);
    assert_eq!(only(&first).told(), (1, "60", None, "60"));
    let rows = [behind("60", "51"), waiter("61", Some(session("51")), 9_000), idle("51", "9001")];
    let next = read(&rows, &first);
    assert_eq!(only(&next).told(), (1, "60", None, "60"), "the waiter carries it, also once the head is known");
    let gone = read(&[behind("61", "51"), idle("51", "9001")], &next);
    assert_eq!(only(&gone).told(), (2, "61", Some("9001"), "61"));
}

/// The server says the number of a session out of sight, and nothing else about it.
fn out_of_sight(number: &str) -> Option<ActivityWaitOwner> {
    Some(ActivityWaitOwner::Session { id: number.into(), generation: None })
}

#[test]
fn a_case_behind_a_session_out_of_sight_goes_on_with_whoever_waited_before() {
    let first = read(&[waiter("60", out_of_sight("77"), 1_000), waiter("61", out_of_sight("77"), 900)], &[]);
    let case = only(&first);
    assert_eq!((case.told(), case.head.as_ref().unwrap().number()), ((1, "60", None, "60"), Some("77")));
    assert!(case.head.as_ref().unwrap().is_valid());
    let rows = [waiter("61", out_of_sight("77"), 60_900), waiter("62", out_of_sight("77"), 5_000)];
    let next = read(&rows, &first);
    assert_eq!(only(&next).told(), (1, "60", None, "61"), "the request that opened it is gone");
    let seen = read(&[waiter("61", Some(session("77")), 120_900)], &next);
    assert_eq!(only(&seen).id, 1, "the server says more about the session now");
}

#[test]
fn another_session_with_the_same_number_is_another_case() {
    let first = read(&[waiter("60", out_of_sight("77"), 1_000)], &[]);
    let rows = [waiter("61", out_of_sight("77"), 5_000), waiter("62", out_of_sight("77"), 4_000)];
    assert_eq!(only(&read(&rows, &first)).told(), (2, "61", None, "61"), "nobody of them waited a minute ago");
    assert!(Waits::for_locks(&index(&rows), true).exclude(&open(only(&first))));
}

#[test]
fn a_case_behind_a_session_out_of_sight_ends_when_nobody_waits_who_did_before() {
    let first = read(&[waiter("60", out_of_sight("77"), 1_000)], &[]);
    let case = open(only(&first));
    let ended = |rows: &[Point], complete: bool| Waits::for_locks(&index(rows), complete).exclude(&case);
    assert!(ended(&[request("60")], true), "it runs on");
    assert!(ended(&[], true) && !ended(&[], false) && !ended(&[request("60")], false));
    assert!(ended(&[waiter("60", Some(session("51")), 61_000), idle("51", "9001")], true), "for somebody else now");
    assert!(!ended(&[waiter("61", out_of_sight("77"), 61_000)], true));
    assert!(!ended(&[waiter("61", unnamed(), 61_000)], true), "nobody says for whom");
    let untimed = |id: &str| {
        let mut row = waiter(id, out_of_sight("77"), 0);
        row.wait.as_mut().unwrap().elapsed_ms = None;
        row
    };
    assert!(!ended(&[untimed("60")], true) && ended(&[untimed("61")], true), "only the first one waited before");
    let mut unknown = request("60");
    unknown.blocking_status = ActivityBlockingStatus::Unknown;
    assert!(!ended(&[unknown], true));
}

/// If nobody said for whom a request waits, only the request itself can show that it stopped.
#[test]
fn a_request_that_waits_for_somebody_unknown_stops_waiting_when_a_complete_read_shows_it() {
    let key = request::<std::convert::Infallible>("60").key;
    let over = |rows: &[Point], complete: bool| stopped_waiting(&index(rows), complete, &key);
    assert!(!over(&[waiter("60", unnamed(), 61_000)], true));
    assert!(over(&[request("60")], true), "it runs on");
    assert!(over(&[], true) && !over(&[], false) && !over(&[request("60")], false));
    let mut unknown = request("60");
    unknown.blocking_status = ActivityBlockingStatus::Unknown;
    assert!(!over(&[unknown], true));
}

/// Some servers name no blocker in the same read. No waiter is lost then.
#[test]
fn waiters_without_a_named_blocker_are_a_case_each() {
    let first = read(&[waiter("60", None, 1), waiter("61", None, 2)], &[]);
    assert_eq!(first.iter().map(Case::told).collect::<Vec<_>>(), [(1, "60", None, "60"), (2, "61", None, "61")]);
    assert_eq!(only(&read(&[waiter("61", None, 3)], &first)).id, 2);
}

#[test]
fn whoever_only_waited_is_covered_and_whoever_ran_for_long_is_not() {
    let mut own = waiter("61", Some(session("51")), 1_000);
    own.elapsed_ms = Some(Counter::new(400_000));
    let mut untimed = behind("62", "51");
    untimed.elapsed_ms = None;
    let mut busy = request("63");
    busy.elapsed_ms = Some(Counter::new(400_000));
    let mut elsewhere = behind("64", "55");
    elsewhere.scope = ActivityScopeBasis::OtherDatabase;
    let mut build = waiter("65", Some(session("51")), 1_000);
    build.elapsed_ms = Some(Counter::new(400_000));
    build.statement_maintenance = Some(StatementMaintenance::Maintenance { kind: MaintenanceKind::IndexCreate });
    let rows = [
        waiter("60", Some(session("51")), 400_000),
        own,
        untimed,
        busy,
        elsewhere,
        idle("51", "9001"),
        idle("55", "9004"),
        build,
    ];
    let index = index(&rows);
    let waits = Waits::for_locks(&index, true);
    let covered = |condition, at: usize| {
        let limit = ActivityPolicy::default().running_limit_ms(rows[at].is_maintenance(), None);
        waits.cover(condition, &rows[at], limit)
    };
    use ActivityCondition::{Blocked, IdleBlocker, LongRunning};
    assert!(covered(Blocked, 0) && !covered(Blocked, 3), "only a lock wait has a case of its group");
    assert!(covered(LongRunning, 0) && !covered(LongRunning, 1) && !covered(LongRunning, 3));
    assert!(!covered(LongRunning, 2), "nobody measured how long it ran");
    assert!(covered(LongRunning, 7), "an index build takes as long as it takes");
    assert!(covered(IdleBlocker, 5));
    assert!(!covered(IdleBlocker, 6), "only sessions of another database wait for it");
}

/// The server counts those who wait on all its nodes, and this read names none of them.
#[test]
fn a_session_that_others_wait_for_is_a_case_although_nobody_names_them() {
    let rows = [waited_for(idle("51", "9001"), 14, 40_000), waited_for(idle("52", "9002"), 0, 0), request("70")];
    let first = read(&rows, &[]);
    assert_eq!(only(&first).told(), (1, "51", Some("9001"), "51"));
    assert_eq!((only(&first).head.as_ref().unwrap().owner.clone(), &first[0].request.request), (session("51"), &None));
    let counted = Some(CountedWaiters { at_least: 14, longest_ms: Some(Counter::new(40_000)) });
    let index = index(&rows);
    let cases = Waits::for_locks(&index, true).cases::<()>([]);
    assert_eq!((cases.len(), cases[0].waiting.len(), cases[0].counted), (1, 0, counted));
    let mut elsewhere = rows[0].clone();
    elsewhere.scope = ActivityScopeBasis::OtherDatabase;
    assert!(read(&[elsewhere], &[]).is_empty());
}

#[test]
fn names_come_and_go_and_the_case_of_a_counted_session_stays_one() {
    let head = || waited_for(idle("51", "9001"), 14, 40_000);
    let first = read(&[head()], &[]);
    let named = read(&[head(), behind("60", "51"), waiter("61", Some(session("51")), 5_000)], &first);
    assert_eq!(only(&named).told(), (1, "51", Some("9001"), "61"));
    let again = read(&[head()], &named);
    assert_eq!(only(&again).told(), (1, "51", Some("9001"), "51"));
    let other = read(&[waited_for(idle("51", "9002"), 2, 100)], &again);
    assert_eq!(only(&other).told(), (2, "51", Some("9002"), "51"), "another transaction holds something else");
}

/// Somebody for whom the read doesn't say whom they wait for keeps a case open. A count of everybody answers that.
#[test]
fn a_count_for_every_session_ends_a_case_beside_somebody_who_waits_for_nobody_known() {
    let first = read(&[waited_for(idle("51", "9001"), 14, 40_000)], &[]);
    let case = open(only(&first));
    let rows = |of_51: Option<u32>, of_61: Option<u32>| {
        let counted = |row: Point, count: Option<u32>| match count {
            Some(count) => waited_for(row, count, 1),
            None => row,
        };
        [counted(idle("51", "9001"), of_51), counted(waiter("61", None, 10), of_61)]
    };
    // The read can have everybody who waits and still not have every session.
    let ends = |rows: &[Point], every_session: bool, case: &OpenCase<'_, &Case>| {
        let index = index(rows);
        let listed = ListedSessions { every_holder: every_session, of_one_node: false };
        Waits::for_locks(&index, true).with_counts(&index, listed).exclude(case)
    };
    let ended = |rows: &[Point], every_session: bool| ends(rows, every_session, &case);
    assert!(ended(&rows(Some(0), Some(0)), true));
    assert!(!ended(&rows(Some(1), Some(0)), true), "somebody still waits");
    assert!(!ended(&rows(Some(0), None), true) && !ended(&rows(None, Some(0)), true));
    assert!(!ended(&rows(Some(0), Some(0)), false), "the read left somebody out");
    let mut hidden = waited_for(request("70"), 0, 0);
    hidden.blocking_status = ActivityBlockingStatus::Unknown;
    assert!(ended(&[hidden], true), "what this one waits for is in the count of the other");
    // The count of this node's sessions says nothing about a transaction of another one.
    let owner = ActivityWaitOwner::Transaction { native_id: "77".into(), owner: TransactionWaitOwner::Active };
    let head = WaitHead { owner, transaction: None };
    let elsewhere = OpenCase { head: Some(&head), last_shown_by: None, ..open(only(&first)) };
    assert!(!ends(&rows(Some(0), Some(0)), true, &elsewhere));
}

/// The server counts on all of its nodes who waits for a session, and the read has the requests of one node.
#[test]
fn a_read_without_the_count_of_the_head_ends_no_case_although_nobody_waits_on_its_node() {
    let counted = read(&[waited_for(idle("51", "9001"), 14, 40_000)], &[]);
    let named = read(&[behind("60", "51"), waited_for(idle("51", "9001"), 1, 1_000)], &[]);
    let ends = |rows: &[Point], of_one_node: bool, case: &OpenCase<'_, &Case>| {
        let index = index(rows);
        let listed = ListedSessions { every_holder: false, of_one_node };
        Waits::for_locks(&index, true).with_counts(&index, listed).exclude(case)
    };
    for first in [&counted, &named] {
        let case = open(only(first));
        assert!(!ends(&[waited_for(idle("52", "9002"), 0, 0)], true, &case), "the read left out session 51");
        assert!(ends(&[waited_for(idle("51", "9001"), 0, 0)], true, &case), "nobody waits behind it on any node");
        assert!(!ends(&[idle("51", "9001")], true, &case), "a node didn't answer, so nobody has counted");
        assert!(ends(&[idle("51", "9001")], false, &case), "a server without other nodes lists everybody who waits");
    }
}

#[test]
fn an_idle_session_whose_waiters_are_only_counted_has_the_case_of_its_group() {
    let rows = [waited_for(idle("51", "9001"), 1, 2_000), waited_for(idle("52", "9002"), 0, 0)];
    let index = index(&rows);
    let waits = Waits::for_locks(&index, true);
    assert!(waits.cover(ActivityCondition::IdleBlocker, &rows[0], Some(60_000)));
    assert!(!waits.cover(ActivityCondition::IdleBlocker, &rows[1], Some(60_000)));
}
