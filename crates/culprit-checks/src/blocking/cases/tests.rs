use super::*;
use crate::blocking::made_up_engine::{
    Point, idle_session, in_transaction, index, request, session_owner, stands_for, waited_for, waits_on,
};
use crate::blocking::{ListedSessions, stopped_waiting};
use culprit_model::{
    ActivityScopeBasis, Counter, MaintenanceKind, NativeIdentity, StatementMaintenance,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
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

/// It waits for this lock, and nobody knows who has it.
fn for_lock(id: &str, native: NativeIdentity) -> Point {
    let mut row = waiter(id, None, 1_000);
    row.wait.as_mut().unwrap().identified_resources =
        vec![ObservedWaitResource { kind: WaitResourceKind::DataLock, native }];
    row
}

/// The server says that it doesn't list the locks of which it calls the wait `kind`.
fn not_listed(id: &str, kind: &str) -> Point {
    let owner = ActivityWaitOwner::Unknown { native_id: kind.into(), reason: UnknownWaitOwner::NotListed };
    in_state(waiter(id, Some(owner), 1_000), kind)
}

fn in_state(mut row: Point, kind: &str) -> Point {
    row.wait.as_mut().unwrap().native_type = Some(kind.into());
    row
}

/// What stays of a case between two reads.
#[derive(Clone, Debug, PartialEq)]
struct Case {
    id: usize,
    request: ActivityKey,
    head: Option<WaitHead>,
    queue: Option<SeenQueue>,
    since: UtcInstant,
    shown_by: ActivityKey,
    /// The others that went on in this one with the last read.
    joined: Vec<usize>,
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
        queue: case.queue.as_ref(),
        first_seen_at: &case.since,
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
        let (shown_by, queue) = (case.shown_by.key.clone(), case.queue);
        let joined = case.joined.iter().map(|other| other.id).collect();
        kept.push(match case.continues {
            Some(before) => Case { shown_by, queue, joined, ..before.clone() },
            None => {
                last += 1;
                let since = UtcInstant::parse(&format!("2026-11-13T11:00:{last:02}Z")).unwrap();
                Case { id: last, request: shown_by.clone(), head: case.head, queue, since, shown_by, joined }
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
    assert_eq!(only(&other).id, 2, "nothing connects somebody with the head who came after the last read");
    assert!(read(&[waiter("61", unnamed(), A_MINUTE_MS)], &first).is_empty(), "this one may have waited for it then");
}

#[test]
fn a_case_that_began_without_a_head_goes_on_behind_the_one_that_a_later_read_names() {
    let first = read(&[waiter("60", unnamed(), 1_000)], &[]);
    assert_eq!(only(&first).told(), (1, "60", None, "60"));
    let rows = [behind("60", "51"), waiter("61", Some(session("51")), 9_000), idle("51", "9001")];
    let next = read(&rows, &first);
    assert_eq!(only(&next).told(), (1, "60", None, "60"), "the waiter carries it, also once the head is known");
    let gone = read(&[behind("61", "51"), idle("51", "9001")], &next);
    assert_eq!(only(&gone).told(), (1, "60", None, "61"), "it's the same trouble, although the first waiter is gone");
    let somebody_else = read(&[behind("61", "52"), idle("52", "9002")], &next);
    assert_eq!(only(&somebody_else).told(), (2, "61", Some("9002"), "61"));
}

/// Somebody else has the lock by now. Whoever looks at the incident still sees its request wait.
#[test]
fn a_case_that_began_without_a_head_goes_on_as_long_as_its_first_request_waits() {
    let first = read(&[waiter("60", unnamed(), 1_000)], &[]);
    let named = read(&[behind("60", "51"), idle("51", "9001")], &first);
    let case = open(only(&named));
    let ended = |rows: &[Point]| Waits::for_locks(&index(rows), true).exclude(&case);
    assert!(!ended(&[behind("60", "52"), idle("52", "9002")]));
    assert!(ended(&[request("60"), behind("61", "52"), idle("52", "9002")]), "it runs on");
    assert!(!ended(&[request("60"), behind("61", "51"), idle("51", "9001")]), "another one waits behind the same head");
}

/// Without a head, the queue for the lock is all that the case has. It ends only if nobody can be in that queue any more.
#[test]
fn a_case_that_knows_only_its_lock_ends_when_nobody_can_wait_for_it() {
    let lock = |name: &str| NativeIdentity::new(name);
    let first = read(&["60", "61"].map(|id| for_lock(id, lock("7:3:2"))), &[]);
    let case = open(only(&first));
    let waits = |rows: &[Point], complete: bool| !Waits::for_locks(&index(rows), complete).exclude(&case);
    assert!(!waits(&[], true) && waits(&[], false));
    assert!(waits(&[for_lock("70", lock("7:3:2"))], true));
    assert!(!waits(&[for_lock("70", lock("7:3:9"))], true), "that one waits for another lock");
    assert!(waits(&[waiter("70", None, 1_000)], true), "nobody knows for which lock");
    let opener = &case.request.session.id;
    assert!(waits(&[for_lock(opener, lock("7:3:9"))], true), "the request that opened it still waits");

    let one_node = ListedSessions { every_holder: false, of_one_node: true };
    let nobody = index::<std::convert::Infallible>(&[]);
    assert!(
        !Waits::for_locks(&nobody, true).with_counts(&nobody, one_node).exclude(&case),
        "others can wait elsewhere"
    );

    let unlisted = read(&["60", "61"].map(|id| not_listed(id, TABLE)), &[]);
    let case = open(only(&unlisted));
    let listed = |kind: &str| [in_state(for_lock("70", lock("shop.items")), kind)];
    let ended = |rows: &[Point]| Waits::for_locks(&index(rows), true).exclude(&case);
    assert!(!ended(&listed(TABLE)) && ended(&listed("waits for a backup")), "the server lists these locks now");
}

/// Two cases about one group become one only if the read shows the group of each of them and everybody in it.
#[test]
fn only_a_complete_read_shows_the_group_of_a_case() {
    let rows = [behind("60", "51"), idle("51", "9001")];
    let first = read(&rows, &[]);
    let case = open(only(&first));
    let shows = |rows: &[Point], complete: bool| Waits::for_locks(&index(rows), complete).show(&case);
    assert!(shows(&rows, true) && !shows(&rows, false));
    assert!(!shows(&[behind("61", "52"), idle("52", "9002")], true), "it's the group of another case");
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
/// This server says neither for whom they wait nor for what, so nothing shows that they belong together.
#[test]
fn a_few_waiters_of_whom_the_server_says_nothing_more_are_a_case_each() {
    let first = read(&[waiter("60", None, 1), waiter("61", None, 2)], &[]);
    assert_eq!(first.iter().map(Case::told).collect::<Vec<_>>(), [(1, "60", None, "60"), (2, "61", None, "61")]);
    assert_eq!(only(&read(&[waiter("61", None, 3)], &first)).id, 2);
}

#[test]
fn many_waiters_of_whom_the_server_says_nothing_more_open_only_a_few_cases() {
    let rows: Vec<_> = (60..200).map(|id| waiter(&id.to_string(), None, id)).collect();
    let first = read(&rows, &[]);
    let opened: Vec<_> = first.iter().map(|case| case.request.session.id.as_str()).collect();
    assert_eq!(opened, ["195", "196", "197", "198", "199"], "those that waited longest");
    assert_eq!(read(&rows, &first).len(), 5, "the next read opens no further ones beside them");
    let named: Vec<_> = (60..200).map(|id| behind(&id.to_string(), "51")).collect();
    assert_eq!((only(&read(&named, &first)).id, only(&read(&named, &first)).joined.len()), (1, 4));
}

/// The server didn't answer in time for whom they wait, or the read had no room for that question.
#[test]
fn a_read_that_learns_nothing_about_a_known_queue_opens_no_case_for_those_who_can_be_in_it() {
    let named: Vec<_> = (60..200).map(|id| behind(&id.to_string(), "51")).chain([idle("51", "9001")]).collect();
    let first = read(&named, &[]);
    let nothing = |ids: std::ops::Range<u64>, minutes: u64| -> Vec<_> {
        ids.map(|id| waiter(&id.to_string(), None, minutes * A_MINUTE_MS + 1_000)).collect()
    };
    let second = read(&nothing(60..200, 1), &first);
    assert_eq!((only(&second).id, only(&second).head.is_some()), (1, true));
    // Nobody who showed the case waits any more. The others can be behind the same session.
    let third = read(&nothing(160..200, 2), &second);
    assert!(third.is_empty(), "{third:?}");
    // Now the server says that it's somebody else.
    let other = read(&[behind("300", "52"), idle("52", "9002")], &second);
    assert_eq!(only(&other).id, 2);
}

/// A reader without the originals sees one name for two rows of an index. The cases tell them apart all the same.
#[test]
fn whoever_waits_for_the_same_lock_is_one_case_although_nobody_knows_who_has_it() {
    let row = |hash: &str| NativeIdentity::withheld("KEY: 7:3", format!("KEY: 7:3 ({hash})"));
    for locks in [["7:3:2", "7:3:9"].map(NativeIdentity::new), ["8194443284a0", "61a06abd401c"].map(row)] {
        let poll = |ids: [&str; 2]| {
            let of =
                |(lock, id): (&NativeIdentity, &str)| [0, 1, 2].map(|n| for_lock(&format!("{id}{n}"), lock.clone()));
            locks.iter().zip(ids).flat_map(of).collect::<Vec<_>>()
        };
        let first = read(&poll(["6", "7"]), &[]);
        assert_eq!(first.iter().map(|case| (case.id, case.head.is_none())).collect::<Vec<_>>(), [(1, true), (2, true)]);
        // Nobody who waited then waits now.
        let next = read(&poll(["8", "9"]), &first);
        assert_eq!(next.iter().map(|case| (case.id, case.joined.len())).collect::<Vec<_>>(), [(1, 0), (2, 0)]);
    }
}

const TABLE: &str = "waits for a table";

#[test]
fn whoever_waits_for_a_lock_of_a_kind_that_the_server_does_not_list_is_in_one_case_for_that_kind() {
    let waits = |from: u32, kind| (from..from + 40).map(move |id| not_listed(&id.to_string(), kind));
    let first = read(&waits(100, TABLE).chain(waits(200, "waits for a backup")).collect::<Vec<_>>(), &[]);
    let told: Vec<_> = first.iter().map(|case| (case.id, case.head.is_some())).collect();
    assert_eq!(told, [(1, false), (2, false)]);
    // Nobody who waited then waits now.
    let next = read(&waits(300, TABLE).collect::<Vec<_>>(), &first);
    assert_eq!((only(&next).id, only(&next).joined.len()), (1, 0));
    let nobody = index::<std::convert::Infallible>(&[]);
    assert!(Waits::for_locks(&nobody, true).exclude(&open(only(&next))));

    // The table is known, so two of them are two cases, although nobody knows who has either.
    let mut known = [not_listed("60", TABLE), not_listed("61", TABLE)];
    for (row, table) in known.iter_mut().zip(["shop.items", "shop.orders"]) {
        row.wait.as_mut().unwrap().identified_resources =
            vec![ObservedWaitResource { kind: WaitResourceKind::DataLock, native: NativeIdentity::new(table) }];
    }
    assert_eq!(read(&known, &[]).len(), 2);
}

/// Somebody turns the list on while they wait. It has only the locks that were asked for since then.
#[test]
fn a_case_goes_on_when_the_server_begins_to_list_the_locks_and_opens_no_second_one() {
    let unlisted: Vec<_> = (100..140).map(|id| not_listed(&id.to_string(), TABLE)).collect();
    let first = read(&unlisted, &[]);
    let listed = |from: u32| {
        (from..from + 3).map(|id| in_state(for_lock(&id.to_string(), NativeIdentity::new("shop.items")), TABLE))
    };
    let both = read(&unlisted[10..].iter().cloned().chain(listed(200)).collect::<Vec<_>>(), &first);
    assert_eq!((only(&both).id, only(&both).queue.as_ref()), (1, first[0].queue.as_ref()), "most of them are unlisted");

    let only_listed = read(&listed(300).collect::<Vec<_>>(), &both);
    assert_eq!(only(&only_listed).id, 1);
    assert_ne!(only(&only_listed).queue, first[0].queue, "now it's known by its table");
    let other = in_state(for_lock("400", NativeIdentity::new("shop.orders")), TABLE);
    assert_eq!(read(&listed(300).chain([other]).collect::<Vec<_>>(), &only_listed).len(), 2);

    let behind = (300..340).map(|id| in_state(behind(&id.to_string(), "51"), TABLE)).chain([idle("51", "9001")]);
    let named = read(&behind.clone().collect::<Vec<_>>(), &first);
    assert_eq!(only(&named).id, 1);
    assert_eq!(only(&named).queue.as_ref().unwrap().head.as_ref().unwrap().owner, session("51"));
    // Whoever asked before the list began can't wait for a lock that somebody has taken since then.
    let apart = read(&behind.chain(unlisted[..1].iter().cloned()).collect::<Vec<_>>(), &first);
    let told: Vec<_> = apart.iter().map(|case| (case.id, case.head.as_ref().map(|head| &head.owner))).collect();
    assert_eq!(told, [(1, None), (2, Some(&session("51")))]);
}

#[test]
fn cases_that_turn_out_to_have_one_head_become_one_and_the_oldest_goes_on() {
    let first = read(&[waiter("60", None, 1), waiter("61", None, 2), waiter("62", None, 3)], &[]);
    assert_eq!(first.len(), 3);
    let rows = [behind("60", "51"), behind("61", "51"), behind("62", "51"), idle("51", "9001")];
    let named = read(&rows, &first);
    let case = only(&named);
    assert_eq!((case.id, case.joined.as_slice(), case.head.is_none()), (1, &[2, 3][..], true));
    assert_eq!(case.queue.as_ref().unwrap().head.as_ref().unwrap().owner, session("51"));
    // From now on it goes on with its head, whoever waits then.
    let later = read(&[behind("70", "51"), idle("51", "9001")], &named);
    assert_eq!((only(&later).id, only(&later).joined.len()), (1, 0));
    let other = read(&[behind("70", "51"), idle("51", "9002")], &later);
    assert_eq!(only(&other).id, 2, "the next transaction has a case of its own");
}

#[test]
fn a_case_with_a_known_head_takes_in_those_that_had_none() {
    let mut open = read(&[behind("60", "51"), waiter("61", None, 5), idle("51", "9001")], &[]);
    open.sort_by_key(|case| Reverse(case.id));
    let next = read(&[behind("60", "51"), behind("61", "51"), idle("51", "9001")], &open);
    assert!(only(&next).head.is_some());
    assert_eq!(only(&next).joined.len(), 1);
}

#[test]
fn a_read_that_left_somebody_out_joins_no_cases() {
    let first = read(&[waiter("60", None, 1), waiter("61", None, 2)], &[]);
    let rows = [behind("60", "51"), behind("61", "51"), idle("51", "9001")];
    let cases = Waits::for_locks(&index(&rows), false).cases(first.iter().map(open));
    assert_eq!(
        cases.iter().map(|case| (case.continues.map(|one| one.id), case.joined.len())).collect::<Vec<_>>(),
        [(Some(1), 0), (Some(2), 0)]
    );
}

/// Those who wait are more than the read may ask about, and the server only counts them.
fn only_counted(id: &str, at_least: u32) -> Vec<Point> {
    vec![stands_for(request(id), at_least), idle("51", "9001")]
}

#[test]
fn a_queue_that_the_server_only_counts_is_one_case_and_goes_on_when_the_names_are_back() {
    let first = read(&only_counted("60", 400), &[]);
    assert!(only(&first).queue.as_ref().unwrap().only_counted);
    let again = read(&only_counted("61", 500), &first);
    assert_eq!(only(&again).told(), (1, "60", None, "61"), "another request can stand for them");
    let mut rows: Vec<_> = (100..250).map(|id| behind(&id.to_string(), "51")).collect();
    rows.extend([idle("51", "9001"), behind("90", "52"), idle("52", "9002")]);
    let named = read(&rows, &again);
    let told: Vec<_> = named.iter().map(|case| (case.id, case.shown_by.session.id.as_str())).collect();
    assert_eq!(told, [(1, "100"), (2, "90")], "it goes on with the longest queue, and the other one is new");
    assert_eq!(named[0].queue.as_ref().unwrap().head.as_ref().unwrap().owner, session("51"));
}

#[test]
fn a_case_goes_on_while_the_server_only_counts_those_who_wait() {
    let first = read(&[behind("60", "51"), idle("51", "9001")], &[]);
    let counted = read(&only_counted("60", 400), &first);
    assert_eq!((only(&counted).id, only(&counted).head.is_some()), (1, true));
    let named = read(&[behind("60", "51"), idle("51", "9001")], &counted);
    assert_eq!(only(&named).id, 1);
}

#[test]
fn a_count_belongs_to_none_of_two_cases() {
    let rows = [behind("60", "51"), idle("51", "9001"), behind("70", "52"), idle("52", "9002")];
    let first = read(&rows, &[]);
    assert_eq!(first.len(), 2);
    assert_eq!(
        read(&only_counted("60", 400), &first),
        [],
        "nobody knows to which, and a third one would say nothing new"
    );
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
    let mut since_when = own.clone();
    since_when.key.session.id = "66".into();
    since_when.wait.as_mut().unwrap().elapsed_ms = None;
    let rows = [
        waiter("60", Some(session("51")), 400_000),
        own,
        untimed,
        busy,
        elsewhere,
        idle("51", "9001"),
        idle("55", "9004"),
        build,
        since_when,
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
    assert!(covered(LongRunning, 8), "all of it can have been this wait, which has a case already");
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
