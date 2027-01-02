use super::*;
use crate::blocking::{
    OpenCase,
    made_up_engine::{
        ENGINE, Point, idle_session, in_transaction, index, request, session_owner as owner, stands_for, waited_for,
        waits_on,
    },
};
use culprit_model::{Counter, derived_diagnosis::DerivedTransactionStart, wait_resources::ObservedWaitResource};
use culprit_protocol::{TransactionWaitOwner, UnknownWaitOwner};

fn waiting(id: &str, elapsed_ms: u64, owners: Vec<ActivityWaitOwner>) -> Point {
    let mut row = request(id);
    waits_on(&mut row, owners);
    row.wait.as_mut().unwrap().elapsed_ms = Some(Counter::new(elapsed_ms));
    row
}

fn session(id: &str) -> ActivityWaitOwner {
    owner(&request::<std::convert::Infallible>(id))
}

fn idle(id: &str, transaction: &str) -> Point {
    in_transaction(idle_session(id), transaction)
}

fn unnamed() -> ActivityWaitOwner {
    ActivityWaitOwner::Unknown { native_id: "-5".into(), reason: UnknownWaitOwner::Other }
}

fn transaction(native_id: &str, owner: TransactionWaitOwner) -> ActivityWaitOwner {
    ActivityWaitOwner::Transaction { native_id: native_id.into(), owner }
}

fn all(rows: &[Point], complete: bool) -> Vec<WaitGroup<'_, Point>> {
    groups(&index(rows), complete, waits_for_lock)
}

fn only(rows: &[Point]) -> WaitGroup<'_, Point> {
    let mut groups = all(rows, true);
    assert_eq!(groups.len(), 1);
    groups.remove(0)
}

fn position(group: &WaitGroup<'_, Point>, id: &str) -> WaitPosition {
    group.node(&session(id)).unwrap().position
}

fn head(id: &str, transaction: Option<&str>) -> WaitHead {
    WaitHead { owner: session(id), transaction: transaction.map(str::to_owned) }
}

fn affected<'a>(group: &WaitGroup<'a, Point>) -> Vec<&'a str> {
    group.affected.iter().map(|row| row.key.session.id.as_str()).collect()
}

#[test]
fn a_chain_is_one_group_with_everybody_between_the_last_waiter_and_the_head() {
    let rows = [
        waiting("60", 500, vec![session("55")]),
        waiting("55", 900, vec![session("51")]),
        waiting("52", 700, vec![session("51")]),
        idle("51", "9001"),
        request("70"),
    ];
    let group = only(&rows);
    assert_eq!((group.nodes.len(), group.edges.len()), (4, 3));
    assert_eq!(affected(&group), ["55", "52", "60"], "whoever waited longest comes first");
    assert_eq!(group.heads(), [&head("51", Some("9001"))]);
    assert_eq!(position(&group, "51"), WaitPosition::End);
    assert_eq!(position(&group, "55"), WaitPosition::Waits);
    let blockers: Vec<_> = group.blockers().map(|blocker| &blocker.owner).collect();
    assert_eq!(blockers, [&session("51"), &session("55")]);
}

#[test]
fn chains_with_different_heads_are_different_groups_and_a_shared_waiter_joins_them() {
    let apart = [waiting("60", 1, vec![session("51")]), waiting("61", 1, vec![session("52")])];
    assert_eq!(all(&apart, true).len(), 2);
    let joined = [
        waiting("60", 1, vec![session("51")]),
        waiting("61", 1, vec![session("52")]),
        waiting("62", 1, vec![session("51"), session("52")]),
        waiting("63", 1, vec![session("52")]),
    ];
    let group = only(&joined);
    assert_eq!(group.heads(), [&head("52", None), &head("51", None)], "the one with more waiters comes first");
}

/// An `ALTER` waits until all of them have ended, and a transaction that somebody forgot is the last one.
#[test]
fn of_several_with_equally_many_waiters_the_oldest_transaction_comes_first() {
    let open = |id: &str, age_ms: Option<u64>| {
        let mut row = idle(id, &format!("90{id}"));
        row.transaction_age_ms = age_ms.map(Counter::new);
        row
    };
    let change = waiting("60", 1, vec![session("51"), session("52"), session("53")]);
    let rows = [change, open("51", None), open("52", Some(2_000)), open("53", Some(600_000))];
    let group = only(&rows);
    let ids: Vec<_> = group.heads().into_iter().map(|head| head.owner.session().unwrap().id).collect();
    assert_eq!(ids, ["53", "52", "51"]);
}

#[test]
fn everybody_who_waits_for_one_lock_is_one_group_although_only_one_of_them_names_its_owner() {
    let waits_for = |id: &str, kind, native: &str, owners| {
        let mut row = waiting(id, 1, owners);
        let resource = ObservedWaitResource { kind, native: NativeIdentity::new(native) };
        row.wait.as_mut().unwrap().identified_resources = vec![resource];
        row
    };
    let lock = |id: &str, native: &str, owners| waits_for(id, WaitResourceKind::DataLock, native, owners);
    let rows = [
        lock("60", "orders:7", vec![]),
        lock("61", "orders:7", vec![session("51")]),
        lock("62", "orders:7", vec![]),
        idle("51", "9001"),
    ];
    let group = only(&rows);
    assert_eq!((affected(&group), group.heads()), (vec!["60", "61", "62"], vec![&head("51", Some("9001"))]));
    let behind_the_head = group.queue(&session("51"));
    assert_eq!(behind_the_head.into_iter().collect::<Vec<_>>(), [session("61")], "nobody said it about the others");

    let another = [lock("60", "orders:7", vec![]), lock("61", "orders:8", vec![session("51")])];
    assert_eq!(all(&another, true).len(), 2);
    let page = WaitResourceKind::MemoryPage;
    let pages = [waits_for("60", page, "7", vec![]), waits_for("61", page, "7", vec![session("51")])];
    assert_eq!(all(&pages, true).len(), 2, "a page is no lock");
}

#[test]
fn only_a_complete_read_shows_that_a_chain_ends() {
    let blocker = |change: fn(&mut Point)| {
        let mut row = request("51");
        change(&mut row);
        let rows = [waiting("60", 1, vec![session("51")]), row];
        position(&only(&rows), "51")
    };
    assert_eq!(blocker(|_| ()), WaitPosition::End);
    assert_eq!(blocker(|row| row.blocking_status = ActivityBlockingStatus::Unknown), WaitPosition::LastKnown);
    let mut idle = idle_session("51");
    idle.blocking_status = ActivityBlockingStatus::Unknown;
    let rows = [waiting("60", 1, vec![session("51")]), idle];
    assert_eq!(position(&only(&rows), "51"), WaitPosition::End, "it runs nothing, so it waits for nobody");
    assert_eq!(position(&all(&rows, false)[0], "51"), WaitPosition::LastKnown);
    assert_eq!(
        blocker(|row| {
            row.key.request = None;
            row.request_counters = None;
            row.statement_identity = None;
        }),
        WaitPosition::LastKnown,
        "it runs something that the read doesn't show"
    );
    let rows = [waiting("60", 1, vec![session("51")]), request("51")];
    assert_eq!(position(&all(&rows, false)[0], "51"), WaitPosition::LastKnown);
    assert_eq!(position(&only(&rows[..1]), "51"), WaitPosition::LastKnown, "nobody saw the blocker itself");
    // Nobody vouches that this is still the session that the server named.
    let reused = ActivityIndex::with_authority(&rows, |row| row.key.session.id != "51").unwrap();
    let group = groups(&reused, true, waits_for_lock).remove(0);
    let node = group.node(&session("51")).unwrap();
    assert!(node.position == WaitPosition::LastKnown && node.rows.is_empty() && node.identity.is_none());
    // It waits for something else than a lock, and another session holds that.
    let mut latch = waiting("51", 1, vec![session("40")]);
    latch.waiting_on_lock = None;
    let rows = [waiting("60", 1, vec![session("51")]), latch];
    let group = only(&rows);
    assert_eq!((position(&group, "51"), group.nodes.len()), (WaitPosition::LastKnown, 2));
}

#[test]
fn sessions_that_wait_for_each_other_have_no_head() {
    let rows = [waiting("60", 1, vec![session("61")]), waiting("61", 1, vec![session("60")])];
    let group = only(&rows);
    assert!(group.heads().is_empty());
    assert_eq!(group.affected.len(), 2);
    // The threads of one request aren't somebody else.
    let own = [waiting("60", 1, vec![session("60"), session("51")])];
    let group = only(&own);
    assert_eq!((group.edges.len(), group.heads()), (1, vec![&head("51", None)]));
}

#[test]
fn an_owner_without_a_name_of_its_own_connects_nobody_and_is_no_head() {
    for owner in [unnamed(), transaction("0", TransactionWaitOwner::Prepared)] {
        let rows = [waiting("60", 1, vec![owner.clone()]), waiting("61", 1, vec![owner])];
        let groups = all(&rows, true);
        assert_eq!(groups.len(), 2);
        assert!(groups.iter().all(|group| group.edges.len() == 1 && group.heads().is_empty()));
    }
    let reused = ActivityWaitOwner::Session { id: "51".into(), generation: None };
    let rows = [waiting("60", 1, vec![reused.clone()]), waiting("61", 1, vec![reused])];
    assert!(only(&rows).heads().is_empty(), "both wait for the same session, but a later read can't recognize it");
    let orphaned = transaction("-2", TransactionWaitOwner::Orphaned);
    let rows = [waiting("60", 1, vec![orphaned.clone()]), waiting("61", 1, vec![orphaned.clone()])];
    assert_eq!(only(&rows).heads(), [&WaitHead { owner: orphaned, transaction: None }]);
}

#[test]
fn a_waiter_without_an_owner_or_from_another_database_is_only_told_apart() {
    let rows = [waiting("60", 1, vec![]), waiting("61", 1, vec![])];
    assert_eq!(all(&rows, true).iter().map(affected).collect::<Vec<_>>(), [["60"], ["61"]]);
    let mut elsewhere = waiting("62", 9, vec![session("51")]);
    elsewhere.scope = ActivityScopeBasis::OtherDatabase;
    let rows = [elsewhere, waiting("60", 1, vec![session("51")])];
    let group = only(&rows);
    assert_eq!((affected(&group), group.edges.len()), (vec!["60"], 2));
    assert!(Waits::for_locks(&index(&rows[..1]), true).groups.is_empty(), "nobody of this database waits");
}

#[test]
fn a_head_with_another_transaction_is_another_head() {
    let first = head("51", Some("9001"));
    assert!(is_still(&first, &first));
    assert!(!is_still(&first, &head("51", Some("9002"))));
    assert!(!is_still(&first, &head("52", Some("9001"))));
    let unseen = head("51", None);
    assert!(is_still(&first, &unseen) && is_still(&unseen, &first), "nothing says that it changed");
    let rows = [waiting("60", 1, vec![session("51")]), in_transaction(request("51"), "9001")];
    assert_eq!(only(&rows).heads(), [&first], "a running session keeps the name of its transaction");
    let reused = ActivityWaitOwner::Session { id: "51".into(), generation: None };
    let numbered = WaitHead { owner: reused, transaction: None };
    assert!(first.is_valid() && numbered.is_valid());
    assert!(!WaitHead { transaction: Some("9001".into()), ..numbered }.is_valid(), "whose transaction would it be");
    assert!(!WaitHead { transaction: Some(String::new()), ..first }.is_valid());
}

#[test]
fn only_chains_that_are_known_to_end_elsewhere_exclude_a_head() {
    let gone = head("51", Some("9001"));
    let may = |rows: &[Point]| only(rows).may_wait_for(&gone);
    assert!(may(&[waiting("60", 1, vec![session("51")]), idle("51", "9001")]));
    assert!(!may(&[waiting("60", 1, vec![session("51")]), idle("51", "9002")]), "it began another transaction");
    assert!(!may(&[waiting("60", 1, vec![session("40")]), request("40")]));
    assert!(may(&[waiting("60", 1, vec![session("40")])]), "nobody saw whether 40 waits");
    assert!(may(&[waiting("60", 1, vec![])]), "the server didn't say for whom");
    assert!(may(&[waiting("60", 1, vec![unnamed()])]));
    // Nothing runs in the first two, so they wait for nobody.
    assert!(!may(&[waiting("60", 1, vec![transaction("-2", TransactionWaitOwner::Orphaned)])]));
    assert!(!may(&[waiting("60", 1, vec![transaction("0", TransactionWaitOwner::Prepared)])]));
    assert!(may(&[waiting("60", 1, vec![transaction("77", TransactionWaitOwner::Active)])]));
    // The session itself waits now. It still counts only as long as others wait behind it.
    let alone = [in_transaction(waiting("51", 1, vec![session("40")]), "9001"), request("40")];
    assert!(!may(&alone), "nobody waits for it any more");
    let [queued, blocker] = alone;
    assert!(may(&[waiting("60", 1, vec![session("51")]), queued, blocker]));
}

fn place(rows: &[Point], complete: bool) -> WaitPlace<'_, Point> {
    Waits::for_anything(&index(rows), complete).place(&rows[0].key, &ENGINE)
}

/// The blocker, whom it waited for, and the end of the chain.
fn told<'p>(place: &'p WaitPlace<'_, Point>) -> [Option<&'p str>; 3] {
    fn id(owner: &ActivityWaitOwner) -> &str {
        match owner {
            ActivityWaitOwner::Session { id, .. } => id,
            ActivityWaitOwner::Transaction { native_id, .. } | ActivityWaitOwner::Unknown { native_id, .. } => {
                native_id
            }
        }
    }
    let blocker = place.blocker.as_ref().map(|node| id(&node.party));
    [blocker, place.behind.as_ref().map(id), place.root.as_ref().map(|node| id(&node.party))]
}

#[test]
fn a_request_learns_who_blocks_it_and_where_its_chain_ends() {
    let rows = [
        waiting("61", 5_000, vec![session("60")]),
        waiting("60", 20_000, vec![session("55")]),
        waiting("55", 1_000, vec![session("51")]),
        waiting("62", 90_000, vec![session("40")]),
        idle("51", "9001"),
        request("40"),
    ];
    let found = place(&rows, true);
    assert_eq!(told(&found), [Some("60"), Some("55"), Some("51")]);
    let root = found.root.as_ref().unwrap();
    assert_eq!((root.position, root.row().map(|row| row.idle)), (WaitPosition::End, Some(true)));
    assert_eq!(found.waiters, 3);
    assert_eq!(found.longest.unwrap().key.session.id, "60", "session 62 waited behind somebody else");

    // The one that everybody waits for sees the same queue.
    let waits = Waits::for_anything(&index(&rows), true);
    let end = waits.place(&rows[4].key, &ENGINE);
    assert_eq!((told(&end), end.waiters), ([None, None, Some("51")], 3));
    let nobody = waits.place(&request::<std::convert::Infallible>("70").key, &ENGINE);
    assert!(told(&nobody) == [None; 3] && nobody.waiters == 0 && nobody.longest.is_none());
    assert_eq!((found.lock_start, nobody.lock_start), (None, None), "nobody measured when session 51 began");
}

#[test]
fn the_end_of_a_chain_says_whether_its_transaction_is_older_than_what_it_ran_last() {
    let start = |transaction: u64, lock: &str| {
        let mut rows =
            [waiting("61", 5_000, vec![session("60")]), waiting("60", 20_000, vec![session("51")]), idle("51", "9001")];
        rows[1].wait.as_mut().unwrap().native_type = Some(lock.into());
        rows[2].transaction_age_ms = Some(Counter::new(transaction));
        rows[2].last_request_age_ms = Some(Counter::new(30_000));
        place(&rows, true).lock_start
    };
    assert_eq!(start(60_000, "CUSTOM_LOCK"), Some(DerivedTransactionStart::BeforeRequest));
    assert_eq!(start(25_000, "CUSTOM_LOCK"), Some(DerivedTransactionStart::DuringRequest));
    assert_eq!(start(25_000, "NAMED_LOCK"), None, "a session can hold this lock without a transaction");
}

#[test]
fn a_chain_whose_end_is_not_proven_says_so() {
    let line = |last: Vec<Point>, complete: bool| {
        let mut rows = vec![waiting("61", 5_000, vec![session("60")]), waiting("60", 20_000, vec![session("51")])];
        rows.extend(last);
        let found = place(&rows, complete);
        assert_eq!(told(&found)[..2], [Some("60"), Some("51")]);
        found.root.map(|root| (root.position, root.rows.len()))
    };
    assert_eq!(line(vec![request("51")], true), Some((WaitPosition::End, 1)));
    assert_eq!(line(vec![], true), Some((WaitPosition::LastKnown, 0)), "the read didn't see it");
    assert_eq!(line(vec![request("51")], false), Some((WaitPosition::LastKnown, 1)));
    let mut unsure = request("51");
    unsure.blocking_status = ActivityBlockingStatus::Unknown;
    assert_eq!(line(vec![unsure], true), Some((WaitPosition::LastKnown, 1)));
    let circle = waiting("51", 1_000, vec![session("61")]);
    assert_eq!(line(vec![circle], true), None, "it has no end");
    let unnamed = waiting("51", 1_000, vec![unnamed()]);
    assert_eq!(line(vec![unnamed], true), None, "the server didn't say whom it waited for");
}

#[test]
fn a_blocker_that_waits_for_two_leads_to_no_single_one() {
    let between = waiting("60", 1, vec![session("51"), session("52")]);
    let rows = [waiting("61", 1, vec![session("60")]), between, request("51"), request("52")];
    let found = place(&rows, true);
    assert_eq!((told(&found), found.waiters), ([Some("60"), None, None], 0));
    let orphaned = transaction("-2", TransactionWaitOwner::Orphaned);
    let rows = [waiting("61", 1, vec![session("60")]), waiting("60", 1, vec![orphaned])];
    assert_eq!(told(&place(&rows, true)), [Some("60"), Some("-2"), Some("-2")]);
    let nameless = [waiting("61", 1, vec![transaction("0", TransactionWaitOwner::Prepared)])];
    assert_eq!(told(&place(&nameless, true)), [Some("0"), None, Some("0")]);
    assert_eq!(told(&place(&[waiting("61", 1, vec![unnamed()])], true)), [None; 3]);
}

#[test]
fn somebody_who_is_blocked_without_a_lock_has_a_place_too() {
    let mut latch = waiting("61", 1, vec![session("51")]);
    latch.waiting_on_lock = None;
    let rows = [latch, request("51")];
    assert_eq!(told(&place(&rows, true)), [Some("51"), None, Some("51")]);
    assert!(Waits::for_locks(&index(&rows), true).groups.is_empty());
}

#[test]
fn the_longest_wait_behind_each_session_stands_for_the_others() {
    let rows = [
        waiting("60", 40, vec![session("51")]),
        waiting("61", 90, vec![session("51")]),
        waiting("62", 10, vec![session("52")]),
    ];
    let index = index(&rows);
    let found = |known: &str| -> Vec<_> {
        let keys = longest_of_each(&index, true, waits_for_lock, |row| row.key.session.id == known);
        keys.into_iter().map(|key| key.session.id.as_str()).collect()
    };
    assert_eq!(found("none"), ["61", "62"]);
    assert_eq!(found("60"), ["62"], "session 60 already stands for the first group");
}

#[test]
fn the_count_of_the_server_wins_over_the_names_only_if_it_is_larger() {
    let waiters = |count: u32| {
        let rows = [
            waiting("61", 5_000, vec![session("60")]),
            waiting("60", 9_000, vec![session("51")]),
            waited_for(idle("51", "9001"), count, 40_000),
        ];
        let found = place(&rows, true);
        let root = found.root.unwrap();
        (found.waiters, root.waiters, root.position)
    };
    assert_eq!(waiters(0), (2, 1, WaitPosition::End));
    assert_eq!(waiters(1), (2, 1, WaitPosition::End));
    assert_eq!(waiters(3), (3, 3, WaitPosition::End));
}

/// Those behind the first one are in its count, and in that of the one between them as well.
#[test]
fn the_counts_of_one_chain_are_never_added_up() {
    let rows = [
        waiting("61", 5_000, vec![session("60")]),
        waited_for(waiting("60", 9_000, vec![session("51")]), 5, 7_000),
        waited_for(idle("51", "9001"), 3, 9_000),
    ];
    let group = only(&rows);
    let counted = group.counted().unwrap();
    assert_eq!((counted.at_least, counted.longest_ms), (5, Some(Counter::new(9_000))));
    assert_eq!(group.heads(), [&head("51", Some("9001"))]);
    assert_eq!(group.shown_by().unwrap().key.session.id, "60", "a request that waits shows it better than the head");
}

#[test]
fn whom_a_request_waits_for_can_follow_from_the_others_next_to_it() {
    let mut concluded = waiting("60", 9_000, vec![session("51")]);
    concluded.blocking_status = ActivityBlockingStatus::Concluded;
    let rows = [concluded, idle("51", "9001")];
    assert_eq!(position(&only(&rows), "60"), WaitPosition::Waits);
    let index = index(&rows);
    let behind_40 = head("40", None);
    let request = &rows[0].key;
    let first_seen_at = &culprit_model::UtcInstant::parse("2026-11-13T11:00:00Z").unwrap();
    let case = OpenCase {
        id: (),
        request,
        head: Some(&behind_40),
        queue: None,
        first_seen_at,
        last_shown_by: Some(request),
        last_shown_ms_ago: 60_000,
    };
    assert!(Waits::for_locks(&index, true).exclude(&case), "it waits for somebody else");
}

/// The count names nobody, so the incident shows the request that stands for all of them.
#[test]
fn a_count_without_names_needs_a_request_of_this_database_that_is_surely_the_one() {
    let groups = |row: Point, is_established: bool| {
        let rows = [stands_for(row, 400)];
        let index = ActivityIndex::with_authority(&rows, |_| is_established).unwrap();
        Waits::for_locks(&index, true).groups.len()
    };
    assert_eq!((groups(request("60"), true), groups(request("60"), false)), (1, 0), "two sessions had this number");
    assert_eq!(groups(Point { scope: ActivityScopeBasis::OtherDatabase, ..request("60") }, true), 0);
}

/// Only the key of an idle session has a transaction. The server's own name of it stays when the session goes on.
#[test]
fn a_head_that_runs_something_again_in_its_transaction_is_still_the_same() {
    let mut idle = idle("51", "9001");
    idle.key.transaction = Some("2026-11-13T10:59:00Z".into());
    let before = only(&[waiting("60", 1, vec![session("51")]), idle]).heads()[0].clone();
    assert_eq!(before, head("51", Some("9001")));
    let busy = |transaction: &str| [waiting("60", 1, vec![session("51")]), in_transaction(request("51"), transaction)];
    assert!(only(&busy("9001")).may_wait_for(&before));
    assert!(!only(&busy("9002")).may_wait_for(&before));
}
