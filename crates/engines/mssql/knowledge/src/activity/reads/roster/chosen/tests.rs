use super::*;
use crate::activity::reads::IdentityDetail;
use crate::activity::reads::held::fixture::{healthy, idle, metadata, with_session};
use crate::activity::reads::roster::fixture::without_transactions;
use crate::activity::reads::roster::{AT, DATABASE, MOST_ENTRIES, REQUESTS, SESSIONS, query};
use crate::row::replace;
use culprit_model::coverage::{UnfitRow, UnreadAnswer};

const LOGIN: &str = "2020-01-01T07:00:00.1533333";
const STARTED: &str = "2020-01-01T07:58:00.3066667";
const CLOCK: &str = "2020-01-01T08:00:00";
const HERE: i64 = 7;

/// The answer with these entries and with the transactions `(session, begin)`, which all have work in this database.
fn answer(sessions: &[String], requests: &[String], transactions: &[(u16, &str)]) -> NativeRow {
    let list = |entries: &[String]| Val::Text(entries.iter().map(|entry| format!("{entry};")).collect());
    let of_each = |entry: &dyn Fn(usize, &(u16, &str)) -> String| {
        Val::Text(transactions.iter().enumerate().map(|(id, open)| entry(id + 100, open)).collect())
    };
    NativeRow::of(&[
        (AT, Val::Text(CLOCK.into())),
        (DATABASE, Val::Int(HERE)),
        (SESSIONS, list(sessions)),
        (REQUESTS, list(requests)),
        ("session_transactions", of_each(&|id, (session, _)| format!("{session},{id},1;"))),
        ("begun_transactions", of_each(&|id, (_, begun)| format!("{id},{begun};"))),
        ("database_transactions", of_each(&|id, _| format!("{id},{HERE},0;"))),
        ("refused_transactions", Val::Null),
    ])
}

fn session(number: u16, database: i64, open_transactions: u8) -> String {
    format!("{number},{database},{open_transactions},{LOGIN},sleeping")
}

/// A request with whom and what it waits for, since when, and how long it has run.
fn request(session: u16, database: i64, (blocker, wait, wait_ms): (i64, &str, i64), elapsed_ms: i64) -> String {
    format!("{session},0,{database},{blocker},{wait},{wait_ms},{elapsed_ms},{STARTED},running,0,2")
}

const RUNS: (i64, &str, i64) = (0, "", 0);

/// The same request with so many pages of memory for its queries.
fn with_pages(request: String, pages: i64) -> String {
    let [group, _, request] = request.rsplitn(3, ',').collect::<Vec<_>>()[..] else { panic!("{request}") };
    format!("{request},{pages},{group}")
}

fn order(roster: &Roster, most: usize) -> Vec<u16> {
    roster.choose(most).actors.iter().map(|actor| actor.session.number).collect()
}

/// The numbers are against the order, so a poll that sorts by them alone fails here.
#[test]
fn whoever_holds_others_up_comes_first_and_quiet_sessions_last() {
    let elsewhere = HERE + 1;
    let sessions = [90, 80, 70, 71, 60, 61, 50, 51, 40, 41, 42, 30]
        .map(|number| session(number, HERE, u8::from((40..50).contains(&number))));
    let requests = [
        request(80, HERE, (90, "LCK_M_X", 5), 100_000),
        request(70, HERE, (90, "LCK_M_X", 900), 1_000),
        request(71, HERE, (-2, "LCK_M_X", 800), 1_000),
        request(61, HERE, (0, "WRITELOG", 1), 9_000),
        request(60, HERE, (60, "CXPACKET", 1), 8_000),
        request(51, HERE, RUNS, 7_000),
        request(50, HERE, RUNS, 6_000),
        request(90, HERE, RUNS, 1),
    ];
    let late = "2020-01-01T07:59:00";
    let transactions = [(41, late), (40, "2020-01-01T07:50:00")];
    let read = Roster::read(&answer(&sessions, &requests, &transactions), true).unwrap();
    assert_eq!(order(&read, 100), [90, 70, 71, 80, 61, 60, 51, 50, 40, 41, 42, 30]);
    assert_eq!(order(&read, 3), [90, 70, 71]);
    let instance = Roster::read(&answer(&sessions, &requests, &transactions), false).unwrap();
    assert_eq!(order(&instance, 100), order(&read, 100));
    assert_eq!(instance.choose(100).in_scope, 12);
    // Whoever holds up a request in another database matters as much, once it belongs to the poll itself.
    let requests = [request(30, elsewhere, (42, "LCK_M_X", 5), 5), request(50, HERE, RUNS, 5)];
    let read = Roster::read(&answer(&sessions, &requests, &transactions), true).unwrap();
    assert_eq!(order(&read, 2), [42, 50]);
}

/// Whoever has the memory that somebody waits for can run nothing long and hold up nobody by a lock.
#[test]
fn those_with_the_most_memory_are_shown_while_somebody_waits_for_some() {
    let sessions = [50, 51, 52, 53, 60, 61].map(|number| session(number, HERE, 0));
    let polled = |wait: &str| {
        let requests = [
            request(50, HERE, (51, "LCK_M_X", 900), 1_000),
            request(51, HERE, RUNS, 1),
            with_pages(request(52, HERE, RUNS, 2), 10),
            with_pages(request(53, HERE, RUNS, 3), 900),
            request(60, HERE, RUNS, 9_000),
            request(61, HERE, (0, wait, 500), 500),
        ];
        order(&Roster::read(&answer(&sessions, &requests, &[]), true).unwrap(), 100)
    };
    assert_eq!(polled("RESOURCE_SEMAPHORE"), [51, 53, 52, 50, 61, 60]);
    assert_eq!(polled("RESOURCE_SEMAPHORE_QUERY_COMPILE"), [51, 50, 61, 60, 53, 52], "that is another memory");
}

#[test]
fn a_crowd_with_memory_leaves_room_for_the_others() {
    let everybody = 1..=60_u16;
    let sessions: Vec<_> = everybody.clone().chain([90]).map(|number| session(number, HERE, 0)).collect();
    let with_memory = everybody.map(|number| with_pages(request(number, HERE, RUNS, 1), i64::from(number)));
    let waiter = request(90, HERE, (0, "RESOURCE_SEMAPHORE", 500), 500);
    let requests: Vec<_> = with_memory.chain([waiter]).collect();
    let shown = order(&Roster::read(&answer(&sessions, &requests, &[]), true).unwrap(), 40);
    let largest: Vec<_> = (0..MOST_WITH_MEMORY).map(|place| 60 - place as u16).collect();
    assert_eq!((&shown[..MOST_WITH_MEMORY], shown[MOST_WITH_MEMORY]), (&largest[..], 90));
}

/// Everybody else would be out of a list that holds fewer than wait for one lock.
#[test]
fn a_crowd_of_one_kind_leaves_places_for_the_first_of_the_others() {
    let first = FIRST_OF_EACH_KIND as u16;
    let (crowd, running, holding) = (1..=300_u16, 400..400 + 2 * first, 600..600 + 2 * first);
    let sessions = crowd.clone().chain(running.clone()).chain([900]).map(|number| session(number, HERE, 0));
    let sessions: Vec<_> = sessions.chain(holding.clone().map(|number| session(number, HERE, 1))).collect();
    let mut requests: Vec<_> = crowd.map(|number| request(number, HERE, (900, "LCK_M_X", 5), 5)).collect();
    requests.extend(running.clone().map(|number| request(number, HERE, RUNS, i64::from(number))));
    let read = Roster::read(&answer(&sessions, &requests, &[]), true).unwrap();
    let shown = order(&read, 200);
    let of = |kind: &std::ops::Range<u16>| shown.iter().filter(|number| kind.contains(number)).count();
    assert_eq!((shown[0], of(&running), of(&holding)), (900, first.into(), first.into()));
    assert!((400 + first..400 + 2 * first).all(|longest| shown.contains(&longest)));
    // A request that has run for long keeps its place although it only began to wait a moment ago.
    requests[299] = request(300, HERE, (900, "LCK_M_X", 1), 9_000_000);
    assert!(order(&Roster::read(&answer(&sessions, &requests, &[]), true).unwrap(), 200).contains(&300));
    requests[299] = request(300, HERE, (900, "LCK_M_X", 1), 5);
    assert!(!order(&Roster::read(&answer(&sessions, &requests, &[]), true).unwrap(), 200).contains(&300));
}

/// Of two that are alike in everything else, the older transaction comes first, also among those that run.
#[test]
fn equal_requests_are_in_the_order_of_their_transactions() {
    let sessions = [50, 51, 52].map(|number| session(number, HERE, 1));
    let requests = [50, 51, 52].map(|number| request(number, HERE, RUNS, 5));
    let transactions = [(51, "2020-01-01T07:59:00"), (52, "2020-01-01T07:50:00")];
    assert_eq!(order(&Roster::read(&answer(&sessions, &requests, &transactions), true).unwrap(), 9), [52, 51, 50]);
}

#[test]
fn the_poll_of_a_database_shows_everybody_who_has_to_do_with_it() {
    use ActivityScopeBasis::{BlockingReference, RequestDatabase, SessionDatabase, TransactionDatabase};
    let elsewhere = HERE + 1;
    let sessions = [
        session(50, elsewhere, 0),
        session(51, HERE, 0),
        session(52, elsewhere, 1),
        session(53, elsewhere, 0),
        session(54, elsewhere, 0),
        session(55, elsewhere, 0),
        session(56, elsewhere, 0),
        session(57, HERE, 1),
    ];
    let requests = [
        request(50, HERE, (53, "LCK_M_X", 5), 5),
        request(55, elsewhere, (54, "LCK_M_X", 5), 5),
        request(51, elsewhere, RUNS, 5),
    ];
    // Session 56 has ended its transaction, although the other view still shows it.
    let answer = answer(&sessions, &requests, &[(52, STARTED), (56, STARTED), (57, STARTED)]);
    let roster = Roster::read(&answer, true).unwrap();
    let chosen = roster.choose(100);
    let mut shown: Vec<_> = chosen.actors.iter().map(|actor| (actor.session.number, actor.scope)).collect();
    shown.sort_by_key(|(number, _)| *number);
    let expected = [
        (50, RequestDatabase),
        (51, SessionDatabase),
        (52, TransactionDatabase),
        (53, BlockingReference),
        (57, TransactionDatabase),
    ];
    assert_eq!(shown, expected);
    assert_eq!((chosen.in_scope, chosen.is_cut_off), (5, false));
    let counted =
        CountedSessions { waiting_for_lock: None, waiting: Some(1), running: Some(1), idle_in_transaction: Some(2) };
    assert_eq!(chosen.counted, counted);
    // Without the transactions nobody knows who else has one here.
    let roster = Roster::read(&without_transactions(&answer), true).unwrap();
    assert!(matches!(roster.unread_transactions(), Some(UnreadAnswer::Refused(_))));
    let chosen = roster.choose(100);
    assert_eq!((chosen.in_scope, chosen.counted.idle_in_transaction), (4, None));
}

#[test]
fn the_second_statement_gets_a_one_for_each_chosen_session() {
    let sessions = [3, 6, 1].map(|number| session(number, HERE, 0));
    let read = Roster::read(&answer(&sessions, &[], &[]), true).unwrap();
    assert_eq!(read.choose(100).parameter(), "101001");
    let cut = read.choose(2);
    assert_eq!((cut.parameter().as_str(), cut.in_scope, cut.is_cut_off), ("101", 3, true));
    let nobody = Roster::read(&answer(&[], &[], &[]), true).unwrap();
    assert_eq!((nobody.choose(100).parameter().as_str(), nobody.choose(100).is_cut_off), ("", false));
}

/// SQL Server has no more sessions than that, but one of them can have several requests.
#[test]
fn a_list_that_reached_its_limit_is_named_as_incomplete() {
    let sessions = [session(50, HERE, 0)];
    let requests =
        |count| (0..count).map(|id| format!("50,{id},{HERE},0,,0,5,{STARTED},running,0,2")).collect::<Vec<_>>();
    for (count, is_cut_off) in [(MOST_ENTRIES, false), (MOST_ENTRIES + 1, true)] {
        let read = Roster::read(&answer(&sessions, &requests(count), &[]), true).unwrap();
        assert_eq!(read.choose(count).is_cut_off, is_cut_off);
    }
}

#[test]
fn a_damaged_list_of_sessions_or_requests_is_no_poll() {
    let whole = answer(&[session(50, HERE, 0)], &[request(50, HERE, RUNS, 5)], &[]);
    assert!(Roster::read(&whole, true).is_ok());
    for (column, damaged) in [
        (SESSIONS, Val::Text("50,7,0".into())),
        (SESSIONS, Val::Text("50,7,0,yesterday,sleeping;".into())),
        (SESSIONS, Val::Null),
        (REQUESTS, Val::Text("50,0,7;".into())),
        (REQUESTS, Val::Text(format!("50,0,7,x,,0,0,{STARTED},running,0,2;"))),
        (REQUESTS, Val::Null),
        (DATABASE, Val::Null),
        (AT, Val::Null),
    ] {
        assert!(Roster::read(&replace(&whole, &[(column, damaged.clone())]), true).is_err(), "{column}: {damaged:?}");
    }
}

/// SQL Server goes on while it makes its list, so a number can be there twice. That costs one entry and not the poll.
#[test]
fn a_number_that_is_listed_twice_belongs_to_whoever_began_last() {
    let request = |number: u16, started: &str| format!("{number},0,{HERE},0,,0,5,{started},running,0,2");
    let signed_in = |login: &str| format!("50,{HERE},0,{login},running");
    let (before, after) = ("2020-01-01T07:00:00.1000000", "2020-01-01T07:30:00.0000000");
    let of_before = request(50, "2020-01-01T07:10:00.0000000");
    let of_after = request(50, "2020-01-01T07:40:00.0000000");
    let said = |sessions: &[String], requests: &[String]| {
        let read = Roster::read(&answer(sessions, requests, &[]), true).unwrap();
        let known = read.sessions.values().map(|session| session.login.clone().unwrap()).collect::<Vec<_>>();
        let running = read.requests.values().flatten().map(|request| request.started.clone()).collect::<Vec<_>>();
        let unfit = read.unfit_rows().iter().map(|rows| (rows.why, rows.rows)).collect::<Vec<_>>();
        (known, running, unfit)
    };
    let ended = vec![(UnfitRow::EndedSession, 1)];
    for sessions in [[signed_in(before), signed_in(after)], [signed_in(after), signed_in(before)]] {
        let (known, running, unfit) = said(&sessions, &[of_before.clone(), of_after.clone()]);
        assert_eq!((known, running), (vec![after.to_owned()], vec!["2020-01-01T07:40:00.0000000".to_owned()]));
        assert_eq!(unfit, ended);
        let (_, running, unfit) = said(&sessions, std::slice::from_ref(&of_before));
        assert_eq!((running, unfit), (vec![], ended.clone()), "the one who has the number now runs nothing");
    }
    // One session that went on to its next request: the one before is over, and nobody misses it.
    let (_, running, unfit) = said(&[signed_in(before)], &[of_after.clone(), of_before.clone()]);
    assert_eq!((running, unfit), (vec!["2020-01-01T07:40:00.0000000".to_owned()], vec![]));
    let (known, running, unfit) = said(&[signed_in(before), signed_in(before)], &[of_before.clone(), of_before]);
    assert_eq!((known.len(), running.len(), unfit), (1, 1, vec![(UnfitRow::ListedTwice, 2)]));
}

/// What the poll shows if the first statement saw a waiter with its transaction, and the second one these rows.
fn seen_twice(waits_for: i64, second: &[NativeRow]) -> Vec<(NativeRow, Presence)> {
    let transactions = [(42, "2020-01-01T07:58:30"), (55, "2020-01-01T07:30:00")];
    let requests = [request(42, HERE, (waits_for, "LCK_M_X", 40_000), 100_000)];
    let first = answer(&[session(42, HERE, 1), session(55, HERE, 1)], &requests, &transactions);
    let rows = Roster::read(&first, true).unwrap().choose(10).rows(second).unwrap();
    assert_eq!(rows.iter().map(|(row, _)| shown(row, "session_id")).collect::<Vec<_>>(), ["55", "42"]);
    rows
}

fn shown(row: &NativeRow, column: &str) -> String {
    match row.get(column) {
        Some(Val::Int(value)) => value.to_string(),
        Some(Val::Text(value)) => value.clone(),
        other => format!("{other:?}"),
    }
}

fn is_unknown(row: &NativeRow, column: &str) -> bool {
    row.get(column) == Some(&Val::Null)
}

fn waiter() -> NativeRow {
    with_session(&metadata(42), "Running")
}
fn blocker() -> NativeRow {
    with_session(&idle(55), "Sleeping")
}

/// On a replica the redo repeats what the primary has changed, and a query there can hold it up. It runs in a session of
/// SQL Server itself, which the list of sessions doesn't have.
#[test]
fn a_redo_that_waits_for_a_query_is_shown_with_it_and_no_other_work_of_the_server_is() {
    let own = |number, command: &str| {
        let row = [("session_id", Val::Int(number)), ("command", Val::Text(command.into())), ("login_name", Val::Null)];
        replace(&waiter(), &row)
    };
    let waits = |number, blocker, wait| request(number, HERE, (blocker, wait, 40_000), 900_000_000);
    let requests = [
        waits(21, 55, "LCK_M_SCH_M"),
        waits(22, 55, "LCK_M_S"),
        waits(23, 0, "PARALLEL_REDO_WORKER_WAIT_WORK"),
        waits(24, 90, "LCK_M_SCH_M"),
    ];
    let first = answer(&[session(55, HERE, 1)], &requests, &[]);
    let redo = |number| own(number, "PARALLEL REDO TASK");
    let second = [redo(21), own(22, "GHOST CLEANUP"), redo(23), redo(24), blocker()];
    let roster = Roster::read(&first, true).unwrap();
    let chosen = roster.choose(10);
    let rows = chosen.rows(&second).unwrap();
    let sessions: Vec<_> = rows.iter().map(|(row, _)| shown(row, "session_id")).collect();
    assert_eq!(sessions, ["55", "21"], "the query comes first, because it holds the redo up");
    assert!(is_unknown(&rows[1].0, "elapsed_ms"), "a redo runs as long as its database is there");
    assert_eq!(rows[1].1.scope, ActivityScopeBasis::RequestDatabase);
    // If the redo went on in between, nobody can say any more that it was one.
    assert_eq!(chosen.rows(&[blocker()]).unwrap().len(), 1);
    let later = replace(&redo(21), &[("request_generation", Val::Text(CLOCK.into()))]);
    assert_eq!(chosen.rows(&[later, blocker()]).unwrap().len(), 1);
    // A question about the redo finds the same chain.
    let chain = roster.choose_chain(21, 10);
    assert_eq!((chain.chain.iter().copied().collect::<Vec<_>>(), chain.is_cut_off), (vec![21, 55], false));
}

#[test]
fn a_session_that_goes_on_has_the_details_of_the_second_statement() {
    let rows = seen_twice(55, &[waiter(), blocker()]);
    for (row, presence) in &rows {
        assert!(!presence.moved_on && presence.transaction.is_some());
        assert_eq!(shown(row, "session_cpu_ms"), "1000");
    }
    assert_eq!(shown(&rows[1].0, "query_hash"), "0123456789ABCDEF");
}

/// Nobody can say any more who waited for whom if the blocker isn't there.
#[test]
fn whoever_ended_in_between_stays_with_what_the_first_statement_saw() {
    let nobody = replace(&metadata(42), &[("session_id", Val::Null), ("session_generation", Val::Null)]);
    let rows = seen_twice(55, &[with_session(&nobody, "Running")]);
    let [(blocker, about_blocker), (waiter, about_waiter)] = rows.as_slice() else { panic!("two sessions") };
    assert!(about_blocker.moved_on && about_waiter.moved_on);
    assert_eq!(about_blocker.transaction.as_ref().map(|open| open.id.as_str()), Some("101"));
    assert_eq!((shown(blocker, "session_generation"), is_unknown(blocker, "request_id")), (LOGIN.into(), true));
    assert_eq!(
        (shown(waiter, "blocking_session_id"), shown(waiter, "blocker_generation")),
        ("55".into(), LOGIN.into())
    );
    assert_eq!((shown(waiter, "wait_type"), shown(waiter, "wait_ms")), ("LCK_M_X".into(), "40000".into()));
    assert_eq!((shown(waiter, "request_generation"), shown(waiter, "elapsed_ms")), (STARTED.into(), "100000".into()));
    assert_eq!((shown(waiter, "database_name"), shown(waiter, "session_database")), ("shop".into(), "shop".into()));
    for unknown in ["sql_handle", "query_hash", "session_cpu_ms", "login_name", "program_name", "command"] {
        assert!(is_unknown(waiter, unknown) && is_unknown(blocker, unknown), "{unknown}");
    }
}

/// The number of the session belongs to somebody else by now. Neither the name nor the SQL of that one may appear.
#[test]
fn a_number_that_somebody_else_got_never_shows_the_details_of_that_one() {
    let later = [("session_generation", Val::Text("2020-01-01T08:00:00.0100000".into()))];
    let rows = seen_twice(55, &[replace(&waiter(), &later), replace(&blocker(), &later)]);
    for (row, presence) in &rows {
        assert!(presence.moved_on);
        assert_eq!(shown(row, "session_generation"), LOGIN);
        assert!(["login_name", "host_name", "sql_handle", "session_cpu_ms"].iter().all(|name| is_unknown(row, name)));
    }
    assert_eq!(shown(&rows[1].0, "wait_type"), "LCK_M_X");
}

/// The same session, so who it is stays true. Its counters and its SQL belong to the next request.
#[test]
fn a_session_that_began_another_request_keeps_the_first_one_and_only_its_names() {
    let next = [("request_generation", Val::Text("2020-01-01T08:00:00.0100000".into())), ("wait_type", Val::Null)];
    let other = [("request_id", Val::Int(1))];
    let ended = with_session(&idle(42), "Sleeping");
    for second in [replace(&waiter(), &next), replace(&waiter(), &other), ended] {
        let rows = seen_twice(55, &[second, blocker()]);
        let (row, presence) = &rows[1];
        assert!(presence.moved_on && presence.has_request && presence.transaction.is_some());
        assert_eq!((shown(row, "request_id"), shown(row, "request_generation")), ("0".into(), STARTED.into()));
        assert_eq!((shown(row, "wait_type"), shown(row, "login_name")), ("LCK_M_X".into(), "app_user".into()));
        assert!(
            is_unknown(row, "sql_handle") && is_unknown(row, "request_cpu_ms") && is_unknown(row, "last_request_start")
        );
        assert!(!rows[0].1.moved_on);
    }
    // The blocker was idle, and what it runs now isn't what held the others up.
    let rows = seen_twice(55, &[waiter(), with_session(&healthy(55), "Running")]);
    let (row, presence) = &rows[0];
    assert!(
        presence.moved_on && !presence.has_request && is_unknown(row, "request_id") && is_unknown(row, "sql_handle")
    );
    assert_eq!(shown(row, "login_name"), "app_user");
}

/// Others wait for a session that waits by now itself. Its row can't show for whom, but may not hide it either.
#[test]
fn a_session_that_waits_in_a_later_request_is_not_the_known_end_of_a_chain() {
    let next = [("request_generation", Val::Text("2020-01-01T08:00:00.0100000".into()))];
    let now = |waits: &[(&'static str, Val)]| {
        let blocker = with_session(&replace(&replace(&healthy(55), &next), waits), "Running");
        let rows = seen_twice(55, &[waiter(), blocker]);
        assert!(rows[0].1.moved_on && !rows[1].1.waits_unseen, "the one that waits for it is shown with its own wait");
        assert!(is_unknown(&rows[0].0, "blocking_session_id"), "nobody says that the session waited before");
        (rows[0].1.waits_unseen, rows[0].1.has_request)
    };
    let [waits_for, wait] = ["blocking_session_id", "wait_type"];
    for unseen in [(waits_for, Val::Int(77)), (waits_for, Val::Int(-4)), (wait, Val::Text("LCK_M_S".into()))] {
        assert_eq!(now(&[unseen]), (true, true));
    }
    for nobody in [vec![], vec![(waits_for, Val::Int(55)), (wait, Val::Text("CXPACKET".into()))]] {
        assert_eq!(now(&nobody), (false, false), "{nobody:?}");
    }
    // It also ran something before, and that waited for nobody.
    let requests = [request(42, HERE, (55, "LCK_M_X", 40_000), 100_000), request(55, HERE, RUNS, 5)];
    let first = Roster::read(&answer(&[session(42, HERE, 1), session(55, HERE, 1)], &requests, &[]), true).unwrap();
    let later = replace(&replace(&healthy(55), &next), &[(waits_for, Val::Int(77))]);
    let rows = first.choose(10).rows(&[waiter(), with_session(&later, "Running")]).unwrap();
    assert!(rows[0].1.waits_unseen && shown(&rows[0].0, "request_generation") == STARTED);
}

/// The list of requests is read after the list of sessions. If the session isn't there at the end, what began after the
/// clock can be somebody else's.
#[test]
fn work_that_began_after_the_clock_is_shown_only_for_a_session_that_is_still_there() {
    let after = "2020-01-01T08:00:00.0000001";
    let requests: Vec<_> = [0, 1].iter().map(|id| format!("42,{id},{HERE},0,,0,5,{after},running,0,2")).collect();
    let first = |begun| Roster::read(&answer(&[session(42, HERE, 1)], &requests, &[(42, begun)]), true).unwrap();
    let nobody = replace(&metadata(42), &[("session_id", Val::Null)]);
    for (begun, is_its_own) in [(CLOCK, true), (after, false)] {
        let rows = first(begun).choose(10).rows(&[with_session(&nobody, "Running")]).unwrap();
        let [(row, presence)] = rows.as_slice() else { panic!("one session, once") };
        assert!(is_unknown(row, "request_id") && presence.moved_on);
        assert_eq!(presence.transaction.is_some(), is_its_own, "{begun}");
    }
    let begins =
        |id| replace(&waiter(), &[("request_id", Val::Int(id)), ("request_generation", Val::Text(after.into()))]);
    let rows = first(after).choose(10).rows(&[begins(0), begins(1)]).unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|(row, presence)| {
        optional_text(row, "request_generation").unwrap().is_some()
            && !presence.moved_on
            && presence.transaction.is_some()
    }));
}

/// SQL Server resets a pooled session before its next login. A request can't be shown for a session without a login.
#[test]
fn a_session_that_is_being_reset_has_no_request() {
    let first = [format!("42,{HERE},0,{LOGIN},Dormant")];
    let read = Roster::read(&answer(&first, &[request(42, HERE, RUNS, 5)], &[]), true).unwrap();
    let nobody = replace(&metadata(42), &[("session_id", Val::Null)]);
    let rows = read.choose(10).rows(&[with_session(&nobody, "Running")]).unwrap();
    let [(row, _)] = rows.as_slice() else { panic!("one session") };
    assert!(is_unknown(row, "request_id"));
}

#[test]
fn a_database_has_its_name_from_any_row_that_knows_it() {
    let master = [("session_database_id", Val::Int(1)), ("session_database_name", Val::Text("master".into()))];
    let first = answer(&[session(42, 1, 0), session(55, 1, 0), session(60, 2, 0)], &[], &[]);
    let read = Roster::read(&first, false).unwrap();
    let rows = read.choose(10).rows(&[replace(&with_session(&idle(42), "Sleeping"), &master)]).unwrap();
    let names: Vec<_> = rows.iter().map(|(row, _)| row.get("session_database_name").cloned().unwrap()).collect();
    assert_eq!(names, [Val::Text("master".into()), Val::Text("master".into()), Val::Null]);
}

/// Sorts, hash and merge joins and groups need workspace memory. A poll that asks for some waits behind the very queries
/// that have it.
#[test]
fn neither_statement_of_a_poll_or_of_a_lock_wait_asks_for_workspace_memory() {
    use crate::activity::reads::{held::blocking::output_context, page_server_reads::Availability, sql};
    let page_server_reads = Availability::Unknown;
    for identity in [IdentityDetail::Endpoint, IdentityDetail::AzureDatabase] {
        for statement in [
            query(Some(identity)),
            query(None),
            sql::chosen_sessions(identity, page_server_reads),
            output_context::statement(identity, page_server_reads),
        ] {
            for costly in ["ORDER BY", "GROUP BY", "DISTINCT", "OVER(", "MERGE JOIN", "HASH", " UNION "] {
                assert!(!statement.contains(costly), "{costly} in {statement}");
            }
        }
        let details = sql::chosen_sessions(identity, page_server_reads);
        assert!(details.contains(sql::LOOP_JOINS_ONLY) && details.contains("SUBSTRING(@P3,s.session_id,1)='1'"));
    }
}
