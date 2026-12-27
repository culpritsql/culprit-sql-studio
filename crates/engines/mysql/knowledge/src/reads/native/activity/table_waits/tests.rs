use super::super::{
    row_waits::tests::{self as of_rows, MARIADB, Polled, has_a_transaction, poll, server, session},
    test_support::row_with,
};
use super::*;
use crate::{
    innodb_transactions::gaps::EarlierPolls,
    lock_capture::queues::MAX_AHEAD,
    reads::session::{Rec, Value},
};
use culprit_protocol::CollectionStop;

const WAITS: &str = "Waiting for table metadata lock";

/// A statement that has waited for a table for so many seconds, as far as the process list can say.
fn waits(session: u64, statement: &str, seconds: u64) -> Rec {
    let event = format!("statement/sql/{statement}");
    let elapsed = seconds * 1_000_000_000_000;
    let fields = [
        ("state", WAITS.into()),
        ("seconds", seconds.into()),
        ("elapsed_ps", elapsed.into()),
        ("statement_event", event.as_str().into()),
    ];
    row_with(session, "Query", true, &fields)
}

/// A line of the server's answer about a lock on this table.
fn on(table: &str, session: u64, mode: &str, status: &str) -> Rec {
    Rec::from_values(vec![
        ("listed", "YES".into()),
        ("session", session.into()),
        ("thread", (100 + session).into()),
        ("resource", "TABLE".into()),
        ("object", table.into()),
        ("mode", mode.into()),
        ("status", status.into()),
    ])
}

fn items(session: u64, mode: &str, status: &str) -> Rec {
    on("shop.items", session, mode, status)
}

/// The server has this session in no line of its list, or it has no list at all.
fn without(session: Option<u64>) -> Rec {
    let nothing = |name| (name, Value::Null);
    items(session.unwrap_or_default(), "", "").with_fields(&[
        ("listed", if session.is_some() { "YES" } else { "NO" }.into()),
        nothing("resource"),
        nothing("object"),
        nothing("mode"),
        ("status", if session.is_some() { "UNLISTED".into() } else { Value::Null }),
    ])
}

fn ask(version: &str, rows: Vec<Rec>, answers: Vec<Result<Vec<Rec>>>) -> Polled {
    poll(&server(version, true), &mut EarlierPolls::default(), rows, answers)
}

/// The most common stop of a whole application: the `ALTER` isn't to blame, but it's why everybody else waits.
#[test]
fn everybody_waits_for_the_change_and_the_change_for_whoever_forgot_a_transaction() {
    for version in ["8.4.11", "5.7.44", MARIADB] {
        let crowd = 3..=80;
        let rows = crowd
            .clone()
            .map(|id| waits(id, "select", 90 - id))
            .chain([has_a_transaction(1), waits(2, "alter_table", 4_000)]);
        let mut answer = vec![items(1, "SHARED_READ", "GRANTED"), items(2, "SHARED_UPGRADABLE", "GRANTED")];
        answer.push(items(2, "EXCLUSIVE", "PENDING"));
        answer.extend(crowd.clone().map(|id| items(id, "SHARED_READ", "PENDING")));
        let polled = ask(version, rows.collect(), vec![Ok(answer)]);
        assert_eq!((polled.owners(2), polled.status(2)), ([session(1)].as_slice(), ActivityBlockingStatus::Known));
        for id in crowd {
            assert_eq!(polled.owners(id), [session(2)], "{version}: {id}");
            assert_eq!((polled.status(id), polled.place(id)), (ActivityBlockingStatus::Known, "shop.items"));
        }
        let lock = polled.rows[polled.at(3)].wait.as_ref().unwrap().resources.as_ref().unwrap()[0].clone();
        assert_eq!((lock.resource.as_deref(), lock.mode.as_deref()), (Some("METADATA"), Some("SHARED_READ")));
        let [(_, parameters, _)] = polled.asked.as_slice() else { panic!("{version}: one query for everybody") };
        assert!(parameters.is_empty() && polled.unread.is_empty(), "{version}");
    }
}

/// The process list counts from the start of the statement, and a change of a table can copy rows for an hour first.
#[test]
fn how_long_somebody_waits_is_only_said_of_statements_that_take_their_locks_first() {
    let waited = |statement: &str, state: &str| {
        let row = waits(3, statement, 4_000).with_fields(&[("state", state.into())]);
        let polled = ask("8.4.11", vec![row], vec![Ok(vec![without(Some(3))])]);
        polled.rows[0].wait.as_ref().unwrap().elapsed_ms.map(Counter::get)
    };
    for statement in ["select", "update", "truncate", "drop_table"] {
        assert_eq!(waited(statement, WAITS), Some(4_000_000), "{statement}");
    }
    for statement in ["alter_table", "create_index", "optimize", "call_procedure"] {
        assert_eq!(waited(statement, WAITS), None, "{statement}");
    }
    assert_eq!(waited("update", "Waiting for commit lock"), None, "it wrote its rows before");
}

#[test]
fn whoever_the_server_does_not_list_says_so_and_nobody_else_does() {
    let rows = || vec![waits(3, "select", 60), waits(4, "alter_table", 60), has_a_transaction(1)];
    let marker = || ActivityWaitOwner::Unknown { native_id: WAITS.into(), reason: UnknownWaitOwner::NotListed };
    let nobody = |polled: &Polled, id| {
        assert_eq!((polled.owners(id), polled.status(id)), ([].as_slice(), ActivityBlockingStatus::Unknown));
    };

    // The instrument is off.
    let polled = ask("5.7.44", rows(), vec![Ok(vec![without(None)])]);
    assert_eq!((polled.owners(3), polled.owners(4)), ([marker()].as_slice(), [marker()].as_slice()));
    let refusal = UnreadAnswer::Refused(Box::new(metadata_locks_not_listed()));
    assert_eq!(polled.unread, [refusal]);

    // Somebody turned it on after the change had begun to wait.
    let answer = vec![items(3, "SHARED_READ", "PENDING"), without(Some(4))];
    let polled = ask("5.7.44", rows(), vec![Ok(answer)]);
    nobody(&polled, 3);
    assert_eq!((polled.place(3), polled.owners(4)), ("shop.items", [marker()].as_slice()));
    assert_eq!(polled.unread, []);

    // The question failed, or its answer has nothing about them. Neither says that the server doesn't list them.
    let failed = ask("8.4.11", rows(), vec![Err(CollectionStop::TimedOut.error())]);
    assert_eq!(failed.unread, [UnreadAnswer::Stopped(CollectionStop::TimedOut)]);
    let empty = ask("8.4.11", rows(), vec![Ok(vec![items(9, "SHARED_READ", "GRANTED")])]);
    for polled in [failed, empty] {
        nobody(&polled, 3);
        nobody(&polled, 4);
    }
}

/// Some wait for a table and others for a row. Neither question hides why the other one has no answer.
#[test]
fn a_poll_says_of_each_question_why_it_has_no_answer() {
    let over = || Err(CollectionStop::QueryLimit.error());
    let refusal = UnreadAnswer::Refused(Box::new(metadata_locks_not_listed()));
    let limit = UnreadAnswer::Stopped(CollectionStop::QueryLimit);
    let rows = vec![waits(3, "select", 60), of_rows::waits(4, 5_000)];
    let polled = ask("5.7.44", rows, vec![Ok(vec![without(None)]), over()]);
    assert_eq!(polled.unread, [refusal, limit.clone()]);
    assert_eq!((polled.owners(3).len(), polled.owners(4).len()), (1, 0));

    // All of that at once would be one query more than a poll may send. The ten who waited longest keep their names.
    let rows = (11..=30).map(|id| of_rows::waits(id, 60_000 - id)).chain([waits(3, "select", 60)]);
    let of_the_table = vec![items(1, "EXCLUSIVE", "GRANTED"), items(3, "SHARED_READ", "PENDING")];
    let first = (11..=20).map(|id| of_rows::behind(400 + id, 90 + id, false, "opaque")).collect();
    let polled = ask("8.4.11", rows.collect(), vec![Ok(of_the_table), Ok(first), over()]);
    assert_eq!((polled.owners(3), polled.owners(20)), ([session(1)].as_slice(), [session(110)].as_slice()));
    assert_eq!((polled.owners(21), polled.status(21)), ([].as_slice(), ActivityBlockingStatus::Unknown));
    assert_eq!((polled.asked.len(), polled.unread), (3, vec![limit]));
}

#[test]
fn a_change_behind_many_transactions_names_those_that_have_been_open_longest() {
    let transactions = (1..=40).map(|id| has_a_transaction(id).with_fields(&[("transaction_ms", (id * 1_000).into())]));
    let rows = transactions.chain([waits(50, "alter_table", 60)]);
    let answer = (1..=40).map(|id| items(id, "SHARED_WRITE", "GRANTED")).chain([items(50, "EXCLUSIVE", "PENDING")]);
    let polled = ask("8.4.11", rows.collect(), vec![Ok(answer.collect())]);
    assert_eq!(polled.owners(50), (25..=40).rev().map(session).collect::<Vec<_>>());
    assert_eq!((MAX_AHEAD, polled.status(50)), (16, ActivityBlockingStatus::Unknown), "there are others");
}

/// MariaDB lists a lock as the one that the session asked for first, so it doesn't say whether this one is in the way.
#[test]
fn whoever_is_only_the_last_one_left_is_called_a_candidate() {
    let rows = vec![waits(3, "update", 60), has_a_transaction(1)];
    let answer = vec![items(1, "SHARED_UPGRADABLE", "GRANTED"), items(3, "SHARED_WRITE", "PENDING")];
    let polled = ask(MARIADB, rows, vec![Ok(answer)]);
    assert_eq!((polled.owners(3), polled.status(3)), ([session(1)].as_slice(), ActivityBlockingStatus::OnlyCandidate));
}

#[test]
fn a_short_wait_for_a_table_is_not_worth_a_query_and_a_wait_for_a_table_lock_has_no_list() {
    assert!(ask("8.4.11", (3..=6).map(|id| waits(id, "select", 0)).collect(), vec![]).asked.is_empty());
    let table_lock = waits(3, "select", 60).with_fields(&[("state", "Waiting for table level lock".into())]);
    assert!(ask("8.4.11", vec![table_lock], vec![]).asked.is_empty());
    let crowd = (3..=7).map(|id| waits(id, "select", 0)).collect();
    assert_eq!(ask("8.4.11", crowd, vec![Ok(vec![without(None)])]).asked.len(), 1);
}
