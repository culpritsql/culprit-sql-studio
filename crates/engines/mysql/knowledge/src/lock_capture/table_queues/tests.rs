use super::{super::tests::listed, *};
use crate::reads::session::{Rec, Value};

const VERSIONS: [&str; 3] = ["8.4.6", "5.7.44", "10.6.24-MariaDB"];

fn on(rows: Vec<Rec>) -> Vec<Rec> {
    rows.into_iter().map(|row| row.with_fields(&[("listed", "YES".into())])).collect()
}

fn nobody(listed: &str) -> Rec {
    let nothing = ["session", "thread", "resource", "object", "mode", "status"].map(|name| (name, Value::Null));
    Rec::from_values(nothing.into_iter().chain([("listed", listed.into())]).collect())
}

/// The sessions that everybody waits for. The thread of a session is its number and 100.
fn queues(rows: Vec<Rec>, version: &str) -> TableQueues {
    let waiting = (100..1_000).collect();
    let rank = |thread: u64| if thread == 109 { 0 } else { thread };
    decode(&on(rows), Flavor::of_version(version), version, &waiting, rank).unwrap().unwrap()
}

fn ahead(wait: &TableWait) -> Vec<(u64, bool)> {
    wait.ahead.iter().map(|one| (one.thread.unwrap() - 100, one.waits_too)).collect()
}

/// A transaction that somebody left open, an `ALTER` that waits for it, and a crowd behind the `ALTER`.
#[test]
fn the_crowd_waits_for_the_change_and_the_change_for_the_transaction() {
    for version in VERSIONS {
        let mut rows = vec![listed(1, "SHARED_READ", "GRANTED"), listed(2, "SHARED_UPGRADABLE", "GRANTED")];
        rows.push(listed(2, "EXCLUSIVE", "PENDING"));
        rows.extend((3..500).map(|session| listed(session, "SHARED_READ", "PENDING")));
        rows.push(listed(500, "SHARED_WRITE", "PENDING"));
        let queues = queues(rows, version);
        assert_eq!((queues.waits.len(), queues.cut, queues.unlisted.len()), (499, false, 0), "{version}");
        for (thread, wait) in &queues.waits {
            let expected = if *thread == 102 { (1, false) } else { (2, true) };
            assert_eq!((ahead(wait), wait.proof), (vec![expected], Some(Proof::Listed)), "{version}: {thread}");
            assert_eq!(wait.object.as_deref(), Some("shop.items"), "{version}");
        }
        let place = &queues.waits[&102].place;
        assert!(queues.waits.values().all(|wait| wait.place == *place), "{version}: all of them wait for one table");
    }
}

#[test]
fn of_many_who_have_the_lock_the_first_ones_by_rank_are_named_and_one_more_shows_that_there_are_others() {
    let mut rows: Vec<_> = (1..=40).map(|session| listed(session, "SHARED_WRITE", "GRANTED")).collect();
    rows.push(listed(50, "EXCLUSIVE", "PENDING"));
    let wait = &queues(rows, "8.4.6").waits[&150];
    let named = ahead(wait);
    assert_eq!((named.len(), &named[..3]), (MAX_AHEAD + 1, &[(9, false), (1, false), (2, false)][..]));
}

#[test]
fn whoever_may_only_be_in_the_way_is_named_if_nobody_else_can_be() {
    let version = "11.8.9-MariaDB";
    let update = || listed(5, "SHARED_WRITE", "PENDING");
    let alone = &queues(vec![listed(6, "SHARED_UPGRADABLE", "GRANTED"), update()], version).waits[&105];
    assert_eq!((ahead(alone), alone.proof), (vec![(6, false)], Some(Proof::OnlyCandidate)));

    let dump = listed(7, "SHARED_READ_ONLY", "GRANTED");
    let beside = &queues(vec![listed(6, "SHARED_UPGRADABLE", "GRANTED"), dump, update()], version).waits[&105];
    assert_eq!((ahead(beside), beside.proof), (vec![(7, false)], Some(Proof::Unclear)));

    let nobody = &queues(vec![update()], version).waits[&105];
    assert_eq!((ahead(nobody), nobody.proof, nobody.object.as_deref()), (vec![], None, Some("shop.items")));
}

/// Whoever opens flushed tables has a lock on each, and waits for the one that somebody still has open.
#[test]
fn whoever_waits_for_one_of_several_flushed_tables_is_told_which_one() {
    let on = |object: &str, session, mode, status| {
        listed(session, mode, status).with_fields(&[("resource", "TABLE FLUSH".into()), ("object", object.into())])
    };
    let rows = vec![
        on("shop.items", 1, "OPENED", "GRANTED"),
        on("shop.items", 2, "FLUSH", "PENDING"),
        on("shop.customers", 3, "OPEN", "PENDING"),
        on("shop.items", 3, "OPEN", "PENDING"),
    ];
    let queues = queues(rows, "8.4.6");
    let told = |thread| (ahead(&queues.waits[&thread]), queues.waits[&thread].object.as_deref());
    assert_eq!((told(102), told(103)), ((vec![(1, false)], None), (vec![(1, false)], Some("shop.items"))));
}

/// The server says it itself: its instrument is off, or it shows a session that waits and has no request of it in the list.
#[test]
fn only_the_server_says_that_a_lock_is_not_in_its_list() {
    let read = |rows: Vec<Rec>| {
        let version = "5.7.44";
        decode(&rows, Flavor::of_version(version), version, &BTreeSet::from([105]), |thread| thread).unwrap()
    };
    assert!(read(vec![nobody("NO")]).is_none());
    let nothing = read(vec![nobody("YES")]).unwrap();
    assert!(nothing.waits.is_empty() && nothing.unlisted.is_empty() && !nothing.cut);
    let before =
        nobody("YES").with_fields(&[("session", 5u64.into()), ("thread", 105u64.into()), ("status", UNLISTED.into())]);
    assert_eq!(read(vec![before]).unwrap().unlisted, BTreeSet::from([105]));
    let version = VERSIONS[0];
    let no_answer: [Rec; 0] = [];
    assert!(decode(&no_answer, Flavor::Mysql, version, &BTreeSet::new(), |thread| thread).is_err());
}

#[test]
fn the_statement_asks_every_server_for_the_list_and_for_whoever_it_lacks() {
    for version in VERSIONS {
        let sql = sql(Flavor::of_version(version), version);
        assert!(sql.starts_with("/* culprit */ SELECT i.listed,") && !sql.contains('?'), "{version}");
        assert!(sql.contains("'Waiting for table metadata lock'") && !sql.contains("table level lock"), "{version}");
        assert!(sql.contains(&format!("ORDER BY status LIMIT {MAX_ROWS}")), "{version}");
    }
}
