//! One database that the collector observes twice: on the server that takes its writes, and on a copy that only answers
//! reads. Each of them has its own requests and its own incidents.

use super::own_server_hours::{BEGINS_BEFORE, FAILS, Log, SLOW, about, incidents, recorded};
use super::scripted_chain::{Chain, Holder, Member, Sent, State};
use super::scripted_server::{Collector, Delivered, Owner, Row, Server, Wait, parsed, string};
use super::shard;
use super::short_waits::{OVER_THE_LIMIT_MS, PAGES, QUIET_POLLS, settled};
use chrono::TimeDelta;
use culprit_mssql_provider::native_test_support::scripted::RecordedHours;
use std::collections::{BTreeMap, BTreeSet};

const SHOP: &str = "shop";

fn page_wait(session: i64) -> Wait {
    let (kind, page, owner) = ("PAGELATCH_EX", PAGES[0], Owner::Login);
    Wait { session, kind, page, ms: OVER_THE_LIMIT_MS, has_statement: false, owner }
}

/// Every revision of the only one of these incidents.
fn only_one<'a>(incidents: BTreeMap<&str, Vec<&'a Row>>) -> Vec<&'a Row> {
    assert_eq!(incidents.len(), 1, "one trouble has one incident: {incidents:#?}");
    incidents.into_values().next().unwrap()
}

/// What the collector delivers when these waits were over at the second poll and stayed away until their incidents end.
async fn after_a_quiet_time(on_primary: Vec<Wait>, on_copy: Vec<Wait>) -> (Delivered, String) {
    let copy = Server::copy_of(SHOP, vec![on_copy]);
    let connection = copy.connection.clone();
    let collector = Collector::new(vec![Server::new(SHOP, vec![on_primary]), copy]).await;
    collector.polls(3 + QUIET_POLLS + 1).await;
    collector.delivers_the_rest().await;
    (collector.delivered().await, connection)
}

#[tokio::test(start_paused = true)]
async fn a_wait_of_the_primary_ends_although_somebody_polls_a_copy_of_its_database_too() {
    let (delivered, copy) = after_a_quiet_time(vec![page_wait(101)], vec![]).await;
    settled(&delivered, &only_one(delivered.incidents(SHOP)));
    assert!(delivered.all_incidents(&copy).is_empty(), "nobody waited on the copy");
}

#[tokio::test(start_paused = true)]
async fn the_primary_and_its_copy_have_an_incident_each_for_waits_of_their_own() {
    let (delivered, copy) = after_a_quiet_time(vec![page_wait(101)], vec![page_wait(202)]).await;
    let [primary, copy] = [SHOP, copy.as_str()].map(|connection| only_one(delivered.incidents(connection)));
    for (revisions, session) in [(&primary, "101"), (&copy, "202")] {
        assert_eq!(string(settled(&delivered, revisions), "SessionId"), session);
    }
    assert_ne!(string(primary[0], "EpisodeId"), string(copy[0], "EpisodeId"));
    let of_a_copy = "This server only reads the database.";
    let says_so = |revisions: &[&Row]| revisions.iter().all(|row| string(row, "Details").contains(of_a_copy));
    assert!(says_so(&copy) && !says_so(&primary), "{copy:#?}");
}

/// SQL Server repeats on a copy what the primary has changed. A query on the copy can hold that up, and from then on
/// everybody there reads old data. The primary has no trouble.
#[tokio::test(start_paused = true)]
async fn a_query_that_holds_up_the_redo_of_a_copy_is_one_incident_of_the_copy_that_names_both() {
    const QUERY: i64 = 101;
    const REDO: i64 = 21;
    let member = |session, state, command, sql, ms| {
        let hash = (session == QUERY).then_some("0123456789ABCDEF");
        Member { session, state, command, hash, sql, sent: Sent::AsBatch, ms }
    };
    let waits = State::WaitsFor { session: QUERY, kind: "LCK_M_SCH_M", resource: "OBJECT: 7:245575913:0 " };
    let mut copy = Server::copy_of(SHOP, vec![]);
    copy.chains = vec![Chain {
        seen_by: 0,
        members: vec![
            member(QUERY, State::Runs { wait: None }, "SELECT", "SELECT id, amount FROM dbo.orders", 90_000),
            member(REDO, waits, "PARALLEL REDO TASK", "", 40_000),
        ],
        holder: Holder::OneStatement,
        object: "dbo.orders",
    }];
    let connection = copy.connection.clone();
    let collector = Collector::new(vec![Server::new(SHOP, vec![]), copy]).await;
    collector.polls(3).await;
    collector.delivers_the_rest().await;
    let delivered = collector.delivered().await;
    assert!(delivered.all_incidents(SHOP).is_empty(), "nobody waits on the primary");
    let revisions = only_one(delivered.all_incidents(&connection));
    let participants = parsed(revisions.last().unwrap(), "Participants");
    let named: BTreeSet<_> = participants.as_array().unwrap().iter().map(|one| one["id"].to_string()).collect();
    assert_eq!(named, [QUERY, REDO].map(|session| format!("\"{session}\"")).into(), "{participants:#}");
}

/// Query Store keeps one history for the primary and its copies, and each of the two connections reads it.
#[tokio::test(start_paused = true)]
async fn a_trouble_in_the_history_that_both_of_them_show_is_one_incident() {
    let next_hour = shard::minutes_before_an_hour_ends(BEGINS_BEFORE).await;
    let with_hours = |mut server: Server| {
        let hours = recorded(next_hour - TimeDelta::hours(2), true);
        server.hours = Some(RecordedHours { on_own_server: false, ..hours });
        server
    };
    let servers = [Server::new(SHOP, vec![]), Server::copy_of(SHOP, vec![])].map(with_hours);
    let connections = servers.each_ref().map(|server| server.connection.clone());
    let collector = Collector::new(servers.into()).await.polling_every(600);
    let an_hour = Box::pin(tokio::time::sleep(std::time::Duration::from_secs(95 * 60)));
    shard::during(&collector.runtime, &collector.config, &Log::default(), an_hour).await;

    let delivered = collector.delivered().await;
    for connection in &connections {
        let servers = collector.servers.lock().unwrap();
        let read = |(sql, _): &(String, usize)| sql.contains("sys.query_store_runtime_stats");
        assert!(servers[connection].statements.iter().any(read), "{connection} has read the history");
    }
    let opened = incidents(&delivered);
    assert_eq!(opened.len(), 2, "one for each cause: {opened:#?}");
    assert_ne!(about(&opened, SLOW).0, about(&opened, FAILS).0);
}
