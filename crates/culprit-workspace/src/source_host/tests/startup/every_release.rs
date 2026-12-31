//! A lock wait on a real SQL Server of each maintained release, from the poll that sees it to the one that finds it over.
//! The collector has the schedule of a user who configures nothing, so this also runs whatever else it starts there.

use super::scripted_server::{Collector, Row, parsed, roles, string};
use super::shard::Samples;
use culprit_model::derived_diagnosis::AnsweredStatementKind;
use culprit_mssql_provider::native_test_support::{HeldRow, OwnedSourceFixture, release_and_database};
use culprit_protocol::CollectionSubject;
use serde::Deserialize;
use serde_json::Value;
use std::{ops::Range, time::Duration};

const POLL: &str = "mssql.activity";
const POLL_OF_A_SERVER: &str = "mssql.instance-activity";
/// Only this read finds the way to a whole server. It comes every five minutes.
const FINDS_THE_SERVER: &str = "mssql.shared-operational";
/// It names the statement that took the lock, and brings the SQL of everybody involved.
const WHO_BLOCKS: &str = "mssql.blocking";
/// The poll itself says who blocks whom. The question about the lock follows it before any other read of the schedule.
const UNTIL_THE_ANSWER: Duration = Duration::from_secs(10);
/// The first one can be a moment too early.
const UNTIL_THE_NEXT_POLL: Duration = Duration::from_secs(60);
/// The wait begins so long after a poll. The next one sees it while it's short: a long one is an incident of its own.
const SHORTLY_BEFORE_THE_NEXT_POLL: Range<Duration> = Duration::from_secs(45)..Duration::from_secs(50);
/// The first poll after the wait is due a minute after the last one. The second one leaves nothing open.
const POLLS_AFTER_THE_WAIT: usize = 2;
/// The applications of the two sessions.
const HAS_THE_ROW: &str = "culprit-held-row";
const WAITS: &str = "culprit-waits-for-a-row";
/// What they ran, without the numbers.
const TAKES_THE_LOCK: &str = "BEGIN TRANSACTION; UPDATE dbo.culprit_held_row SET n=";
const WAITS_FOR_IT: &str = "UPDATE dbo.culprit_held_row SET n=";

/// Everything that a person can read about an incident at one time.
fn told(revision: &Row) -> String {
    Value::Object(revision.clone()).to_string()
}

/// The collector of a user who says only what it watches there.
async fn collector_of(fixture: &OwnedSourceFixture, watched: CollectionSubject) -> Collector {
    let port = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PORT").unwrap();
    let database = fixture.database();
    let input = format!("Server=127.0.0.1,{port};Database={database};User Id=sa;TrustServerCertificate=True");
    let roster = culprit_portable_roster::builtin_roster();
    let mut connection = crate::connstr::parse_with_roster(&input, &roster).unwrap();
    connection.password = Some(std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PASSWORD").unwrap().into());

    let mut collector = Box::pin(Collector::with_every_read_of_a_real_server(database, connection)).await;
    collector.config.inventory.targets[0].subject = watched;
    collector.has_the_schedule_of_a_user();
    collector.log = Samples::with_all_incomplete();
    *collector.log.missing_rights.lock().unwrap() = Some(vec![]);
    collector
}

#[tokio::test]
#[ignore = "requires the nonce-owned loopback SQL Server of dev/smoke-providers.py"]
async fn a_collector_opens_the_incident_of_a_lock_wait_on_every_release_and_closes_it() {
    let fixture = OwnedSourceFixture::open("culprit-every-release").await.expect("the owned SQL Server");
    let [release, _] = release_and_database(&fixture.provider()).await.unwrap();
    let database = fixture.database().to_owned();
    let collector = Box::pin(collector_of(&fixture, CollectionSubject::Database)).await;
    let row = Box::pin(HeldRow::prepare(&fixture)).await.unwrap();
    println!("SQL Server {release}, somebody waits at {}", chrono::Utc::now().format("%H:%M:%S%.3f"));
    // A shorter wait opens nothing.
    row.has_waited(1_000).await;
    let answered = Box::pin(collector.has_answer(&database, WHO_BLOCKS));
    let is_missing = tokio::time::timeout(UNTIL_THE_NEXT_POLL + UNTIL_THE_ANSWER, answered).await.is_err();
    Box::pin(row.end()).await;
    println!("SQL Server {release}, the wait lasted until {}", chrono::Utc::now().format("%H:%M:%S%.3f"));
    Box::pin(collector.has_more(&database, POLL, POLLS_AFTER_THE_WAIT)).await;
    assert!(!is_missing, "nobody asked who blocks whom:\n{}", collector.log.timeline());
    Box::pin(tells_who_has_the_row(collector, (release, &database), POLL)).await;
}

/// The same for a collector that watches the server with all its databases. The wait begins when the way to the server
/// is known, so the question goes out as soon as a poll has seen the wait.
#[tokio::test]
#[ignore = "requires the nonce-owned loopback SQL Server of dev/smoke-providers.py"]
async fn a_collector_of_a_whole_server_opens_that_incident_too_and_asks_before_its_next_poll() {
    let fixture = OwnedSourceFixture::open("culprit-every-release").await.expect("the owned SQL Server");
    let [release, _] = release_and_database(&fixture.provider()).await.unwrap();
    let database = fixture.database().to_owned();
    let (resource, ..) = Box::pin(fixture.read_application_instance()).await.unwrap();
    let collector = Box::pin(collector_of(&fixture, CollectionSubject::Shared { resource })).await;
    let log = &collector.log;
    let ended = |recipe: &str| log.ended(&database, |ended| ended == recipe);
    let polls_until_the_answer = Box::pin(collector.works_during(async {
        let is_the_time =
            || log.since_the_last(POLL_OF_A_SERVER).is_some_and(|since| SHORTLY_BEFORE_THE_NEXT_POLL.contains(&since));
        until(|| ended(FINDS_THE_SERVER) > 0 && is_the_time()).await;
        let row = Box::pin(HeldRow::prepare(&fixture)).await.unwrap();
        println!("SQL Server {release}, somebody waits at {}", chrono::Utc::now().format("%H:%M:%S%.3f"));
        row.has_waited(1_000).await;
        let before = ended(POLL_OF_A_SERVER);
        let answered = until(|| ended(WHO_BLOCKS) > 0);
        let is_missing = tokio::time::timeout(2 * UNTIL_THE_NEXT_POLL + UNTIL_THE_ANSWER, answered).await.is_err();
        let polls = ended(POLL_OF_A_SERVER) - before;
        Box::pin(row.end()).await;
        println!("SQL Server {release}, the wait lasted until {}", chrono::Utc::now().format("%H:%M:%S%.3f"));
        let enough = ended(POLL_OF_A_SERVER) + POLLS_AFTER_THE_WAIT;
        until(|| ended(POLL_OF_A_SERVER) >= enough).await;
        (!is_missing).then_some(polls)
    }))
    .await;
    assert_eq!(polls_until_the_answer, Some(1), "the first poll that saw the wait asks:\n{}", log.timeline());
    Box::pin(tells_who_has_the_row(collector, (release, &database), POLL_OF_A_SERVER)).await;
}

async fn until(reached: impl Fn() -> bool) {
    while !reached() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// One incident is about the row, from the poll that saw it to the one that found it over. Everything else that the
/// collector read there is complete.
async fn tells_who_has_the_row(collector: Collector, (release, database): (i64, &str), poll: &str) {
    println!("{}", collector.log.timeline());
    // The server is asked nothing more, and the last batch would take a quarter of an hour of real time.
    tokio::time::pause();
    Box::pin(collector.delivers_the_rest()).await;

    let delivered = collector.delivered().await;
    let incidents = delivered.all_incidents(database);
    let of_the_row = |revisions: &&Vec<&Row>| revisions.iter().any(|revision| told(revision).contains(WAITS));
    let ours: Vec<_> = incidents.values().filter(of_the_row).collect();
    let [revisions] = ours.as_slice() else { panic!("{} incidents about one lock wait", ours.len()) };
    let states: Vec<_> = revisions.iter().map(|revision| string(revision, "Lifecycle")).collect();
    let last = revisions.last().unwrap();
    // Other tests use the same machine, so a statement can run out of time here. The test of every read shows that this
    // release understands it. Nothing else excuses a read, also not one that the server refused.
    let (too_slow, incomplete): (Vec<_>, Vec<_>) =
        collector.log.all_incomplete().into_iter().partition(|one| one.contains(": Incomplete(TimedOut), "));
    println!("SQL Server {release}: {} reads ran out of time: {too_slow:#?}", too_slow.len());
    println!("SQL Server {release}: {states:?}, incomplete {incomplete:#?}\n{}", told(last));
    let after = collector.log.answered_after(poll, WHO_BLOCKS);
    println!("SQL Server {release}: {WHO_BLOCKS} ended {after:?} after the poll");
    assert!(after.is_some_and(|after| after <= UNTIL_THE_ANSWER), "{WHO_BLOCKS}: {after:?}");
    assert_eq!((states.first(), states.last()), (Some(&"active"), Some(&"resolved")), "{states:?}");

    let participants = parsed(last, "Participants");
    let blocks = |one: &&Value| roles(one).iter().any(|role| matches!(*role, "head-blocker" | "holder"));
    let blockers: Vec<_> = participants.as_array().unwrap().iter().filter(blocks).collect();
    let [blocker] = blockers.as_slice() else { panic!("who has the row? {participants:#}") };
    assert!(blocker.to_string().contains(HAS_THE_ROW), "{blocker:#}");

    let refused = collector.log.missing_rights.lock().unwrap().clone().unwrap();
    assert!(refused.is_empty(), "{refused:#?}");
    let mut all = participants.as_array().unwrap().iter();
    let waits = all.find(|one| one["client"]["application"] == WAITS).unwrap()["statements"].to_string();
    let holds = &blocker["statements"];
    println!("SQL Server {release}, who has the row: {holds}\nwho waits: {waits}");
    assert!(holds.to_string().contains(TAKES_THE_LOCK) && waits.contains(WAITS_FOR_IT));
    let of_the_lock = |one: &Value| AnsweredStatementKind::deserialize(&one["kind"]).unwrap().blames();
    assert!(holds.as_array().unwrap().iter().any(of_the_lock), "the statement that took the lock");
    assert_eq!(incomplete, [""; 0], "SQL Server {release} doesn't answer everything");
}
