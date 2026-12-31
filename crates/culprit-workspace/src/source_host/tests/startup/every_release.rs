//! A lock wait on a real SQL Server of each maintained release, from the poll that sees it to the one that finds it over.
//! The collector has the schedule of a user who configures nothing, so this also runs whatever else it starts there.

use super::scripted_server::{Collector, Row, parsed, roles, string};
use super::shard::Samples;
use culprit_mssql_provider::native_test_support::{HeldRow, OwnedSourceFixture, release_and_database};
use serde_json::Value;
use std::collections::BTreeSet;
use std::time::Duration;

const POLL: &str = "mssql.activity";
/// It reads the SQL of the statements that the poll saw.
const WHAT_THEY_RAN: &str = "mssql.blocking-statements";
/// It names the statement that took the lock.
const WHO_BLOCKS: &str = "mssql.blocking";
/// The poll itself says who blocks whom, and the SQL follows within seconds. After each question the pool rests for a minute,
/// and the other reads of the schedule can take the place before the next poll. So this answer comes in the first minute after
/// the wait or in the second.
const UNTIL_THE_ANSWER: Duration = Duration::from_secs(150);
/// The first poll after the wait is due a minute after the last one. The second one leaves nothing open.
const POLLS_AFTER_THE_WAIT: usize = 2;
/// The applications of the two sessions.
const HAS_THE_ROW: &str = "culprit-held-row";
const WAITS: &str = "culprit-waits-for-a-row";

/// Everything that a person can read about an incident at one time.
fn told(revision: &Row) -> String {
    Value::Object(revision.clone()).to_string()
}

#[tokio::test]
#[ignore = "requires the nonce-owned loopback SQL Server of dev/smoke-providers.py"]
async fn a_collector_opens_the_incident_of_a_lock_wait_on_every_release_and_closes_it() {
    let fixture = OwnedSourceFixture::open("culprit-every-release").await.expect("the owned SQL Server");
    let [release, _] = release_and_database(&fixture.provider()).await.unwrap();
    let port = std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PORT").unwrap();
    let database = fixture.database().to_owned();
    let input = format!("Server=127.0.0.1,{port};Database={database};User Id=sa;TrustServerCertificate=True");
    let roster = culprit_portable_roster::builtin_roster();
    let mut connection = crate::connstr::parse_with_roster(&input, &roster).unwrap();
    connection.password = Some(std::env::var("CULPRIT_MSSQL_SOURCE_TEST_PASSWORD").unwrap().into());

    let mut collector = Collector::with_every_read_of_a_real_server(&database, connection).await;
    collector.has_the_schedule_of_a_user();
    collector.log = Samples::with_all_incomplete();
    *collector.log.missing_rights.lock().unwrap() = Some(vec![]);
    let row = HeldRow::prepare(&fixture).await.unwrap();
    println!("SQL Server {release}, somebody waits at {}", chrono::Utc::now().format("%H:%M:%S%.3f"));
    // A shorter wait opens nothing.
    row.has_waited(1_000).await;
    let answered = collector.has_answer(&database, WHO_BLOCKS);
    let is_late = tokio::time::timeout(UNTIL_THE_ANSWER, answered).await.is_err();
    row.end().await;
    println!("SQL Server {release}, the wait lasted until {}", chrono::Utc::now().format("%H:%M:%S%.3f"));
    collector.has_more(&database, POLL, POLLS_AFTER_THE_WAIT).await;
    println!("{}", collector.log.timeline());
    // The server is asked nothing more, and the last batch would take a quarter of an hour of real time.
    tokio::time::pause();
    collector.delivers_the_rest().await;

    let delivered = collector.delivered().await;
    let incidents = delivered.all_incidents(&database);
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
    assert!(!is_late, "nobody asked who blocks whom within {UNTIL_THE_ANSWER:?}");
    assert_eq!((states.first(), states.last()), (Some(&"active"), Some(&"resolved")), "{states:?}");

    let participants = parsed(last, "Participants");
    let blocks = |one: &&Value| roles(one).iter().any(|role| matches!(*role, "head-blocker" | "holder"));
    let blockers: Vec<_> = participants.as_array().unwrap().iter().filter(blocks).collect();
    let [blocker] = blockers.as_slice() else { panic!("who has the row? {participants:#}") };
    assert!(blocker.to_string().contains(HAS_THE_ROW), "{blocker:#}");

    let refused = collector.log.missing_rights.lock().unwrap().clone().unwrap();
    let is_asked = release == 16;
    let lacking = refused.iter().map(|one| one.recipe.as_str()).collect::<BTreeSet<_>>();
    let expected = match release {
        16 => BTreeSet::new(),
        17 => BTreeSet::from([WHO_BLOCKS]),
        _ => BTreeSet::from([WHAT_THEY_RAN, WHO_BLOCKS]),
    };
    assert_eq!(lacking, expected, "{refused:#?}");
    for one in refused.iter().filter(|one| one.recipe == WHO_BLOCKS) {
        assert!(told(last).contains(&one.says), "the incident doesn't say what is missing: {}", one.says);
    }
    assert_eq!(told(last).contains("UPDATE dbo.culprit_held_row SET n="), is_asked, "the statement that took the lock");
    assert_eq!(incomplete, [""; 0], "SQL Server {release} doesn't answer everything");
}
