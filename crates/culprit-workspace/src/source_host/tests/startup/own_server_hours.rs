//! Query Store on a server of its own. Its databases have no ID in their name, so the collector has to know from the
//! database itself whose queries it compares: the same ones after a restart, and other ones after a restore.

use super::scripted_server::{Collector, Delivered, ENTERPRISE, Row, Server, string};
use super::shard::{self, Accepted, Samples};
use super::*;
use chrono::{DateTime, TimeDelta, Utc};
use culprit_collector::clock;
use culprit_mssql_provider::native_test_support::scripted::{
    RecordedHours,
    recorded_hours::{Query, Work},
};
use culprit_protocol::{CollectionStatus, DiagnosisRefusal};
use std::collections::{BTreeMap, BTreeSet};

const SHOP: &str = "shop";
pub(super) const SLOW: i64 = 3;
pub(super) const FAILS: i64 = 4;
const USUAL: i64 = 5;
/// In minutes. A new collector reads the hours that ended in the last two, and the first one here ended 105 minutes ago.
pub(super) const BEGINS_BEFORE: i64 = 15;
const QUERIES: [Query; 3] = [
    query(SLOW, "0000000000000003", "SELECT total FROM dbo.orders WHERE region=@region"),
    query(FAILS, "0000000000000004", "UPDATE dbo.basket SET items=items/@packs WHERE id=@id"),
    query(USUAL, "0000000000000005", "SELECT name FROM dbo.customers WHERE id=@id"),
];

const fn query(id: i64, hash: &'static str, sql: &'static str) -> Query {
    Query { id, plan: id, hash, sql }
}

/// `has_older`: Query Store has recorded for longer than these hours.
pub(super) fn recorded(first_ends: DateTime<Utc>, has_older: bool) -> RecordedHours {
    let queries = QUERIES.to_vec();
    RecordedHours { on_own_server: true, has_older, queries, first_ends, hours: hours(), shows_plans: true }
}

/// The hours that end before the first restart, before the second one, and after the restore. The first three show what
/// is normal.
fn hours() -> Vec<Vec<Work>> {
    let runs = |query, runs, each_ms| Work {
        query,
        failed: false,
        runs,
        elapsed_ms: runs * each_ms,
        lock_ms: 0,
        log_bytes: None,
    };
    let usual = || runs(USUAL, 100, 6_000);
    let quiet = || vec![runs(SLOW, 10, 1_000), usual()];
    let heavy = || vec![runs(SLOW, 100, 30_000), usual()];
    let mut heavy_and_failing = heavy();
    heavy_and_failing.push(Work { failed: true, ..runs(FAILS, 5, 10) });
    vec![quiet(), quiet(), quiet(), heavy_and_failing, heavy(), heavy()]
}

#[derive(Default)]
pub(super) struct Log(Samples);

impl ServiceReporter for Log {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        if event.schedule == "mssql.activity" {
            return self.0.collection(event);
        }
        assert_eq!(event.status, CollectionStatus::Complete, "{}: {:?}", event.schedule, event.diagnostic);
        Ok(())
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        self.0.source_notice(notice)
    }
    fn diagnosis_refused(&self, connection: &str, refusal: &DiagnosisRefusal, _: u64) -> Result<()> {
        panic!("{connection} has a capture without a diagnosis: {refusal:?}")
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, entry: Result<DeliveryEntry>) -> Result<()> {
        entry.map(drop)
    }
}

impl Accepted for Log {
    fn accepted(&self, database: &str) -> usize {
        self.0.accepted(database)
    }
}

/// The latest revision of each incident, by its ID.
pub(super) fn incidents(delivered: &Delivered) -> BTreeMap<String, Row> {
    let mut latest = BTreeMap::<String, Row>::new();
    let revision = |row: &Row| string(row, "Revision").parse::<u32>().unwrap();
    for row in &delivered.incidents {
        let known = latest.entry(string(row, "EpisodeId").into()).or_insert_with(|| row.clone());
        if revision(row) > revision(known) {
            *known = row.clone();
        }
    }
    latest
}

/// The one incident that names the text of this query.
pub(super) fn about(incidents: &BTreeMap<String, Row>, query: i64) -> (&String, &Row) {
    let text = QUERIES.iter().find(|known| known.id == query).unwrap().sql;
    let table = text.split("dbo.").nth(1).unwrap().split(' ').next().unwrap();
    let names = |row: &Row| string(row, "Participants").contains(table);
    let mut found = incidents.iter().filter(|(_, row)| names(row));
    let one = found.next().unwrap_or_else(|| panic!("no incident names {text}: {incidents:#?}"));
    assert!(found.next().is_none(), "two incidents name {text}");
    one
}

async fn with(hours: RecordedHours) -> Collector {
    let mut server = Server::new(SHOP, vec![]);
    server.edition = ENTERPRISE;
    server.hours = Some(hours);
    Collector::new(vec![server]).await.polling_every(600)
}

fn last_seen(incident: &Row) -> DateTime<Utc> {
    culprit_model::parse_utc_instant(string(incident, "NativeLastSeenAt")).unwrap()
}

#[tokio::test(start_paused = true)]
async fn hours_of_a_server_of_its_own_open_incidents_that_outlive_a_restart_and_end_with_a_restore() {
    let next_hour = shard::minutes_before_an_hour_ends(BEGINS_BEFORE).await;
    let after = |hours: i64, minutes: i64| next_hour + TimeDelta::minutes(60 * hours + minutes);
    let collector = with(recorded(after(-2, 0), true)).await;
    let log = Log::default();
    let until = async |at: DateTime<Utc>| tokio::time::sleep((at - clock::now()).to_std().unwrap()).await;
    let run = async |script: std::pin::Pin<Box<dyn Future<Output = ()> + '_>>| {
        shard::during(&collector.runtime, &collector.config, &log, script).await;
        collector.delivered().await
    };

    let first = run(Box::pin(until(after(1, 20)))).await;
    let opened = incidents(&first);
    assert_eq!(opened.len(), 2, "one for each cause, and none for what every hour has: {opened:#?}");
    let ((slow, slow_row), (fails, fails_row)) = (about(&opened, SLOW), about(&opened, FAILS));
    assert_ne!(slow, fails);
    assert_eq!((last_seen(slow_row), last_seen(fails_row)), (after(1, 0), after(1, 0)), "in their hour");
    let compiles = |servers: &BTreeMap<String, Server>| {
        servers[SHOP].statements.iter().filter(|(sql, _)| RecordedHours::is_compilation(sql)).count()
    };
    assert_eq!(compiles(&collector.servers.lock().unwrap()), 1, "only the failed run has a question to ask");

    // The collector has just started again when the server does.
    let second = run(Box::pin(async {
        until(after(1, 40)).await;
        collector.servers.lock().unwrap().get_mut(SHOP).unwrap().started += 100;
        until(after(2, 20)).await;
    }))
    .await;
    let gone_on = incidents(&second);
    assert_eq!(gone_on.keys().collect::<Vec<_>>(), opened.keys().collect::<Vec<_>>(), "the same queries");
    assert_eq!(last_seen(&gone_on[slow]), after(2, 0), "the hour after the restart belongs to it");

    let third = run(Box::pin(async {
        until(after(2, 40)).await;
        collector.servers.lock().unwrap().get_mut(SHOP).unwrap().fork = "fork-of-the-restore";
        until(after(3, 20)).await;
    }))
    .await;
    let restored = incidents(&third);
    assert_eq!(restored.keys().collect::<Vec<_>>(), opened.keys().collect::<Vec<_>>(), "nothing to compare yet");
    assert_eq!(last_seen(&restored[slow]), after(2, 0), "query 3 may be another one since the restore");
    let hours = third.runtime.iter().map(|row| string(row, "IntervalUntil")).collect::<BTreeSet<_>>();
    assert_eq!(hours.len(), 6, "every hour was read, also the one after the restore: {hours:?}");
}

/// The first of the hours may have begun before Query Store did. So only two hours before the heavy one were read as a
/// whole, and that's too little to say that so much work or so many failures aren't normal. With weeks of hours before
/// them, both are incidents, as the test above says.
#[tokio::test(start_paused = true)]
async fn the_first_hour_of_a_query_store_that_has_just_begun_doesnt_say_what_is_normal() {
    let next_hour = shard::minutes_before_an_hour_ends(BEGINS_BEFORE).await;
    let after = |minutes: i64| next_hour + TimeDelta::minutes(minutes);
    let collector = with(recorded(after(-120), false)).await;
    let log = Log::default();
    let script = Box::pin(async { tokio::time::sleep((after(80) - clock::now()).to_std().unwrap()).await });
    shard::during(&collector.runtime, &collector.config, &log, script).await;
    let delivered = collector.delivered().await;
    let read = delivered.runtime.iter().map(|row| string(row, "IntervalUntil")).collect::<BTreeSet<_>>();
    assert_eq!(read.len(), 4, "its numbers are there all the same: {read:?}");
    let opened = incidents(&delivered);
    assert!(opened.is_empty(), "{opened:#?}");
}
