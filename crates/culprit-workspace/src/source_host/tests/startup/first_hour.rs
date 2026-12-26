//! Five databases in three pools, with everything at once that troubled the first hours in production: requests that wait
//! for a page and are gone before anybody asks, an hour of Query Store that closes while it is still in parts, a warehouse that
//! shows the rows of one database minutes late, and a restart while all of that is in the queue.

use super::scripted_server::{Collector, Delivered, Owner, Row, Server, Wait, claims, parsed, string};
use super::shard::{self, Accepted, Held, Samples};
use super::short_waits::{OVER_THE_LIMIT_MS, PAGES, QUIET_POLLS, Recorded, seen_in, settled};
use super::*;
use culprit_collector::clock;
use culprit_model::error::NamedRule;
use culprit_mssql_provider::native_test_support::scripted::ClosingHour;
use culprit_protocol::blocking::MAX_EARLIER_READS;
use culprit_protocol::{CollectionStatus, CollectionTarget, DeliveryPhase, DiagnosisRefusal};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};
use tokio::time::Instant;

const LATE: &str = "late";
const DATABASES: [(&str, &str); 5] =
    [(LATE, "west"), ("beside", "west"), ("first", "east"), ("second", "east"), ("alone", "north")];
const WINDOW: Duration = Duration::from_secs(30);
const INGESTION: Duration = Duration::from_secs(9);

/// In seconds after the start.
const HOUR_ENDS: u64 = 180;
/// The collector sends rows again that it hasn't seen for six minutes.
const HELD: std::ops::Range<u64> = 200..500;
/// The restart comes right after this poll of every database, before all follow-ups have found the waits gone. No read
/// runs then: one that a restart cuts off may go on at the server, so its pool would rest for a minute.
const POLLS_BEFORE_THE_RESTART: usize = 8;
/// From then on Query Store has one row for each plan.
const COMBINED: u64 = 660;
/// How many polls find a request that waits. Each time it is another one.
const WAITS: i64 = 16;
/// The hour is read again 15 minutes after it closed, and the incidents of the pages end 15 quiet minutes after the last
/// wait.
const END: u64 = 60 * (WAITS as u64 + QUIET_POLLS as u64 + 3);

fn one_wait_each_poll() -> Vec<Vec<Wait>> {
    let wait = |poll: i64| Wait {
        session: 201 + poll,
        kind: "PAGELATCH_EX",
        page: PAGES[poll as usize % PAGES.len()],
        ms: OVER_THE_LIMIT_MS + poll % 6,
        has_statement: poll % 3 == 0,
        owner: Owner::Login,
    };
    (0..WAITS).map(|poll| vec![wait(poll)]).collect()
}

#[derive(Default)]
struct Log {
    /// The activity polls.
    samples: Samples,
    /// Where each range was last seen on its way.
    ranges: Mutex<BTreeMap<String, DeliveryEntry>>,
}

impl ServiceReporter for Log {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        assert!(event.gap.is_none(), "{} of {} lost {:?}", event.schedule, event.target, event.gap);
        if event.schedule == "mssql.activity" {
            return self.samples.collection(event);
        }
        assert_eq!(event.status, CollectionStatus::Complete, "{}: {:?}", event.schedule, event.diagnostic);
        Ok(())
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        self.samples.source_notice(notice)
    }
    fn diagnosis_refused(&self, connection: &str, refusal: &DiagnosisRefusal, _: u64) -> Result<()> {
        panic!("{connection} has a sample without a diagnosis: {refusal:?}")
    }
    fn capture_quarantined(&self, observation: &str, rule: Option<&NamedRule>) -> Result<()> {
        panic!("{observation} can't be read: {rule:?}")
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, entry: Result<DeliveryEntry>) -> Result<()> {
        let entry = entry.expect("nothing fails while rows are late");
        self.ranges.lock().unwrap().insert(entry.range_id.clone(), entry);
        Ok(())
    }
}

impl Accepted for Log {
    fn accepted(&self, database: &str) -> usize {
        self.samples.accepted(database)
    }
}

impl Log {
    fn count(&self, phase: DeliveryPhase) -> usize {
        self.ranges.lock().unwrap().values().filter(|entry| entry.phase == phase).count()
    }
}

/// The numbers that a warehouse has of the hour: of each record the latest one.
pub(super) fn hour(delivered: &Delivered, database: &str) -> (u64, i64) {
    let latest = |rows: &'_ [Row]| {
        let of_database = rows.iter().filter(|row| string(row, "Database") == database);
        of_database
            .map(|row| (string(row, "RecordId").to_owned(), row.clone()))
            .collect::<BTreeMap<_, _>>()
            .into_values()
    };
    let executions = latest(&delivered.runtime).map(|row| string(&row, "Executions").parse::<u64>().unwrap()).sum();
    let waited = latest(&delivered.waited)
        .map(|row| parsed(&row, "TotalWait")["value"].as_str().unwrap().parse::<i64>().unwrap())
        .sum();
    (executions, waited)
}

#[tokio::test(start_paused = true)]
async fn an_hour_in_parts_late_rows_and_a_restart_delay_no_poll_and_lose_nothing() {
    let (start, began) = (Instant::now(), clock::now());
    let after = |seconds| began + chrono::TimeDelta::seconds(seconds as i64);
    let servers = DATABASES.map(|(database, pool)| {
        let mut server = Server::new(database, one_wait_each_poll());
        server.hour =
            Some(ClosingHour { ends: after(HOUR_ENDS), combined: after(COMBINED), plans: ClosingHour::ONE_PLAN });
        (server, pool)
    });
    let collector = Collector::with(servers.into(), Some((WINDOW, INGESTION))).await;
    let (warehouse, log) = (&collector.warehouse, Log::default());
    let until = |seconds| tokio::time::sleep_until(start + Duration::from_secs(seconds));

    let first = async {
        until(HELD.start).await;
        warehouse.hold(Held::Rows, LATE);
        while DATABASES.iter().any(|(database, _)| log.samples.accepted(database) < POLLS_BEFORE_THE_RESTART) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    shard::during(&collector.runtime, &collector.config, &log, first).await;
    let stopped = Instant::now();
    let before = collector.delivered().await;
    let open = |revisions: &Vec<&Row>| string(revisions.last().unwrap(), "Lifecycle") != "resolved";
    assert!(DATABASES.iter().any(|(database, _)| before.incidents(database).values().any(open)), "nobody waits now");
    assert!(log.count(DeliveryPhase::AwaitingData) > 0 && log.count(DeliveryPhase::Retired) > 0);
    assert!(!collector.local_copies().await.is_empty(), "the queue is empty before the restart");
    for (database, _) in DATABASES {
        assert_eq!(hour(&before, database), (ClosingHour::EXECUTIONS, ClosingHour::WAITED_MS), "{database}");
    }

    // Looking at the archive took a minute on the collector's clock, which isn't part of the restart.
    let resumed = Instant::now();
    let second = async {
        until(HELD.end).await;
        warehouse.release();
        until(END).await;
    };
    shard::during(&collector.runtime, &collector.config, &log, second).await;
    let end = Instant::now();
    // The backlog is gone. Only the captures of the last two minutes are still on their way.
    let recent = after(END - 120).timestamp_millis();
    for entry in log.ranges.lock().unwrap().values().filter(|entry| entry.phase != DeliveryPhase::Retired) {
        assert!(entry.times.admitted_ms.unwrap() > recent, "{entry:#?}");
    }
    shard::everything_is_delivered(&collector.runtime, &collector.config, &log).await;
    assert!(collector.local_polls().await.is_empty(), "the local copies have to leave in the end");
    let for_later = DATABASES.len() * (1 + MAX_EARLIER_READS);
    let kept = collector.local_copies().await;
    assert!(kept.len() <= for_later, "of each database, the newest hour and the last reads with SQL: {kept:?}");
    let archived = collector.local.recovery.committed_ranges().await.unwrap();
    warehouse.assert_everything_arrived_once(&archived);

    let delivered = collector.delivered().await;
    let servers = collector.servers.lock().unwrap();
    for (database, _) in DATABASES {
        log.samples.assert_on_time(database, start..stopped);
        log.samples.assert_on_time(database, resumed..end);
        let polls = archived.iter().filter(|range| {
            let CollectionTarget::Database(target) = &range.source.target else { return false };
            target.database == database && matches!(range.source.observation, SourceObservation::Activity { .. })
        });
        let taken = log.samples.taken.lock().unwrap()[database].len();
        assert_eq!((polls.count(), servers[database].censuses), (taken, taken), "every poll of {database} arrived");

        // Every request that waited is recorded. Each page has one chain of revisions, which counts all of them, and
        // the revisions from before the restart are still the same.
        let recorded = delivered.waits(database).into_iter().map(|row| Recorded::of(row).session);
        let recorded = recorded.collect::<BTreeSet<_>>();
        assert_eq!(recorded, (0..WAITS).map(|poll| (201 + poll).to_string()).collect(), "{database}");
        let incidents = delivered.incidents(database);
        assert_eq!(incidents.len(), PAGES.len(), "{database}");
        let affected = incidents.values().map(|revisions| Recorded::of(settled(&delivered, revisions)).session);
        assert_eq!(affected.collect::<BTreeSet<_>>(), ["201".to_owned(), "202".to_owned()].into(), "{database}");
        let seen = seen_in(WAITS as usize / PAGES.len(), WAITS as usize - 1, 1);
        for revisions in incidents.values() {
            let mechanism = claims(revisions.last().unwrap());
            assert!(mechanism.contains(&seen), "{mechanism}");
        }
        for (id, revisions) in before.incidents(database) {
            assert_eq!(incidents[id][..revisions.len()], revisions);
        }

        // Read when it closed, again once its texts and plans had arrived, which proves that they belong to these numbers,
        // and once more 15 minutes after it closed. The restart, which comes between the texts and the plans, adds none.
        assert_eq!(servers[database].reads_of_the_hour(), 3, "{database}");
        assert_eq!(hour(&delivered, database), (ClosingHour::EXECUTIONS, ClosingHour::WAITED_MS), "{database}");
    }
}
