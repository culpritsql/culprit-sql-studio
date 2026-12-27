//! Two catalogs of one database run out of time, each at another limit, and the collector restarts before it tries
//! either of them again. Each says where it was, comes back once, and then keeps its period.

use super::shard::{Accepted, Reads, Shard, schedule};
use super::*;
use culprit_core::telemetry::{BuiltinCaptureFiles, CollectionDescription, SourceCompletion, TelemetrySource};
use culprit_model::{
    SourceState,
    error::{ReadStep, StepTime, StoppedRead, StoppedStatement, TimeLimit},
    plan::digest,
};
use culprit_protocol::{CaptureSource, CollectionStatus, HeldCaptures, SourceShutdown, TelemetryStream};
use std::{collections::BTreeSet, sync::Mutex};
use tokio::time::Instant;

const DATABASES: [(&str, &str); 2] = [("shop", "west"), ("sibling", "west")];
const CATALOGS: [(&str, SnapshotDataset); 2] =
    [("tables", SnapshotDataset::Tables), ("indexes", SnapshotDataset::Indexes)];
const PERIOD: u32 = 3_600;
/// The first early retry of a catalog, and the time between two of them in one pool.
const FIRST_RETRY: u64 = 900;
const POOL_GAP: u64 = 300;
const LONGEST_GAP: u64 = 75;

/// The tables stop on their first page, the indexes on their second.
fn stops_on(catalog: &str) -> (u32, TimeLimit) {
    if catalog == "tables" { (1, TimeLimit::Statement) } else { (2, TimeLimit::Capture) }
}

/// What the source says. Which page of which stream it was, only the collector knows.
fn account(catalog: &str) -> StoppedRead {
    let time = |step, elapsed_ms| StepTime { step, elapsed_ms };
    StoppedRead {
        refused: None,
        step: Some(ReadStep::Page),
        page: None,
        stream: None,
        interval: None,
        statement: Some(StoppedStatement {
            template_id: digest(catalog.as_bytes()),
            elapsed_ms: 1_000.0,
            first_row_ms: None,
            round_trip_ms: Some(20.0),
        }),
        limit: Some(stops_on(catalog).1),
        stop_confirmed: true,
        steps: vec![time(ReadStep::Connect, 30.0), time(ReadStep::Describe, 80.0), time(ReadStep::Page, 1_020.0)],
    }
}

struct OutOfTime {
    source: Box<TelemetrySource>,
    catalog: &'static str,
}
#[async_trait::async_trait]
impl CaptureSource<BuiltinCaptureFiles> for OutOfTime {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.source.describe().await
    }
    fn query_count(&self) -> u32 {
        self.source.query_count()
    }
    async fn read_page(&mut self, _: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        let page = cursor.map_or(1, |cursor| cursor.parse().unwrap());
        Ok(if page == stops_on(self.catalog).0 {
            CollectionRead::Stopped(CollectionStop::TimedOut)
        } else {
            CollectionRead::Page { records: vec![], next_cursor: Some((page + 1).to_string()) }
        })
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        self.source.finish().await
    }
    async fn close(&mut self) -> SourceShutdown {
        self.source.close().await
    }
    fn stopped_read(&self) -> Option<StoppedRead> {
        Some(account(self.catalog))
    }
}

#[derive(Default)]
struct Log(Mutex<Vec<(Instant, FleetCollectionEvent)>>);

impl ServiceReporter for Log {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        self.0.lock().unwrap().push((Instant::now(), event.clone()));
        Ok(())
    }
    fn outbox_full(&self, error: &culprit_model::Error, _: HeldCaptures) -> Result<()> {
        panic!("not full: {error:?}")
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        panic!("collection has to wait: {notice:?}")
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
        Ok(())
    }
}

impl Accepted for Log {
    fn accepted(&self, database: &str) -> usize {
        let polls = self.of(database, "activity");
        polls.iter().filter(|(_, event)| event.status == CollectionStatus::Complete).count()
    }
}

impl Log {
    fn of(&self, database: &str, schedule: &str) -> Vec<(Instant, FleetCollectionEvent)> {
        let events = self.0.lock().unwrap();
        events.iter().filter(|(_, event)| event.target == database && event.schedule == schedule).cloned().collect()
    }
}

#[tokio::test(start_paused = true)]
async fn two_catalogs_that_ran_out_of_time_come_back_once_after_a_restart_and_keep_their_period_again() {
    let activity = schedule("activity", 60, ScheduledCollection::Activity { policy: ActivityPolicy::default() });
    let catalogs = CATALOGS.map(|(id, dataset)| schedule(id, PERIOD, ScheduledCollection::Snapshot { dataset }));
    let reads = Reads::recorded().idle();
    let stopped = Mutex::new(BTreeSet::new());
    let answer = move |database: &str, request: &CollectionRequest| {
        let source = reads.answer(database, request)?;
        let catalog = CATALOGS.iter().find(|(_, dataset)| {
            database == "shop" && request.selection == CollectionSelection::plain_snapshot(*dataset)
        });
        let first = catalog.filter(|(id, _)| stopped.lock().unwrap().insert(*id));
        Ok(match first {
            Some((id, _)) => Box::new(OutOfTime { source, catalog: id }) as Box<TelemetrySource>,
            None => source,
        })
    };
    let schedules = [vec![activity], catalogs.to_vec()].concat();
    let shard = Shard::<Log>::new(&DATABASES, &schedules, OutboxLimits::default(), answer).await;
    let tries = |id: &str| shard.log.of("shop", id);

    shard
        .during(async {
            while CATALOGS.iter().any(|(id, _)| tries(id).is_empty()) {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        })
        .await;
    let restarted = Instant::now();
    for (id, _) in CATALOGS {
        let [(_, event)] = &tries(id)[..] else { panic!("{:?}", tries(id)) };
        assert_eq!(event.status, CollectionStatus::Incomplete(CollectionStop::TimedOut), "{id}");
        let (page, stream) = (Some(stops_on(id).0), Some("operational-samples".to_owned()));
        let expected = StoppedRead { page, stream, ..account(id) };
        assert_eq!(event.diagnostic.as_ref().unwrap().stopped_read, Some(expected), "{id}");
    }

    shard.during(tokio::time::sleep(Duration::from_secs(u64::from(PERIOD) + 2_000))).await;
    let mut retries = vec![];
    for (id, _) in CATALOGS {
        let tries = tries(id);
        let times = tries.iter().map(|(at, _)| *at).collect::<Vec<_>>();
        let waits = times.windows(2).map(|pair| (pair[1] - pair[0]).as_secs()).collect::<Vec<_>>();
        assert_eq!(waits.len(), 2, "{id}: {waits:?}");
        assert!((FIRST_RETRY..FIRST_RETRY + 600).contains(&waits[0]), "{id}: {waits:?}");
        assert!((u64::from(PERIOD)..u64::from(PERIOD) + 60).contains(&waits[1]), "{id}: {waits:?}");
        for (_, event) in &tries[1..] {
            assert_eq!((&event.status, &event.diagnostic), (&CollectionStatus::Complete, &None), "{id}");
            assert!(matches!(event.native_coverage, Some(SourceState::Collected | SourceState::Empty)), "{id}");
        }
        retries.push(times[1]);
    }
    retries.sort();
    assert!((retries[1] - retries[0]).as_secs() >= POOL_GAP, "a pool gets one early retry at a time");

    // The archive has both, and no poll waited for them.
    let archived = shard.archived().await;
    for (id, dataset) in CATALOGS {
        let capture = tries(id)[1].1.capture.clone().unwrap();
        let range = archived.iter().find(|range| range.capture == capture).unwrap_or_else(|| panic!("{id}"));
        assert_eq!(range.source.observation.snapshot().unwrap().dataset, dataset);
    }
    for (database, _) in DATABASES {
        let polls = shard.log.of(database, "activity").into_iter().map(|(at, _)| at);
        let (before, after): (Vec<_>, Vec<_>) = polls.partition(|at| *at < restarted);
        for polls in [before, after] {
            let gap = polls.windows(2).map(|pair| (pair[1] - pair[0]).as_secs()).max().unwrap_or_default();
            assert!(gap <= LONGEST_GAP, "{database} had no poll for {gap} s");
        }
    }
}
