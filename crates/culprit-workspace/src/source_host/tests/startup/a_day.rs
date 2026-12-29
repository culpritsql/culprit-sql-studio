//! Hours of the collector on a paused clock. The login has rights in its database only, one part after the other is
//! slow or away, and the service restarts in the middle of that. None of it may need an operator.
//!
//! These take longest, and tests start in the order of their names. This module comes first, so that the others run beside.

use super::shard::{self, Accepted, Archive, Reads, Warehouse, metrics, schedule};
use super::*;
use culprit_model::ErrorCode;
use culprit_protocol::{CollectionStatus, HeldCaptures};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    ops::Range,
    sync::Mutex,
};
use tokio::time::Instant;

const HOUR: Duration = Duration::from_secs(3_600);

/// The first is on its own. The other two share a pool.
const DATABASES: [(&str, &str); 3] = [("quiet", "quiet"), ("first", "pool"), ("second", "pool")];
/// Longest time between two samples of a database that nothing holds back, and what a poll may start late.
const LONGEST_GAP: Duration = Duration::from_secs(60).saturating_add(LATE);
const LATE: Duration = Duration::from_secs(15);
/// How often every database is read in the calm hours.
const SELDOM: Duration = Duration::from_secs(600);
/// Every incident lasts 20 minutes, and the same one is back ten minutes later.
const INCIDENT: Duration = Duration::from_secs(20 * 60);
const INCIDENT_AGAIN: Duration = Duration::from_secs(30 * 60);
/// How often the health output is read. What is over by the next look stays unseen.
const LOOK: Duration = Duration::from_secs(15);
/// What the queue may hold at any time. An hour without an archive has to fit.
const MOST_CAPTURES: u32 = 400;

/// How long a test lasts, and the hours in which something goes wrong.
struct Hours {
    length: u32,
    /// The service stops then, and starts again at once.
    restart: Duration,
    /// From this hour on every database is read `SELDOM`. What comes after it needs hours to pass and not more samples.
    calm: Option<u32>,
    slow_archive: Range<u64>,
    no_archive: Range<u64>,
    full_pool: Range<u64>,
    no_warehouse: Range<u64>,
}

const NEVER: Range<u64> = 0..0;

fn hour(start: Instant) -> u64 {
    start.elapsed().as_secs() / HOUR.as_secs()
}

/// What a database answers at this time. It is in use or idle.
fn answer(
    [busy, idle]: &[Reads; 2],
    database: &str,
    request: &CollectionRequest,
    start: Instant,
    full_pool: &Range<u64>,
) -> Result<Box<TelemetrySource>> {
    if database != DATABASES[0].0 && full_pool.contains(&hour(start)) {
        return Err(CollectionStop::Pressure.error());
    }
    if request.selection.collection() != TelemetryCollection::Activity {
        return Err(culprit_model::Error::new(ErrorCode::PermissionDenied, "needs a right on the server"));
    }
    let in_use = start.elapsed().as_secs() % INCIDENT_AGAIN.as_secs() < INCIDENT.as_secs();
    let reads = if in_use { busy } else { idle };
    reads.answer(database, request)
}

/// What the health output said.
#[derive(Debug, Default)]
struct Health {
    looks: u64,
    /// How often a diagnosis was stuck because its history moved.
    moved: BTreeMap<String, u32>,
    oldest_diagnosis_seconds: u64,
    undelivered: u64,
    most_undelivered: u64,
}

impl Health {
    async fn look(&mut self, address: SocketAddr) {
        let Some(metrics) = metrics(address).await else { return };
        self.looks += 1;
        for line in metrics.lines() {
            if let Some(age) = line.strip_prefix("culprit_collector_diagnosis_oldest_pending_age_seconds ") {
                self.oldest_diagnosis_seconds = self.oldest_diagnosis_seconds.max(age.parse().unwrap());
            } else if let Some(moved) = line.strip_prefix("culprit_collector_diagnosis_stale{moved=\"") {
                *self.moved.entry(moved.split('"').next().unwrap().to_owned()).or_default() += 1;
            } else if let Some(ranges) = line.strip_prefix("culprit_collector_undelivered_ranges ") {
                self.undelivered = ranges.parse().unwrap();
                self.most_undelivered = self.most_undelivered.max(self.undelivered);
            }
        }
    }
}

#[derive(Default)]
struct Diary {
    samples: Mutex<BTreeMap<String, Vec<Instant>>>,
    denied: AtomicUsize,
    pressed: AtomicUsize,
    full: AtomicUsize,
    unexpected: Mutex<BTreeSet<String>>,
}

impl ServiceReporter for Diary {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        match (&event.status, event.error_code) {
            (CollectionStatus::Complete, _) => {
                self.samples.lock().unwrap().entry(event.connection.clone()).or_default().push(Instant::now());
            }
            (CollectionStatus::Incomplete(CollectionStop::Pressure), _) => {
                _ = self.pressed.fetch_add(1, Ordering::SeqCst)
            }
            (_, Some(ErrorCode::PermissionDenied)) => _ = self.denied.fetch_add(1, Ordering::SeqCst),
            other => _ = self.unexpected.lock().unwrap().insert(format!("{}: {other:?}", event.connection)),
        }
        Ok(())
    }
    fn outbox_full(&self, _: &culprit_model::Error, _: HeldCaptures) -> Result<()> {
        self.full.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn outbox_unconfirmed(&self, captures: u32) -> Result<()> {
        panic!("{captures} captures need an operator")
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        panic!("collection has to wait: {notice:?}")
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, _: Result<DeliveryEntry>) -> Result<()> {
        Ok(())
    }
}

impl Accepted for Diary {
    fn accepted(&self, database: &str) -> usize {
        self.samples.lock().unwrap().get(database).map_or(0, Vec::len)
    }
}

impl Diary {
    fn longest_gap(&self, database: &str) -> Duration {
        self.longest_gap_in(database, |_| true)
    }
    /// Of the gaps that end at such a time.
    fn longest_gap_in(&self, database: &str, chosen: impl Fn(Instant) -> bool) -> Duration {
        let samples = self.samples.lock().unwrap();
        let gaps = samples[database].windows(2).filter(|pair| chosen(pair[1])).map(|pair| pair[1] - pair[0]);
        gaps.max().unwrap()
    }
}

fn day_config(root: &Path) -> CollectorConfig {
    let schedules = [
        schedule("activity", 60, ScheduledCollection::Activity { policy: ActivityPolicy::default() }),
        schedule("refused", 1_800, ScheduledCollection::Snapshot { dataset: SnapshotDataset::Jobs }),
    ];
    let mut config = shard::config(root, &DATABASES, &schedules);
    config.health_listen = shard::free_address();
    // The pool is sampled less often, which keeps the test short.
    for target in config.inventory.targets.iter_mut().filter(|target| target.admission_group == "pool") {
        target.schedules[0].every_seconds = 300;
    }
    config
}

/// What is left after a test's hours.
struct Lived {
    start: Instant,
    length: Duration,
    diary: Diary,
    health: Health,
}

/// The collector runs for these hours. Whatever goes wrong, nothing needs an operator, no read has to wait for room,
/// the database that nothing holds back is read on time, and the warehouse has everything in the end.
async fn live(hours: Hours) -> Lived {
    let (root, clock) = (tempfile::tempdir().unwrap(), std::time::Instant::now());
    let mut config = day_config(root.path());
    let (start, length, reads) = (Instant::now(), HOUR * hours.length, [Reads::recorded(), Reads::recorded().idle()]);
    let (archive, warehouse, full_pool) = (Archive::default(), Warehouse::at(root.path()), hours.full_pool);
    let answers = move |database: &str, request: &_| answer(&reads, database, request, start, &full_pool);
    let runtime = shard::runtime(&archive, answers).with_sink(warehouse.sink());
    runtime.initialize(&config).await.unwrap();

    let (diary, mut most, mut health) = (Diary::default(), 0, Health::default());
    let calm = hours.calm.map_or(length, |hour| HOUR * hour);
    for until in BTreeSet::from([hours.restart, calm, length]) {
        if start.elapsed() >= calm {
            config
                .inventory
                .targets
                .iter_mut()
                .for_each(|target| target.schedules[0].every_seconds = SELDOM.as_secs() as u32);
        }
        let part = async {
            while start.elapsed() < until {
                archive.answers(!hours.no_archive.contains(&hour(start)));
                let slow = hours.slow_archive.contains(&hour(start));
                archive.uploads_take(Duration::from_secs(if slow { 5 } else { 0 }));
                warehouse.answers(!hours.no_warehouse.contains(&hour(start)));
                for _ in 0..20 {
                    tokio::time::sleep(LOOK).await;
                    health.look(config.health_listen).await;
                }
                let queue = Outbox::inspect(&config.state.join("outbox"), 256, None).await.unwrap();
                assert_eq!(queue.held(), HeldCaptures::default(), "after {:?}", start.elapsed());
                most = most.max(queue.captures);
                let unexpected = diary.unexpected.lock().unwrap();
                assert!(unexpected.is_empty(), "nothing else goes wrong: {unexpected:#?}");
                if start.elapsed().as_secs() % HOUR.as_secs() < 300 {
                    let (captures, ranges) = (queue.captures, health.undelivered);
                    println!("hour {}: {captures} captures, {ranges} without the warehouse", hour(start));
                }
            }
            // The last request to the warehouse ends before the service does, and a read that the stop cancels is tried
            // again only a period later. So the stop begins right after a read of the quiet database.
            let read = diary.accepted("quiet");
            while until < length && diary.accepted("quiet") == read {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        shard::during_at_most(length + HOUR, &runtime, &config, &diary, part).await;
        // Only what the stop cancelled.
        diary.unexpected.lock().unwrap().clear();
    }

    println!("{most} captures at most, {health:?}, {} s", clock.elapsed().as_secs());
    let looks = length.as_secs() / LOOK.as_secs();
    assert!(health.looks * 8 > looks * 7, "the health output was read {} of {looks} times", health.looks);
    assert!(most <= MOST_CAPTURES, "the queue held {most} captures");
    assert_eq!(diary.full.load(Ordering::SeqCst), 0);
    assert!(diary.denied.load(Ordering::SeqCst) > 0);
    // Whatever is left was made in the last minutes.
    let queue = Outbox::inspect(&config.state.join("outbox"), 256, None).await.unwrap();
    assert!(queue.captures < 20, "{} captures are left", queue.captures);
    shard::everything_is_delivered(&runtime, &config, &diary).await;
    let quiet = diary.longest_gap_in("quiet", |at| at - start <= calm);
    assert!(quiet <= LONGEST_GAP, "{quiet:?} without a sample");
    if calm < length {
        let seldom = DATABASES.map(|(name, _)| diary.longest_gap_in(name, |at| at - start > calm));
        assert!(seldom.iter().all(|gap| *gap <= SELDOM + LATE), "{seldom:?} without a sample in the calm hours");
    }
    Lived { start, length, diary, health }
}

#[tokio::test(start_paused = true)]
#[ignore = "takes about an hour"]
async fn a_whole_day_with_refused_reads_and_without_a_warehouse_for_two_hours_publishes_everything() {
    let day = live(Hours {
        length: 24,
        restart: HOUR * 3,
        calm: Some(5),
        slow_archive: NEVER,
        no_archive: NEVER,
        full_pool: NEVER,
        no_warehouse: 2..4,
    })
    .await;
    assert!(day.diary.denied.load(Ordering::SeqCst) >= 100);
    assert!(day.health.most_undelivered >= 500, "{} waited for the warehouse", day.health.most_undelivered);
}

#[tokio::test(start_paused = true)]
#[ignore = "takes more than ten minutes"]
async fn a_slow_and_then_a_missing_archive_needs_no_operator() {
    live(Hours {
        length: 7,
        restart: HOUR * 2 + Duration::from_secs(600),
        calm: None,
        slow_archive: 1..3,
        no_archive: 4..5,
        full_pool: NEVER,
        no_warehouse: 1..5,
    })
    .await;
}

#[tokio::test(start_paused = true)]
#[ignore = "takes more than ten minutes"]
async fn a_pool_that_is_full_for_hours_needs_no_operator_and_comes_back() {
    let lived = live(Hours {
        length: 6,
        restart: HOUR * 3,
        calm: None,
        slow_archive: NEVER,
        no_archive: NEVER,
        full_pool: 1..5,
        no_warehouse: 1..5,
    })
    .await;
    assert!(lived.diary.pressed.load(Ordering::SeqCst) >= 10);
    for name in ["first", "second"] {
        assert!(lived.diary.longest_gap(name) > HOUR, "the pool was full");
        let last = lived.diary.samples.lock().unwrap()[name].last().unwrap().duration_since(lived.start);
        assert!(last > lived.length - Duration::from_secs(600), "{name} never came back: {last:?}");
    }
}
