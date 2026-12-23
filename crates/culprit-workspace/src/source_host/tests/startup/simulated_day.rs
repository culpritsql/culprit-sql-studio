//! A day of the collector on a paused clock. The login has rights in its database only, the archive and the warehouse
//! are slow, one pool is full for hours, and the service restarts twice. None of that may need an operator.

use super::shard::{self, Archive, Reads, schedule};
use super::*;
use culprit_model::ErrorCode;
use culprit_protocol::{CollectionStatus, HeldCaptures};
use std::{collections::BTreeMap, net::SocketAddr, ops::Range, sync::Mutex};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    time::Instant,
};

const HOUR: Duration = Duration::from_secs(3_600);
const DAY: Duration = Duration::from_secs(24 * 3_600);
/// The service stops here, in the middle of the slow archive and of the full pool, and starts again at once.
const RESTARTS: [Duration; 2] = [Duration::from_secs(4 * 3_600 + 600), Duration::from_secs(13 * 3_600)];
const SLOW_ARCHIVE: Range<u64> = 3..5;
const NO_ARCHIVE: Range<u64> = 8..9;
const FULL_POOL: Range<u64> = 11..15;

/// The first is on its own. The other two share a pool.
const DATABASES: [(&str, &str); 3] = [("quiet", "quiet"), ("first", "pool"), ("second", "pool")];
/// Longest time between two samples of a database that nothing holds back.
const LONGEST_GAP: Duration = Duration::from_secs(75);
/// Every incident lasts 20 minutes, and the same one is back ten minutes later.
const INCIDENT: Duration = Duration::from_secs(20 * 60);
const INCIDENT_AGAIN: Duration = Duration::from_secs(30 * 60);
/// How often the health output is read. What is over by the next look stays unseen.
const LOOK: Duration = Duration::from_secs(15);
/// What the queue may hold at any time. An hour without an archive has to fit.
const MOST_CAPTURES: u32 = 400;

fn hour(day: Instant) -> u64 {
    day.elapsed().as_secs() / HOUR.as_secs()
}

/// What a database answers at this time of the day. It is in use or idle.
fn answer(
    [busy, idle]: &[Reads; 2],
    database: &str,
    request: &CollectionRequest,
    day: Instant,
) -> Result<Box<TelemetrySource>> {
    if database != DATABASES[0].0 && FULL_POOL.contains(&hour(day)) {
        return Err(CollectionStop::Pressure.error());
    }
    if request.selection.collection() != TelemetryCollection::Activity {
        return Err(culprit_model::Error::new(ErrorCode::PermissionDenied, "needs a right on the server"));
    }
    let in_use = day.elapsed().as_secs() % INCIDENT_AGAIN.as_secs() < INCIDENT.as_secs();
    let reads = if in_use { busy } else { idle };
    reads.answer(database, request)
}

/// How often a diagnosis was stuck because its history moved, from the health output.
#[derive(Debug, Default)]
struct Stuck {
    looks: u32,
    oldest_seconds: u64,
    moved: BTreeMap<String, u32>,
}

impl Stuck {
    async fn look(&mut self, address: SocketAddr) {
        let Some(metrics) = metrics(address).await else { return };
        self.looks += 1;
        for line in metrics.lines() {
            if let Some(age) = line.strip_prefix("culprit_collector_diagnosis_oldest_pending_age_seconds ") {
                self.oldest_seconds = self.oldest_seconds.max(age.parse().unwrap());
            } else if let Some(moved) = line.strip_prefix("culprit_collector_diagnosis_stale{moved=\"") {
                *self.moved.entry(moved.split('"').next().unwrap().to_owned()).or_default() += 1;
            }
        }
    }
}

/// None while the service starts.
async fn metrics(address: SocketAddr) -> Option<String> {
    let mut socket = TcpStream::connect(address).await.ok()?;
    socket.write_all(b"GET /metrics HTTP/1.1\r\n\r\n").await.ok()?;
    let mut reply = String::new();
    socket.read_to_string(&mut reply).await.ok()?;
    reply.contains("culprit_collector_uptime_seconds").then_some(reply)
}

#[derive(Default)]
struct Diary {
    samples: Mutex<BTreeMap<String, Vec<Instant>>>,
    denied: AtomicUsize,
    pressed: AtomicUsize,
    full: AtomicUsize,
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
            other => panic!("nothing else goes wrong on this day: {other:?}"),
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

fn day_config(root: &Path) -> CollectorConfig {
    let schedules = [
        schedule("activity", 60, ScheduledCollection::Activity { policy: ActivityPolicy::default() }),
        schedule("refused", 1_800, ScheduledCollection::Snapshot { dataset: SnapshotDataset::Jobs }),
    ];
    let mut config = shard::config(root, &DATABASES, &schedules);
    config.health_listen = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    // The pool is sampled less often, which keeps the test short.
    for target in config.inventory.targets.iter_mut().filter(|target| target.admission_group == "pool") {
        target.schedules[0].every_seconds = 300;
    }
    config
}

#[tokio::test(start_paused = true)]
async fn a_whole_day_with_refused_reads_slow_stores_and_a_full_pool_needs_no_operator() {
    let (root, clock) = (tempfile::tempdir().unwrap(), std::time::Instant::now());
    let config = day_config(root.path());
    let (day, archive, reads) = (Instant::now(), Archive::default(), [Reads::recorded(), Reads::recorded().idle()]);
    let runtime = shard::runtime(&archive, move |database, request| answer(&reads, database, request, day));
    runtime.initialize(&config).await.unwrap();

    let diary = Diary::default();
    let (mut most, mut stuck) = (0, Stuck::default());
    for until in [RESTARTS[0], RESTARTS[1], DAY] {
        let cancellation = CancellationToken::new();
        let run = runtime.run(&config, SourceMode::Collect, &cancellation, None, &diary);
        tokio::pin!(run);
        while day.elapsed() < until {
            archive.answers(!NO_ARCHIVE.contains(&hour(day)));
            archive.uploads_take(Duration::from_secs(if SLOW_ARCHIVE.contains(&hour(day)) { 5 } else { 0 }));
            let five_minutes = async {
                for _ in 0..20 {
                    tokio::time::sleep(LOOK).await;
                    stuck.look(config.health_listen).await;
                }
            };
            tokio::select! {
                biased;
                result = &mut run => panic!("the collector stopped after {:?}: {result:?}", day.elapsed()),
                () = five_minutes => {}
            }
            let queue = Outbox::inspect(&config.state.join("outbox"), 256, None).await.unwrap();
            assert_eq!(queue.held(), HeldCaptures::default(), "after {:?}", day.elapsed());
            most = most.max(queue.captures);
        }
        cancellation.cancel();
        run.await.unwrap();
    }

    println!("{most} captures at most, {stuck:?}, {} s", clock.elapsed().as_secs());
    assert!(stuck.looks > 5_000, "the health output was read {} times", stuck.looks);
    assert!(most <= MOST_CAPTURES, "the queue held {most} captures");
    assert_eq!(diary.full.load(Ordering::SeqCst), 0);
    assert!(diary.denied.load(Ordering::SeqCst) >= 100);
    assert!(diary.pressed.load(Ordering::SeqCst) >= 10);
    let samples = diary.samples.lock().unwrap();
    let longest = |name: &str| samples[name].windows(2).map(|pair| pair[1] - pair[0]).max().unwrap();
    assert!(longest("quiet") <= LONGEST_GAP, "{:?} without a sample", longest("quiet"));
    for name in ["first", "second"] {
        assert!(longest(name) > HOUR, "the pool was full");
        let last = samples[name].last().unwrap().duration_since(day);
        assert!(last > DAY - Duration::from_secs(600), "{name} never came back: {last:?}");
    }
    // Whatever is left was made in the last minutes.
    let queue = Outbox::inspect(&config.state.join("outbox"), 256, None).await.unwrap();
    assert!(queue.captures < 20, "{} captures are left", queue.captures);
}
