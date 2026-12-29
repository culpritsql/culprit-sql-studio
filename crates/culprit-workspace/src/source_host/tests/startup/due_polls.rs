//! Two, two and one databases share three pools, and the collector's own disk is slow. One database has a large read whose
//! rows arrive page by page. Whatever the collector does with a read after the server is done, no due poll waits for all
//! of it, and in the end every sample has its diagnosis, also after a restart with a backlog.

use super::shard::{Accepted, Reads, Shard, schedule};
use super::*;
use culprit_admission::disk::slow::{self, Disk};
use culprit_core::telemetry::{BuiltinCaptureFiles, CollectionDescription, SourceCompletion, TelemetrySource};
use culprit_model::{error::StoppedRead, error_detail::CollectionStop};
use culprit_protocol::source_observation::SourceObservation;
use culprit_protocol::{CaptureSource, CollectionStatus, HeldCaptures, SourceShutdown, TelemetryStream, WorkTimes};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use tokio::time::Instant;

const DATABASES: [(&str, &str); 5] =
    [("large", "west"), ("beside", "west"), ("third", "north"), ("fourth", "north"), ("alone", "east")];
const LONGEST_GAP: Duration = Duration::from_secs(75);
/// How long each piece of work on the collector's own disk takes.
const SLOW: Duration = Duration::from_millis(150);
/// The polls alone need more than a minute for all databases, so the diagnoses fall behind.
const TOO_SLOW: Duration = Duration::from_millis(600);
/// The large read, on the server.
const LARGE: &str = "columns";
const PAGES: usize = 30;
const PAGE_TAKES: Duration = Duration::from_millis(150);
/// The collector restarts between two runs. The last one begins with the backlog of the third, and all polls are due. The
/// polls leave the large read no opening, so it gets its turn only in a long run. The number says how often at least.
const RUNS: [(Duration, Duration, usize); 4] = [
    (Duration::from_secs(1_200), SLOW, 1),
    (Duration::from_secs(300), SLOW, 0),
    (Duration::from_secs(1_500), TOO_SLOW, 0),
    (Duration::from_secs(1_200), SLOW, 1),
];

/// A read in many pages. Their rows wouldn't change how long anything takes, so they have none.
struct Large(Box<TelemetrySource>);

#[async_trait::async_trait]
impl CaptureSource<BuiltinCaptureFiles> for Large {
    async fn describe(&mut self) -> Result<CollectionDescription> {
        self.0.describe().await
    }
    fn stopped_read(&self) -> Option<StoppedRead> {
        self.0.stopped_read()
    }
    fn query_count(&self) -> u32 {
        self.0.query_count()
    }
    async fn read_page(&mut self, _: TelemetryStream, cursor: Option<&str>) -> Result<CollectionRead> {
        tokio::time::sleep(PAGE_TAKES).await;
        let page = cursor.map_or(1, |cursor| cursor.parse::<usize>().unwrap());
        Ok(CollectionRead::Page { records: vec![], next_cursor: (page < PAGES).then(|| (page + 1).to_string()) })
    }
    async fn finish(&mut self) -> Result<SourceCompletion> {
        self.0.finish().await
    }
    async fn close(&mut self) -> SourceShutdown {
        self.0.close().await
    }
}

#[derive(Default)]
struct Log {
    asked: Arc<Mutex<BTreeMap<String, Instant>>>,
    /// When the server was asked, by schedule and database.
    reads: Mutex<BTreeMap<(String, String), Vec<Instant>>>,
    times: Mutex<BTreeMap<String, Vec<WorkTimes>>>,
    /// How often the time of the large read was over before its last page.
    cut_short: Mutex<usize>,
    /// The samples that need a diagnosis, and when each one was kept.
    sampled: Mutex<BTreeSet<(Instant, String)>>,
}

impl ServiceReporter for Log {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        if event.schedule == LARGE && event.status == CollectionStatus::Incomplete(CollectionStop::TimedOut) {
            *self.cut_short.lock().unwrap() += 1;
            return Ok(());
        }
        assert_eq!(event.status, CollectionStatus::Complete, "{} of {}: {event:?}", event.schedule, event.target);
        let asked = self.asked.lock().unwrap()[&event.target];
        self.reads.lock().unwrap().entry((event.schedule.clone(), event.target.clone())).or_default().push(asked);
        self.times.lock().unwrap().entry(event.schedule.clone()).or_default().push(event.times);
        if event.schedule == "activity" {
            let sample = event.capture.as_ref().unwrap().observation_id.clone();
            self.sampled.lock().unwrap().insert((Instant::now(), sample));
        }
        Ok(())
    }
    fn outbox_full(&self, error: &culprit_model::Error, _: HeldCaptures) -> Result<()> {
        panic!("a read has to wait for room: {error:?}")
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
        self.reads.lock().unwrap().get(&("activity".into(), database.into())).map_or(0, Vec::len)
    }
}

impl Log {
    /// When the server was asked.
    fn asked(&self, schedule: &str, database: &str, during: [Instant; 2]) -> Vec<Instant> {
        let reads = self.reads.lock().unwrap();
        let asked = reads.get(&(schedule.to_owned(), database.to_owned())).into_iter().flatten().copied();
        asked.filter(|at| (during[0]..during[1]).contains(at)).collect()
    }

    /// The longest time between two samples of a schedule.
    fn longest_gap(&self, schedule: &str, database: &str, during: [Instant; 2]) -> Duration {
        let asked = self.asked(schedule, database, during);
        asked.windows(2).map(|pair| pair[1] - pair[0]).max().unwrap()
    }

    /// The usual and the longest time of each part since the last call.
    fn print_times(&self) {
        for (schedule, times) in std::mem::take(&mut *self.times.lock().unwrap()) {
            let mut parts = BTreeMap::<&str, Vec<u64>>::new();
            times.iter().flat_map(WorkTimes::parts).for_each(|(part, ms)| parts.entry(part).or_default().push(ms));
            for (part, mut ms) in parts {
                ms.sort_unstable();
                println!("  {schedule} {part}: {} ms, at most {} ms", ms[ms.len() / 2], ms[ms.len() - 1]);
            }
        }
    }

    /// How many samples have no diagnosis, of those that are older than five minutes.
    async fn undiagnosed(&self, shard: &Shard<Self>) -> (usize, usize) {
        let recent = Instant::now() - Duration::from_secs(300);
        let mut waiting = self.sampled.lock().unwrap().clone();
        waiting.retain(|(at, _)| *at < recent);
        let samples = waiting.len();
        for range in shard.archived().await {
            if let SourceObservation::Diagnostics(description) = range.source.observation {
                waiting.retain(|(_, sample)| *sample != description.parent.capture.observation_id);
            }
        }
        (waiting.len(), samples)
    }
}

#[tokio::test(start_paused = true)]
async fn a_slow_disk_and_a_large_read_keep_no_due_poll_waiting_and_every_sample_is_analyzed() {
    let schedules = [
        schedule("activity", 60, ScheduledCollection::Activity { policy: ActivityPolicy::default() }),
        schedule("deadlocks", 60, ScheduledCollection::DeadlockHistory { window_seconds: 300, overlap_seconds: 0 }),
    ];
    let mut large = schedule(LARGE, 300, ScheduledCollection::Snapshot { dataset: SnapshotDataset::Columns });
    (large.budget.total_timeout_ms, large.budget.statement_timeout_ms) = (30_000, 1_500);
    let (reads, asked) = (Reads::recorded(), Arc::<Mutex<BTreeMap<String, Instant>>>::default());
    let seen = asked.clone();
    let answer = move |database: &str, request: &CollectionRequest| {
        seen.lock().unwrap().insert(database.into(), Instant::now());
        let source = reads.answer(database, request)?;
        let is_large = request.selection == CollectionSelection::plain_snapshot(SnapshotDataset::Columns);
        Ok(if is_large { Box::new(Large(source)) } else { source })
    };
    let mut shard = Shard::<Log>::new(&DATABASES, &schedules, OutboxLimits::default(), answer).await;
    shard.config.inventory.targets[0].schedules.push(large);
    shard.log.asked = asked;

    let mut late = vec![];
    for (run, (lasts, piece, large_reads)) in RUNS.into_iter().enumerate() {
        slow::becomes(Disk { piece, ..Disk::default() });
        let start = Instant::now();
        shard.during(tokio::time::sleep(lasts)).await;
        // Nothing is known about the reads of a new run, so its first minute has no last start to count from.
        let settled = [start + Duration::from_secs(60), start + lasts];
        let gaps = ["activity", "deadlocks"].map(|schedule| {
            DATABASES.map(|(database, _)| shard.log.longest_gap(schedule, database, settled).as_millis())
        });
        let first =
            DATABASES.map(|(database, _)| shard.log.asked("activity", database, [start, start + lasts])[0] - start);
        let (undiagnosed, samples) = shard.log.undiagnosed(&shard).await;
        let large = shard.log.asked(LARGE, "large", settled);
        let large = large.iter().map(|at| (*at - start).as_secs()).collect::<Vec<_>>();
        let cut_short = std::mem::take(&mut *shard.log.cut_short.lock().unwrap());
        println!(
            "run {run}, {piece:?} for each piece: first polls after {first:?}, longest gaps {gaps:?} ms, {undiagnosed} of {samples} undiagnosed, \
             large reads after {large:?} s, {cut_short} of them cut short"
        );
        shard.log.print_times();
        assert!(large.len() >= large_reads, "run {run}: {large:?}");
        if piece == SLOW {
            let waited = gaps.into_iter().flatten().chain(first.map(|wait| wait.as_millis()));
            late.extend(waited.filter(|gap| *gap > LONGEST_GAP.as_millis()).map(|gap| (run, gap)));
            assert_eq!((undiagnosed, cut_short), (0, 0), "run {run}: {samples} samples");
        } else {
            assert!(undiagnosed > 20, "the last run needs a backlog: {undiagnosed} of {samples}");
        }
    }
    slow::becomes(Disk::default());
    assert!(late.is_empty(), "these had no sample for too long: {late:?}");
}
