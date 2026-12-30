//! How long the archive can be away, at the load of a real shard: five databases in three pools, 115 schedules.

use super::shard::{Accepted, Reads, Shard, found_no_slot, schedule, until};
use super::*;
use culprit_core::evidence::settled_diagnostic_parent;
use culprit_protocol::{CollectionStatus, OutboxCaptureState};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};
use tokio::time::Instant;

const DATABASES: [(&str, &str); 5] =
    [("one", "west"), ("two", "west"), ("three", "north"), ("four", "east"), ("five", "east")];
const SCHEDULES: usize = 23;
/// A poll is due every minute and may start this much later.
const LONGEST_GAP: Duration = Duration::from_secs(75);
const STEP: Duration = Duration::from_secs(15);
const COLLECTED_PER_SECOND: f64 = 1.45;
/// So a queue of any length empties in less than its outage took.
const ENOUGH_PER_SECOND: f64 = 4.0 * COLLECTED_PER_SECOND;
const SOON: Duration = Duration::from_millis(50);

fn schedules(reads: &Reads) -> Vec<FleetSchedule> {
    let mut schedules = vec![
        schedule("activity", 60, ScheduledCollection::Activity { policy: ActivityPolicy::default() }),
        schedule("deadlocks", 60, ScheduledCollection::DeadlockHistory { window_seconds: 300, overlap_seconds: 0 }),
        schedule("resources", 480, ScheduledCollection::ResourceHistory { window_seconds: 3_600, overlap_seconds: 0 }),
    ];
    let empty = [SnapshotDataset::Cleanup, SnapshotDataset::StatementCounters, SnapshotDataset::Columns];
    let mut datasets = reads.datasets().chain(empty).collect::<Vec<_>>();
    datasets.truncate(SCHEDULES - schedules.len());
    for (index, dataset) in datasets.into_iter().enumerate() {
        // The first stands in for query history, which takes as much room for every interval that it reads.
        let every_seconds = match index {
            0 => 120,
            1 => 3_600,
            2 => 21_600,
            _ => 480,
        };
        let collection = ScheduledCollection::Snapshot { dataset };
        schedules.push(schedule(format!("snapshot-{index}"), every_seconds, collection));
    }
    assert_eq!(schedules.len(), SCHEDULES);
    schedules
}

/// The samples of each database, and whatever else went wrong.
#[derive(Default)]
struct Log {
    samples: Mutex<BTreeMap<String, Vec<(Instant, String)>>>,
    unexpected: Mutex<BTreeSet<String>>,
}

impl Log {
    /// The longest time between two samples of one database, up to now.
    fn longest_gap(&self, since: Instant) -> Duration {
        let samples = self.samples.lock().unwrap();
        assert!(samples.len() <= DATABASES.len());
        let gaps = DATABASES.iter().map(|(name, _)| {
            let times = samples.get(*name).into_iter().flatten().map(|(at, _)| *at).filter(|at| *at >= since);
            let times = times.chain([Instant::now()]).collect::<Vec<_>>();
            times.windows(2).map(|pair| pair[1] - pair[0]).max().unwrap_or_else(|| Instant::now() - since)
        });
        gaps.max().unwrap()
    }
}

impl ServiceReporter for Log {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        if found_no_slot(event) {
            return Ok(());
        }
        if event.status != CollectionStatus::Complete {
            let what = format!("{}: {:?} {:?} {:?}", event.schedule, event.status, event.error_code, event.diagnostic);
            self.unexpected.lock().unwrap().insert(what);
        } else if event.schedule == "activity" {
            let sample = (Instant::now(), event.capture.as_ref().unwrap().observation_id.clone());
            self.samples.lock().unwrap().entry(event.connection.clone()).or_default().push(sample);
        }
        Ok(())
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
        self.samples.lock().unwrap().get(database).map_or(0, Vec::len)
    }
}

async fn shard(limits: OutboxLimits) -> Shard<Log> {
    let reads = Reads::recorded();
    let schedules = schedules(&reads);
    Shard::new(&DATABASES, &schedules, limits, move |database, request| reads.answer(database, request)).await
}

impl Shard<Log> {
    /// Captures that the archive or a diagnosis still waits for. The others stay to be compared with the next ones.
    async fn waiting(&self) -> i64 {
        let queue = Outbox::inspect(&self.config.state.join("outbox"), 1, None).await.unwrap();
        i64::from(queue.unarchived).max(super::full_queue::undiagnosed(&self.config.state))
    }

    /// Three times what the schedules need to fill the queue. It has to be full, and empty again, within this time.
    fn at_most(&self) -> Duration {
        Duration::from_secs_f64(3.0 * f64::from(self.config.limits.max_captures) / COLLECTED_PER_SECOND)
    }

    /// Asked before a run ends, because that cancels the read in progress.
    fn assert_nothing_unexpected(&self) {
        let unexpected = self.log.unexpected.lock().unwrap();
        assert!(unexpected.is_empty(), "{unexpected:#?}");
    }

    /// How long every poll was on time without the archive. Most reads are due every eight minutes, all at once, and
    /// the archive goes away halfway between two of those times.
    async fn covered_without_archive(&self) -> Duration {
        tokio::time::sleep(Duration::from_secs(720)).await;
        let usual = Instant::now() - Duration::from_secs(300);
        self.assert_nothing_unexpected();
        assert!(self.log.longest_gap(usual) <= LONGEST_GAP, "too much for one shard");
        self.archive.answers(false);
        let gone = Instant::now();
        let too_late = async || self.log.longest_gap(gone) > LONGEST_GAP;
        until(&self.config, "a full queue holds back a poll", (self.at_most(), STEP), too_late).await;
        self.assert_nothing_unexpected();
        // Up to the last sample before the gap.
        gone.elapsed().saturating_sub(LONGEST_GAP)
    }

    /// While the queue is still long.
    async fn archived_per_second(&self) -> f64 {
        const CAPTURES: u64 = 200;
        let known = self.archive.commits();
        let more_than = async |captures| {
            let taken = async || self.archive.commits() > captures;
            until(&self.config, "the archive takes captures again", (self.at_most(), SOON), taken).await;
        };
        more_than(known).await;
        let first = Instant::now();
        more_than(known + CAPTURES).await;
        CAPTURES as f64 / first.elapsed().as_secs_f64()
    }

    /// How long the queue needs to empty itself while collection goes on.
    async fn emptied_with_archive(&self) -> Duration {
        self.archive.answers(true);
        let back = Instant::now();
        let speed = self.archived_per_second().await;
        println!("the archive takes {speed:.1} captures a second");
        assert!(speed >= ENOUGH_PER_SECOND, "only {speed:.1} captures a second");
        let nearly_empty = async || self.waiting().await <= 40;
        until(&self.config, "the queue is nearly empty", (self.at_most(), STEP), nearly_empty).await;
        let empty = Instant::now();
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert!(self.log.longest_gap(empty) <= LONGEST_GAP, "polls have to be on time again");
        // The run ends with a sample that is still on its way to the archive.
        let known = self.log.accepted("one");
        let sampled = async || self.log.accepted("one") > known;
        until(&self.config, "another sample", (LONGEST_GAP, SOON), sampled).await;
        self.assert_nothing_unexpected();
        empty - back
    }
}

/// Every sample is in the archive or still in the queue, and the archive has a diagnosis of each. What was collected at
/// the very end may still be on its way.
async fn assert_nothing_was_lost(shard: &Shard<Log>) {
    // To list a long archive takes longer than that.
    let until = Instant::now() - Duration::from_secs(120);
    let queue = Outbox::inspect(&shard.config.state.join("outbox"), 100, None).await.unwrap();
    assert_eq!(queue.next_cursor, None);
    let ready = queue.entries.into_iter().filter(|entry| entry.state == OutboxCaptureState::Ready);
    let queued = ready.map(|entry| entry.capture.observation_id).collect::<BTreeSet<_>>();
    let (mut archived, mut diagnosed) = (BTreeSet::new(), BTreeSet::new());
    for range in shard.archived().await {
        diagnosed.extend(settled_diagnostic_parent(&range.source).map(|parent| parent.capture.observation_id.clone()));
        archived.insert(range.capture.observation_id);
    }
    let samples = shard.log.samples.lock().unwrap();
    let samples = samples.values().flatten().collect::<Vec<_>>();
    println!("{} samples, {} captures in the archive", samples.len(), archived.len());
    let lost = samples.iter().filter(|(_, id)| !archived.contains(id) && !queued.contains(id)).count();
    let undiagnosed = samples.iter().filter(|(at, id)| *at < until && !diagnosed.contains(id)).count();
    assert_eq!((lost, undiagnosed), (0, 0), "of {} samples", samples.len());
}

/// A sixteenth of the default queue, which on average lasts for six minutes at this load. All the reads that are due at
/// once can cost so small a queue two of them.
#[tokio::test(start_paused = true)]
async fn polls_go_on_without_an_archive_and_nothing_that_they_saw_is_lost() {
    let max_captures = OutboxLimits::default().max_captures / 16;
    let shard = shard(OutboxLimits { max_captures, ..OutboxLimits::default() }).await;
    let (covered, emptied) =
        shard.during(async { (shard.covered_without_archive().await, shard.emptied_with_archive().await) }).await;
    println!("{max_captures} captures: {covered:?} without the archive, empty again after {emptied:?}");
    assert_nothing_was_lost(&shard).await;
    assert!(covered > Duration::from_secs(4 * 60), "only {covered:?}");
}

/// Run it with `--config .cargo/simulated-days.toml` and `--ignored --nocapture` after a change to the limits, to the
/// schedules or to what one read leaves. It takes about three minutes.
#[tokio::test(start_paused = true)]
#[ignore = "collects more than 8,000 captures"]
async fn the_default_queue_covers_more_than_an_hour_without_an_archive() {
    let (shard, clock) = (shard(OutboxLimits::default()).await, std::time::Instant::now());
    let covered = shard.during(shard.covered_without_archive()).await;
    println!("{covered:?} without the archive; the test took {:?}", clock.elapsed());

    let full = Outbox::inspect(&shard.config.state.join("outbox"), 1, None).await.unwrap();
    println!("{} captures take {} MiB", full.captures, full.charged_bytes >> 20);
    let start = std::time::Instant::now();
    let mut outbox = Outbox::open(shard.local.host.capture_admission(), &shard.config.state.join("outbox")).unwrap();
    outbox.recover().await.unwrap();
    println!("a start with them takes {:?}", start.elapsed());
    let look = std::time::Instant::now();
    outbox.status(1, None).await.unwrap();
    println!("a look at the queue takes {:?}", look.elapsed());
    drop(outbox);

    // Only what the end of that run cancelled.
    shard.log.unexpected.lock().unwrap().clear();
    let emptied = shard.during(shard.emptied_with_archive()).await;
    println!("empty again after {emptied:?}; the test took {:?}", clock.elapsed());
    assert_nothing_was_lost(&shard).await;
    assert!(covered > Duration::from_secs(3_600), "only {covered:?}");
}
