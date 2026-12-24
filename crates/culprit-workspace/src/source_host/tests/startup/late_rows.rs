//! The warehouse shows the rows or the marker of one database minutes late, with a batching window of 30 seconds, and the
//! collector restarts while they are on their way.

use super::shard::{self, Archive, Held, Reads, Samples, Sent, Warehouse, schedule};
use super::*;
use culprit_collector::clock;
use culprit_protocol::{CollectionTarget, DeliveryPhase};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};
use tokio::time::Instant;

/// The rows or markers of the first are late. The second shares its pool.
const DATABASES: [(&str, &str); 3] = [("late", "west"), ("beside", "west"), ("apart", "north")];
const WINDOW: Duration = Duration::from_secs(30);
/// What ADX needs after a window to make its rows visible.
const INGESTION: Duration = Duration::from_secs(9);
/// The first look comes at the end of the window. Then the marker leaves.
const MARKED_WITHIN: Duration = Duration::from_secs(35);

#[derive(Default)]
struct Log {
    samples: Samples,
    /// Where each range was last seen on its way.
    ranges: Mutex<BTreeMap<String, DeliveryEntry>>,
}

impl ServiceReporter for Log {
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        self.samples.collection(event)
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        self.samples.source_notice(notice)
    }
    fn delivery(&self, _: Option<&DeliveryEntry>, entry: Result<DeliveryEntry>) -> Result<()> {
        let entry = entry.expect("nothing fails while rows are late");
        self.ranges.lock().unwrap().insert(entry.range_id.clone(), entry);
        Ok(())
    }
}

impl shard::Accepted for Log {
    fn accepted(&self, database: &str) -> usize {
        self.samples.accepted(database)
    }
}

impl Log {
    /// The ranges that wait for what the warehouse holds back.
    fn waiting(&self, phase: DeliveryPhase) -> BTreeMap<String, DeliveryEntry> {
        let ranges = self.ranges.lock().unwrap();
        ranges.iter().filter(|(_, entry)| entry.phase == phase).map(|(id, entry)| (id.clone(), entry.clone())).collect()
    }
}

/// It samples activity every minute and knows that ADX batches for 30 seconds.
async fn collector(root: &Path, warehouse: &Warehouse) -> (CollectorConfig, CollectorRuntime) {
    let activity = schedule("activity", 60, ScheduledCollection::Activity { policy: ActivityPolicy::default() });
    let mut config = shard::config(root, &DATABASES, &[activity]);
    let TargetConfig::Adx(culprit_store_adx::write::WriteOptions { delivery, .. }) = &mut config.target else {
        panic!("the fixture delivers to ADX")
    };
    delivery.batching_window_seconds = Some(WINDOW.as_secs().try_into().unwrap());
    let reads = Reads::recorded();
    let runtime = shard::runtime(&Archive::default(), move |database, request| reads.answer(database, request));
    let runtime = runtime.with_sink(warehouse.sink());
    runtime.initialize(&config).await.unwrap();
    (config, runtime)
}

async fn collector_with_late(held: Held) {
    let root = tempfile::tempdir().unwrap();
    let warehouse = Warehouse::at(root.path());
    let (config, runtime) = collector(root.path(), &warehouse).await;
    let (log, start) = (Log::default(), Instant::now());

    let before = async {
        tokio::time::sleep(Duration::from_secs(100)).await;
        warehouse.hold(held, "late");
        let held_since = clock::now();
        tokio::time::sleep(Duration::from_secs(130)).await;
        held_since
    };
    let held_since = shard::during(&runtime, &config, &log, before).await;
    let phase = match held {
        Held::Rows => DeliveryPhase::AwaitingData,
        Held::Markers => DeliveryPhase::AwaitingPublication,
    };
    let waiting = log.waiting(phase);
    let after = async {
        // Less than six minutes after the first of them was sent.
        tokio::time::sleep(Duration::from_secs(100)).await;
        let released = clock::now();
        warehouse.release();
        tokio::time::sleep(Duration::from_secs(100)).await;
        released
    };
    let released = shard::during(&runtime, &config, &log, after).await;
    for (database, _) in DATABASES {
        log.samples.assert_on_time(database, start..Instant::now());
    }
    shard::everything_is_delivered(&runtime, &config, &log).await;

    let adapters = ConfiguredAdapters::new(&config, SourceMode::DeliveryOnly, &runtime).unwrap();
    let archived = adapters.open(RecoveryStart::Open).await.unwrap().recovery.committed_ranges().await.unwrap();
    let of_late = |range: &str| {
        let range = archived.iter().find(|known| known.range_id == range).unwrap();
        matches!(&range.source.target, CollectionTarget::Database(target) if target.database == "late")
    };
    let sent = warehouse.sent();
    let markers = sent.iter().filter(|sent| sent.batch.is_none()).collect::<Vec<_>>();
    // Everything arrived once.
    let times = |range: &str, batch: Option<&str>| {
        let same = |sent: &&Sent| sent.range_id == range && sent.batch.as_ref().map(|(_, id)| id.as_str()) == batch;
        sent.iter().filter(same).count()
    };
    for range in &archived {
        assert_eq!(times(&range.range_id, None), 1, "one marker for {}", range.range_id);
        for batch in range.batches.iter().filter(|batch| batch.delivery_required && !batch.rows.is_empty()) {
            assert_eq!(times(&range.range_id, Some(&batch.batch_id)), 1, "one transfer of {}", batch.batch_id);
        }
    }
    let queue = Outbox::inspect(&config.state.join("outbox"), 1, None).await.unwrap();
    assert_eq!((markers.len(), queue.captures), (archived.len(), 0));
    // The restart came in the middle of it.
    let late = waiting.keys().filter(|range| of_late(range)).collect::<BTreeSet<_>>();
    assert!(late.len() >= 2, "{waiting:#?}");
    let ranges = log.ranges.lock().unwrap();
    for (range, before) in waiting.iter().filter(|(range, _)| late.contains(range)) {
        let (marker, now) = (markers.iter().find(|marker| marker.range_id == *range).unwrap().at, &ranges[range]);
        assert_eq!(now.phase, DeliveryPhase::Retired);
        assert_eq!(now.times.admitted_ms, before.times.admitted_ms);
        assert_eq!(now.times.dispatched_ms, before.times.dispatched_ms, "the first dispatch keeps its time");
        let acknowledged = now.times.acknowledged_ms.unwrap();
        match held {
            Held::Rows => {
                assert_eq!(before.times.acknowledged_ms, None);
                assert!(marker >= released, "no marker for a range that isn't complete");
                assert!(acknowledged >= released.timestamp_millis());
            }
            Held::Markers => {
                assert_eq!(before.times.acknowledged_ms, Some(acknowledged));
                assert!(marker < released && acknowledged < released.timestamp_millis());
            }
        }
    }
    // The other databases didn't notice.
    let mut readable = 0;
    for marker in markers.iter().filter(|marker| !of_late(&marker.range_id)) {
        let first = sent.iter().find(|sent| sent.range_id == marker.range_id).unwrap().at;
        if (held_since..released).contains(&first) {
            readable += 1;
            assert!(marker.at - first <= chrono::TimeDelta::from_std(MARKED_WITHIN).unwrap(), "{marker:?}");
        }
    }
    assert!(readable >= 10, "{readable} ranges of the other databases");
}

#[tokio::test(start_paused = true)]
async fn rows_that_come_late_hold_back_only_their_own_marker_also_across_a_restart() {
    collector_with_late(Held::Rows).await;
}

#[tokio::test(start_paused = true)]
async fn a_marker_that_comes_late_holds_nothing_back_and_is_not_sent_again_after_a_restart() {
    collector_with_late(Held::Markers).await;
}

/// Of the 90 seconds, 78 are the two windows with their ingestion. The archive, the pause until the next look and the
/// calls themselves share the rest.
#[tokio::test(start_paused = true)]
async fn the_collector_adds_little_to_the_two_windows_of_the_warehouse() {
    let root = tempfile::tempdir().unwrap();
    let warehouse = Warehouse::at(root.path()).with_windows(WINDOW, INGESTION);
    let (config, runtime) = collector(root.path(), &warehouse).await;
    let log = Log::default();
    shard::during(&runtime, &config, &log, tokio::time::sleep(Duration::from_secs(600))).await;
    shard::everything_is_delivered(&runtime, &config, &log).await;

    let adapters = ConfiguredAdapters::new(&config, SourceMode::DeliveryOnly, &runtime).unwrap();
    let archived = adapters.open(RecoveryStart::Open).await.unwrap().recovery.committed_ranges().await.unwrap();
    let sent = warehouse.sent();
    let mut readable_after = archived
        .iter()
        .map(|range| {
            let collected = culprit_model::parse_utc_instant(&range.collected_until).unwrap();
            let marker = sent.iter().find(|sent| sent.batch.is_none() && sent.range_id == range.range_id).unwrap();
            (marker.visible - collected).to_std().unwrap()
        })
        .collect::<Vec<_>>();
    readable_after.sort();
    let (count, slowest) = (readable_after.len(), *readable_after.last().unwrap());
    let middle = readable_after[count / 2];
    assert!(count >= 80 && slowest <= Duration::from_secs(90), "{count} ranges, {middle:?} at the median, {slowest:?}");
}
