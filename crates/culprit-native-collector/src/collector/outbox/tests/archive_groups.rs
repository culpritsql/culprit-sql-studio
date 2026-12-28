//! The archive takes a group of captures side by side. How fast a queue leaves that way, and what a stop leaves behind.
use super::restored_diagnostics::{observation, pending_update};
use super::*;
use crate::collector::delivery::{
    driver::DeliveryPolicy,
    file_sink::FileTelemetrySink,
    journal::DeliveryJournal,
    object_store::{NativeRecovery, ObjectRecoveryStore, memory_fixture::MemoryBlobs},
    recovery::*,
    worker::{DeliveryJournals, DeliveryWorker},
};
use culprit_evidence::delivery::{mutations::Fence, object_store::transport::*, recovery::RecoveryOrder};
use culprit_model::plan::digest;
use culprit_protocol::OutboxLimits;
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{sync::Notify, sync::Semaphore, time::Instant};
use tokio_util::sync::CancellationToken;

/// A store in the same region, with as many requests at once as the transports of both clouds have.
const ROUND_TRIP: Duration = Duration::from_millis(30);
const REQUESTS_AT_ONCE: usize = 8;
/// How many requests of eight captures may wait for one another. About 46 do: 16 for the commits, 20
/// for what the four diagnoses read, 6 to prepare the group, and those that wait for a retirement.
const LONGEST_CHAIN: f64 = 52.0;

struct DistantArchive {
    blobs: MemoryBlobs,
    requests: Semaphore,
    asked: AtomicUsize,
    /// The archive still does what this request asks for, but nobody hears of it.
    last: AtomicUsize,
    stopped: Notify,
}
impl DistantArchive {
    async fn answer<T>(&self, work: impl Future<Output = T>) -> T {
        let _request = self.requests.acquire().await.unwrap();
        tokio::time::sleep(ROUND_TRIP).await;
        let (asked, last) = (self.asked.fetch_add(1, Ordering::SeqCst) + 1, self.last.load(Ordering::SeqCst));
        if asked < last {
            return work.await;
        }
        if asked == last {
            work.await;
            self.stopped.notify_one();
        }
        std::future::pending().await
    }
}
#[async_trait::async_trait]
impl ObjectReadTransport for DistantArchive {
    async fn get(&self, key: &str) -> Result<Option<ObjectRead>> {
        self.answer(self.blobs.get(key)).await
    }
}
#[async_trait::async_trait]
impl ObjectTransport for DistantArchive {
    async fn put(&self, key: &str, bytes: Vec<u8>, condition: WriteCondition<'_>) -> Result<ObjectWrite> {
        self.answer(self.blobs.put(key, bytes, condition)).await
    }
    async fn put_file(&self, key: &str, upload: FileUpload) -> Result<ObjectWrite> {
        self.answer(self.blobs.put_file(key, upload)).await
    }
}

struct Machine {
    root: tempfile::TempDir,
    archive: Arc<DistantArchive>,
    contract: Contract,
}
struct Started {
    outbox: Outbox,
    store: Arc<ObjectRecoveryStore>,
    owner: Fence,
}
impl Machine {
    /// With this many samples, and a diagnosis of each.
    async fn with_samples(samples: usize) -> (Self, Started) {
        culprit_admission::durable_fs::skip_the_disk();
        let archive = Arc::new(DistantArchive {
            blobs: MemoryBlobs::default(),
            requests: Semaphore::new(REQUESTS_AT_ONCE),
            asked: AtomicUsize::new(0),
            last: AtomicUsize::new(usize::MAX),
            stopped: Notify::new(),
        });
        let contract =
            Contract::new("pipeline".into(), "shard-0".into(), "file:test".into(), digest(b"schema")).unwrap();
        let machine = Self { root: tempfile::tempdir().unwrap(), archive, contract };
        let store =
            ObjectRecoveryStore::create(NativeRecovery::fixture(), machine.archive.clone(), machine.contract.clone())
                .await
                .unwrap();
        let admission = crate::collector::capture::test_capture_admission();
        let outbox =
            Outbox::create_remote(admission, &machine.path("outbox"), OutboxLimits::default(), store.id()).unwrap();
        let mut started = Self::start(outbox, store).await;
        for sample in 0..samples {
            let at = format!("2020-01-01T06:00:{sample:02}Z");
            super::eviction::activity(&mut started.outbox, &at, Some(observation())).await;
            let input = started.outbox.next_diagnostic_input(DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap().unwrap();
            let update = pending_update(&input, &at);
            started.outbox.commit_diagnostics(input, update).await.unwrap();
        }
        (machine, started)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }
    async fn start(mut outbox: Outbox, store: ObjectRecoveryStore) -> Started {
        outbox.recover().await.unwrap();
        let owner = store.acquire().await.unwrap();
        let high = store.diagnostic_heads(None, 1).await.unwrap().high_sequence;
        outbox.begin_remote_epoch(&owner, high).await.unwrap();
        Started { outbox, store: Arc::new(store), owner }
    }
    async fn restart(&self) -> Started {
        self.archive.last.store(usize::MAX, Ordering::SeqCst);
        let store = ObjectRecoveryStore::open(NativeRecovery::fixture(), self.archive.clone(), self.contract.clone())
            .await
            .unwrap();
        let admission = crate::collector::capture::test_capture_admission();
        Self::start(Outbox::open(admission, &self.path("outbox")).unwrap(), store).await
    }
    fn journal(&self, name: &str) -> DeliveryJournal {
        let (path, contract) = (self.path(name), self.contract.clone());
        if path.exists() { DeliveryJournal::open(&path, contract) } else { DeliveryJournal::create(&path, contract) }
            .unwrap()
    }
    /// The whole worker runs until the archive has every capture, or until its last request. True for the former.
    async fn archives_everything(&self, started: &Started) -> bool {
        let (mut archive, mut analytical) = (self.journal("archive"), self.journal("analytical"));
        let (path, contract) = (self.path("warehouse"), self.contract.clone());
        let recovery = started.store.clone();
        let sink = if path.exists() {
            FileTelemetrySink::open(&path, contract, recovery)
        } else {
            FileTelemetrySink::create(&path, contract, recovery)
        };
        let sink = sink.unwrap();
        // The warehouse shows its rows at once, so ranges are retired while others are committed.
        let policy = DeliveryPolicy { visibility_delay_ms: 1, ..DeliveryPolicy::default() };
        let mut worker = DeliveryWorker::new(
            started.outbox.delivery(),
            DeliveryJournals { archive: &mut archive, analytical: &mut analytical },
            started.store.as_ref(),
            &sink,
            started.owner.clone(),
            self.contract.clone(),
            policy,
        )
        .unwrap();
        let queue = started.outbox.delivery();
        let empty = async {
            while !queue.next_archive(1).await.unwrap().is_empty() {
                tokio::time::sleep(ROUND_TRIP).await;
            }
        };
        let cancellation = CancellationToken::new();
        let report = |_: Option<&culprit_protocol::DeliveryEntry>, result: Result<_>| result.map(|_| ());
        tokio::select! {
            ended = worker.run(&cancellation, &report) => panic!("the worker stopped: {ended:?}"),
            () = empty => true,
            () = self.archive.stopped.notified() => false,
        }
    }
}

/// Half of these captures are diagnoses that refer to other captures, eight times as many as a shard has. How fast its
/// usual captures leave is what `source_host::tests::startup::archive_outage` checks.
#[tokio::test(start_paused = true)]
async fn few_requests_of_a_full_queue_wait_for_one_another() {
    let (machine, started) = Machine::with_samples(20).await;
    let (asked, start) = (machine.archive.asked.load(Ordering::SeqCst), Instant::now());
    assert!(machine.archives_everything(&started).await);
    let (asked, took) = (machine.archive.asked.load(Ordering::SeqCst) - asked, start.elapsed());
    let speed = 40.0 / took.as_secs_f64();
    // The clock moves only while requests are on their way, so this counts those that waited for one another.
    let in_a_row = took.as_secs_f64() / ROUND_TRIP.as_secs_f64() / 5.0;
    println!("{in_a_row:.0} requests one after another for 8 captures, {asked} in all: {speed:.1} captures a second");
    let owed = started.store.pending_ranges(None, 64, RecoveryOrder::OldestFirst).await.unwrap().range_ids.len();
    let left = started.outbox.status(1, None).await.unwrap().captures;
    println!("{owed} ranges are not retired yet, and the outbox still has {left} captures");
    assert!(owed < 20 && left < 20, "retirements and evictions have to keep pace");
    assert!(in_a_row <= LONGEST_CHAIN, "{in_a_row:.0} requests one after another");
}

#[tokio::test(start_paused = true)]
async fn a_stop_after_any_request_commits_each_capture_once_and_in_order() {
    for request in 1.. {
        let (machine, started) = Machine::with_samples(2).await;
        let captures = started.outbox.delivery().next_archive(8).await.unwrap();
        assert_eq!(captures.len(), 4);
        let last = machine.archive.asked.load(Ordering::SeqCst) + request;
        machine.archive.last.store(last, Ordering::SeqCst);
        if machine.archives_everything(&started).await {
            assert!(request > 30, "only {request} requests");
            break;
        }
        drop(started);
        // The clock moves on only when the last work on the disk is done.
        tokio::time::sleep(ROUND_TRIP).await;
        // Without its journal, the collector doesn't know what the archive already has.
        if request % 2 == 0 {
            std::fs::remove_dir_all(machine.path("archive")).unwrap();
        }
        let started = machine.restart().await;
        assert!(machine.archives_everything(&started).await);
        let archived = started.store.committed_ranges().await.unwrap();
        let archived = archived.into_iter().map(|range| range.capture.observation_id).collect::<Vec<_>>();
        assert_eq!(archived, captures, "after request {request}");
    }
}
