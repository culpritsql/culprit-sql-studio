use crate::delivery::{
    archive_driver::ArchiveProgress,
    driver::DeliveryPolicy,
    journal::{DeliveryJournal, HydrationPriority},
    scripted::{Manifest, ScriptedOutbox, ScriptedStore, ScriptedWarehouse, captures, contract},
    worker::{DeliveryJournals, DeliveryWorker},
};
use culprit_evidence::{analytical::test_support::FixtureDomain, delivery::recovery::reopen};
use culprit_protocol::{DeliveryPhase, DeliveryTimes};
use std::{collections::BTreeMap, path::Path, sync::atomic::Ordering};
use tokio_util::sync::CancellationToken;

/// The pause between two delivery turns when nothing fails.
const TURN_MS: i64 = 250;
const NEVER: i64 = i64::MAX / 2;

struct Machine {
    archive: DeliveryJournal,
    analytical: DeliveryJournal,
}
impl Machine {
    fn new(root: &Path) -> Self {
        let create = |name| DeliveryJournal::create(&root.join(name), contract()).unwrap();
        Self { archive: create("archive"), analytical: create("analytical") }
    }
    fn restarted(self, root: &Path) -> Self {
        drop(self);
        let open = |name| DeliveryJournal::open(&root.join(name), contract()).unwrap();
        Self { archive: open("archive"), analytical: open("analytical") }
    }
    /// Commits these ranges and puts them in delivery's queue, as an earlier hour would have done.
    async fn holds(&self, store: &ScriptedStore, ranges: &[Manifest]) {
        for range in ranges {
            store.commit_elsewhere(range);
            let range = reopen(store, &range.range_id).await.unwrap();
            self.analytical.restore(&range, HydrationPriority::Current, 0).await.unwrap();
        }
    }
    async fn wait_until(&self, range: &Manifest, retry_at_ms: i64) {
        let mut entry = self.analytical.load::<FixtureDomain>(&range.range_id).await.unwrap();
        entry.state.retry_at_ms = retry_at_ms;
        self.analytical.save(&mut entry).await.unwrap();
    }
    fn worker<'a>(
        &'a mut self,
        outbox: &ScriptedOutbox,
        store: &'a ScriptedStore,
        warehouse: &'a ScriptedWarehouse,
    ) -> DeliveryWorker<'a, FixtureDomain> {
        DeliveryWorker::new(
            outbox.clone(),
            DeliveryJournals { archive: &mut self.archive, analytical: &mut self.analytical },
            store,
            warehouse,
            store.fence(),
            contract(),
            DeliveryPolicy { visibility_timeout_ms: Some(360_000), ..Default::default() },
        )
        .unwrap()
    }
}

/// Commits every finished capture, as the archive loop does between two delivery turns.
async fn archive_all(worker: &mut DeliveryWorker<'_, FixtureDomain>, outbox: &ScriptedOutbox, now: i64) {
    while !outbox.is_empty() {
        let progress = worker.archive_turn(now, &CancellationToken::new()).await.unwrap();
        assert!(matches!(progress, ArchiveProgress::Advanced));
    }
}

async fn deliver(worker: &mut DeliveryWorker<'_, FixtureDomain>, warehouse: &ScriptedWarehouse, now: i64) {
    warehouse.now.store(now, Ordering::SeqCst);
    worker.delivery_turn(now, &CancellationToken::new()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_steady_stream_of_commits_never_holds_back_an_older_range() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let warehouse = ScriptedWarehouse::arriving_after(NEVER);
    let mut machine = Machine::new(root.path());
    machine.holds(&store, &captures(1..=40)).await;
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let mut committed = BTreeMap::new();
    // Each scan admits one range a turn, so the two of them can't keep up with this.
    for (turn, commits) in captures(41..=120).chunks(4).enumerate() {
        let now = turn as i64 * TURN_MS;
        for range in commits {
            committed.insert(range.capture.observation_id.clone(), (now, range.range_id.clone()));
        }
        outbox.finish(commits.to_vec());
        archive_all(&mut worker, &outbox, now).await;
        deliver(&mut worker, &warehouse, now).await;
        for (observation, (at, range_id)) in &committed {
            assert!(
                now < at + 2 * TURN_MS || !warehouse.sent(range_id).is_empty(),
                "{observation} was committed at {at} ms and still isn't sent at {now} ms"
            );
        }
    }
}

/// Each turn commits more ranges than it has steps.
#[tokio::test(start_paused = true)]
async fn a_flood_of_new_ranges_waits_behind_what_was_due_before_it() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let warehouse = ScriptedWarehouse::arriving_after(NEVER);
    let mut machine = Machine::new(root.path());
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let ranges = captures(1..=401);
    let (old, flood) = ranges.split_first().unwrap();
    outbox.finish([old.clone()]);
    archive_all(&mut worker, &outbox, TURN_MS).await;
    deliver(&mut worker, &warehouse, TURN_MS).await;
    let mut now = TURN_MS;
    for commits in flood.chunks(40) {
        now += TURN_MS;
        outbox.finish(commits.to_vec());
        archive_all(&mut worker, &outbox, now).await;
        deliver(&mut worker, &warehouse, now).await;
    }
    assert_eq!(warehouse.sent(&old.range_id), [2 * TURN_MS]);
}

#[tokio::test(start_paused = true)]
async fn a_restart_keeps_the_place_of_a_range_that_had_no_turn_yet() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let warehouse = ScriptedWarehouse::arriving_after(NEVER);
    let mut machine = Machine::new(root.path());
    let ranges = captures(1..=40);
    // One turn steps the 16 newest and the 16 oldest, so this one still waits.
    let waiting = &ranges[20];
    outbox.finish(ranges.clone());
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    archive_all(&mut worker, &outbox, TURN_MS).await;
    deliver(&mut worker, &warehouse, TURN_MS).await;
    drop(worker);
    let before = machine.analytical.status(&waiting.range_id).await.unwrap();
    assert_eq!((before.phase, before.retry_at_ms.as_str()), (DeliveryPhase::Committed, "250"));

    machine = machine.restarted(root.path());
    worker = machine.worker(&outbox, &store, &warehouse);
    // A crash can make the archive hand over a range that delivery already has.
    outbox.finish([waiting.clone()]);
    archive_all(&mut worker, &outbox, 2 * TURN_MS).await;
    deliver(&mut worker, &warehouse, 2 * TURN_MS).await;
    drop(worker);
    assert_eq!(machine.analytical.status(&waiting.range_id).await.unwrap(), before);
}

#[tokio::test(start_paused = true)]
async fn a_range_that_never_reached_delivery_is_found_by_a_scan_and_sent_once() {
    for restart in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let store = ScriptedStore::new();
        let outbox = ScriptedOutbox::new(&store);
        let warehouse = ScriptedWarehouse::arriving_after(NEVER);
        let mut machine = Machine::new(root.path());
        // Delivery gets no turn while the archive commits more than the hand-off holds.
        let ranges = captures(1..=100);
        outbox.finish(ranges.clone());
        let mut worker = machine.worker(&outbox, &store, &warehouse);
        archive_all(&mut worker, &outbox, 0).await;
        if restart {
            drop(worker);
            machine = machine.restarted(root.path());
            worker = machine.worker(&outbox, &store, &warehouse);
        }
        for turn in 0..60 {
            deliver(&mut worker, &warehouse, turn * TURN_MS).await;
        }
        let times_sent = ranges.iter().map(|range| warehouse.sent(&range.range_id).len()).collect::<Vec<_>>();
        assert_eq!(times_sent, [1; 100], "restarted: {restart}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_scan_passes_the_ranges_that_delivery_holds_without_opening_them() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let warehouse = ScriptedWarehouse::arriving_after(NEVER);
    let mut machine = Machine::new(root.path());
    let ranges = captures(1..=400);
    let lost = &ranges[200];
    machine.holds(&store, &ranges[..200]).await;
    store.commit_elsewhere(lost);
    machine.holds(&store, &ranges[201..]).await;
    store.opened.store(0, Ordering::SeqCst);
    for known in ranges.iter().filter(|range| *range != lost) {
        machine.wait_until(known, NEVER).await;
    }
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    // One turn for each page of the scan, and one to send what it found.
    for turn in 0..3 {
        deliver(&mut worker, &warehouse, turn * TURN_MS).await;
    }
    assert_eq!(warehouse.sent(&lost.range_id).len(), 1);
    assert_eq!(store.opened.load(Ordering::SeqCst), 2, "once to admit the range and once to send it");
}

#[tokio::test(start_paused = true)]
async fn a_range_that_is_due_never_waits_behind_ranges_that_are_not() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let warehouse = ScriptedWarehouse::arriving_after(NEVER);
    let mut machine = Machine::new(root.path());
    let ranges = captures(1..=301);
    let due = &ranges[150];
    machine.holds(&store, &ranges).await;
    for waiting in ranges.iter().filter(|range| *range != due) {
        machine.wait_until(waiting, NEVER).await;
    }
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    deliver(&mut worker, &warehouse, 0).await;
    drop(worker);
    assert_eq!(machine.analytical.status(&due.range_id).await.unwrap().phase, DeliveryPhase::DispatchPending);
}

#[tokio::test(start_paused = true)]
async fn a_range_that_is_sent_again_keeps_the_time_of_the_first_dispatch() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    // Longer than delivery waits before it sends the rows again.
    let warehouse = ScriptedWarehouse::arriving_after(400_000);
    let mut machine = Machine::new(root.path());
    let range = captures(1..=1).remove(0);
    outbox.finish([range.clone()]);
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    archive_all(&mut worker, &outbox, 0).await;
    for now in (0..=440_000).step_by(10_000) {
        deliver(&mut worker, &warehouse, now).await;
    }
    drop(worker);
    let entry = machine.analytical.status(&range.range_id).await.unwrap();
    assert_eq!(
        (entry.phase, warehouse.sent(&range.range_id)),
        (DeliveryPhase::PublicationPending, vec![10_000, 380_000])
    );
    let times = DeliveryTimes { admitted_ms: Some(0), dispatched_ms: Some(10_000), acknowledged_ms: Some(440_000) };
    assert_eq!(entry.times, times);
}

#[tokio::test(start_paused = true)]
async fn archiving_a_capture_looks_for_it_in_the_store_once() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let warehouse = ScriptedWarehouse::arriving_after(NEVER);
    let mut machine = Machine::new(root.path());
    outbox.finish(captures(1..=1));
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    archive_all(&mut worker, &outbox, 0).await;
    assert_eq!(store.opened.load(Ordering::SeqCst), 1);
}
