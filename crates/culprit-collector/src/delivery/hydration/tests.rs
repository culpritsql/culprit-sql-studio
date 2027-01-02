use crate::delivery::scripted::{
    Machine, NEVER, ScriptedOutbox, ScriptedStore, ScriptedWarehouse, TURN_MS, archive_all, captures, deliver,
};
use crate::ending::Ending;
use culprit_evidence::delivery::recovery::RecoveryOrder;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::{DeliveryPhase, DeliveryTimes};
use std::{collections::BTreeMap, sync::atomic::Ordering};
use tokio_util::sync::CancellationToken;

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
        // The process that committed the other half ended before it told delivery.
        let ranges = captures(1..=100);
        ranges[..50].iter().for_each(|range| store.commit_elsewhere(range));
        outbox.finish(ranges[50..].to_vec());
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
        (DeliveryPhase::AwaitingPublication, vec![10_000, 380_000])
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

/// The list from one end can fail for hours, for example because of one damaged page.
#[tokio::test(start_paused = true)]
async fn a_scan_that_fails_leaves_the_other_one_its_turn() {
    for failing in [RecoveryOrder::NewestFirst, RecoveryOrder::OldestFirst] {
        let root = tempfile::tempdir().unwrap();
        let mut store = ScriptedStore::new();
        store.failing_pages = vec![(failing, DeliveryProblem::Transport)];
        let outbox = ScriptedOutbox::new(&store);
        let warehouse = ScriptedWarehouse::arriving_after(NEVER);
        let mut machine = Machine::new(root.path());
        let range = captures(1..=1).remove(0);
        store.commit_elsewhere(&range);
        let mut worker = machine.worker(&outbox, &store, &warehouse);
        for turn in 0..2 {
            worker.delivery_turn(turn * TURN_MS, &CancellationToken::new()).await.unwrap_err();
        }
        assert_eq!(warehouse.sent(&range.range_id).len(), 1, "{failing:?} fails");
    }
}

/// A collector that goes on after that reads the same databases as the one that has taken over.
#[tokio::test(start_paused = true)]
async fn a_scan_that_finds_another_owner_ends_the_collector_whatever_the_other_scan_met() {
    use {DeliveryProblem::*, RecoveryOrder::*};
    for failing_pages in [
        vec![(NewestFirst, Fenced)],
        vec![(OldestFirst, Fenced)],
        vec![(NewestFirst, Transport), (OldestFirst, Fenced)],
        vec![(NewestFirst, Fenced), (OldestFirst, Transport)],
    ] {
        let root = tempfile::tempdir().unwrap();
        let mut store = ScriptedStore::new();
        store.failing_pages = failing_pages;
        let outbox = ScriptedOutbox::new(&store);
        let warehouse = ScriptedWarehouse::arriving_after(NEVER);
        let mut machine = Machine::new(root.path());
        let mut worker = machine.worker(&outbox, &store, &warehouse);
        let error = worker.delivery_turn(0, &CancellationToken::new()).await.unwrap_err();
        assert_eq!(Ending::of(&error), Some(Ending::OwnerLost), "{:?}", store.failing_pages);
    }
}

/// Otherwise the queue would grow with everything that the collector has ever sent, until its disk is full.
#[tokio::test(start_paused = true)]
async fn a_range_leaves_the_queue_once_the_warehouse_shows_it() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let warehouse = ScriptedWarehouse::arriving_after(0);
    let mut machine = Machine::new(root.path());
    let range = captures(1..=1).remove(0);
    outbox.finish([range.clone()]);
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    archive_all(&mut worker, &outbox, 0).await;
    for now in (0..=300_000).step_by(10_000) {
        deliver(&mut worker, &warehouse, now).await;
    }
    drop(worker);
    assert_eq!(
        machine.analytical.first_unknown(vec![range.range_id.clone()]).await.unwrap(),
        Some(range.range_id.clone())
    );
    assert_eq!((warehouse.sent(&range.range_id).len(), warehouse.markers(&range.range_id)), (1, 1));
}
