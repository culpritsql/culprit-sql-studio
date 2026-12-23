use super::*;
use crate::delivery::scripted::{Machine, ScriptedOutbox, ScriptedStore, ScriptedWarehouse, captures};
use culprit_evidence::analytical::test_support::FixtureDomain;
use culprit_protocol::DeliveryPhase;
use std::sync::atomic::Ordering;
use tokio::time::{sleep, sleep_until};

const fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}
/// Runs all loops on the test's clock until the script ends. Also returns the second in which the worker ended.
async fn run(worker: &mut DeliveryWorker<'_, FixtureDomain>, script: impl Future<Output = ()>) -> (Result<()>, u64) {
    run_reporting(worker, &|_, _| Ok(()), script).await
}
async fn run_reporting(
    worker: &mut DeliveryWorker<'_, FixtureDomain>,
    report: &ReportDelivery<'_>,
    script: impl Future<Output = ()>,
) -> (Result<()>, u64) {
    let started = Instant::now();
    let cancellation = CancellationToken::new();
    let worker = async {
        let result = worker.run_by(&move || started.elapsed().as_millis() as i64, &cancellation, report).await;
        (result, started.elapsed().as_secs())
    };
    let script = async {
        script.await;
        cancellation.cancel();
    };
    tokio::join!(worker, script).0
}

#[tokio::test(start_paused = true)]
async fn a_slow_call_keeps_one_place_and_new_ranges_are_sent_at_once() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let ranges = captures(1..=PLACES as u32);
    let (new, stuck) = ranges.split_last().unwrap();
    let mut warehouse = ScriptedWarehouse::arriving_after(0);
    warehouse.slow = stuck.iter().map(|range| (range.range_id.clone(), secs(200))).collect();
    let mut machine = Machine::new(root.path());
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    outbox.finish(stuck.to_vec());
    let script = async {
        sleep(secs(10)).await;
        outbox.finish([new.clone()]);
        sleep(secs(5)).await;
    };
    let (result, ended) = run(&mut worker, script).await;
    result.unwrap();
    let sent = warehouse.sent(&new.range_id);
    assert!(sent.len() == 1 && sent[0] <= 11_000, "committed at 10 s and sent at {sent:?} ms");
    assert_eq!(ended, 200);
}

/// Each range needs about five calls of half a second, so one at a time could deliver one every 2.5 seconds.
#[tokio::test(start_paused = true)]
async fn ranges_go_side_by_side_and_each_takes_one_step_at_a_time() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let mut warehouse = ScriptedWarehouse::arriving_after(0);
    warehouse.call_takes = Duration::from_millis(500);
    let mut machine = Machine::new(root.path());
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let ranges = captures(1..=180);
    let started = Instant::now();
    let script = async {
        for (index, range) in ranges.iter().enumerate() {
            sleep_until(started + Duration::from_millis(500 * index as u64)).await;
            outbox.finish([range.clone()]);
        }
        sleep(secs(200)).await;
    };
    run(&mut worker, script).await.0.unwrap();
    let mut waits = vec![];
    for (index, range) in ranges.iter().enumerate() {
        let sent = warehouse.sent(&range.range_id);
        assert_eq!(sent.len(), 1, "range {index} was sent more than once");
        waits.push(sent[0] - 500 * index as i64);
    }
    waits.sort_unstable();
    let (median, longest) = (waits[waits.len() / 2], waits[waits.len() - 1]);
    assert!(median <= 1_000 && longest <= 3_000, "from commit to send: median {median} ms, longest {longest} ms");
    drop(worker);
    assert_eq!(machine.analytical.health_reader().backlog().await.unwrap().pending, 0);
}

#[tokio::test(start_paused = true)]
async fn no_more_ranges_than_places_have_an_open_call() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let mut warehouse = ScriptedWarehouse::arriving_after(0);
    warehouse.call_takes = secs(10);
    let mut machine = Machine::new(root.path());
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let ranges = captures(1..=20);
    outbox.finish(ranges.clone());
    // The second eight are on their way when the worker is told to stop.
    let (result, ended) = run(&mut worker, sleep(secs(12))).await;
    result.unwrap();
    assert!((20..=21).contains(&ended), "ended at {ended} s, not when the open calls did");
    drop(worker);
    let mut waiting = 0;
    for range in &ranges {
        let sent = warehouse.sent(&range.range_id);
        assert!(sent.iter().all(|at| *at < 12_000), "sent at {sent:?} ms");
        let phase = machine.analytical.status(&range.range_id).await.unwrap().phase;
        assert_eq!(phase == DeliveryPhase::AwaitingData, !sent.is_empty(), "an open call must be saved: {phase:?}");
        waiting += usize::from(!sent.is_empty());
    }
    assert_eq!((waiting, warehouse.most_calls_at_once()), (2 * PLACES, PLACES));
}

#[tokio::test(start_paused = true)]
async fn a_fatal_error_ends_the_worker_when_the_open_calls_have_ended() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    store.replaced.store(true, Ordering::SeqCst);
    let outbox = ScriptedOutbox::new(&store);
    let ranges = captures(1..=2);
    let [published, slow] = &ranges[..] else { unreachable!() };
    let mut warehouse = ScriptedWarehouse::arriving_after(0);
    warehouse.slow = [(slow.range_id.clone(), secs(150))].into();
    let mut machine = Machine::new(root.path());
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    outbox.finish(ranges.clone());
    // One look for the rows and one for the marker, a minute each. Then the store refuses the retirement.
    let (result, ended) = run(&mut worker, sleep(secs(1_000))).await;
    assert_eq!(result.unwrap_err().detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Fenced)));
    assert!((150..=152).contains(&ended), "ended at {ended} s");
    drop(worker);
    let phases = [published, slow].map(|range| machine.analytical.status(&range.range_id));
    let [published, slow] = phases;
    assert_eq!(published.await.unwrap().phase, DeliveryPhase::Published);
    assert_eq!(slow.await.unwrap().phase, DeliveryPhase::AwaitingData, "its transfer had ended and was saved");
}

#[tokio::test(start_paused = true)]
async fn a_range_that_always_fails_uses_up_its_own_attempts_and_no_others() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let ranges = captures(1..=12);
    let (failing, others) = ranges.split_first().unwrap();
    let mut warehouse = ScriptedWarehouse::arriving_after(0);
    warehouse.refused = [failing.range_id.clone()].into();
    let mut machine = Machine::new(root.path());
    machine.policy.max_attempts = 3;
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    outbox.finish(ranges.clone());
    let (result, _) = run(&mut worker, sleep(secs(200))).await;
    result.unwrap();
    drop(worker);
    let entry = machine.analytical.status(&failing.range_id).await.unwrap();
    assert_eq!((entry.phase, entry.problem), (DeliveryPhase::Quarantined, Some(DeliveryProblem::Capacity)));
    assert_eq!(warehouse.sent(&failing.range_id).len(), 3);
    assert!(others.iter().all(|range| warehouse.sent(&range.range_id).len() == 1));
    assert_eq!(machine.analytical.health_reader().backlog().await.unwrap().pending, 0);
}

/// Without a pause such a range would be due again at once, and the test's clock would never move on.
#[tokio::test(start_paused = true)]
async fn a_range_that_cannot_be_read_takes_one_step_and_one_that_cannot_be_saved_pauses() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let ranges = captures(1..=12);
    let warehouse = ScriptedWarehouse::arriving_after(0);
    let mut machine = Machine::new(root.path());
    machine.holds(&store, &ranges).await;
    let journal = rusqlite::Connection::open(root.path().join("analytical/delivery.sqlite3")).unwrap();
    let damages = [
        ("delivery_manifests SET manifest=replace(manifest,'1','2')", "delivery.journal.manifest_digest"),
        ("delivery_manifests SET manifest=CAST(x'ff' AS TEXT)", "delivery.journal.columns_read"),
        ("deliveries SET state=json_set(state,'$.unknown',1)", "delivery.journal.state_decodes"),
        ("deliveries SET state=json_remove(state,'$.times')", "delivery.journal.state_decodes"),
    ];
    let (damaged, others) = ranges.split_at(damages.len());
    let (unsaved, healthy) = others.split_first().unwrap();
    for (range, (damage, _)) in damaged.iter().zip(damages) {
        assert_eq!(journal.execute(&format!("UPDATE {damage} WHERE id=?1"), [&range.range_id]).unwrap(), 1);
    }
    let conflict = format!(
        "CREATE TRIGGER conflict BEFORE UPDATE ON deliveries WHEN old.id='{}' BEGIN SELECT RAISE(IGNORE); END",
        unsaved.range_id
    );
    journal.execute_batch(&conflict).unwrap();
    drop(journal);

    let failures = std::sync::Mutex::new(std::collections::BTreeMap::<String, u32>::new());
    let report = |before: Option<&DeliveryEntry>, result: Result<DeliveryEntry>| {
        if result.is_err() {
            let mut failures = failures.lock().unwrap();
            let steps = failures.entry(before.unwrap().range_id.clone()).or_default();
            *steps += 1;
            assert!(*steps <= 100, "the same step again and again");
        }
        Ok(())
    };
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    run_reporting(&mut worker, &report, sleep(secs(200))).await.0.unwrap();
    drop(worker);
    let failures = failures.into_inner().unwrap();
    let steps = |range: &crate::delivery::scripted::Manifest| failures.get(&range.range_id).copied().unwrap_or(0);
    for (range, (_, rule)) in damaged.iter().zip(damages) {
        let entry = machine.analytical.status(&range.range_id).await.unwrap();
        assert_eq!((entry.phase, entry.problem), (DeliveryPhase::Quarantined, Some(DeliveryProblem::Integrity)));
        assert_eq!((entry.quarantine_rule.as_ref().map(|rule| rule.as_str()), steps(range)), (Some(rule), 1));
    }
    assert!((30..=40).contains(&steps(unsaved)), "{} steps with 5 seconds between them", steps(unsaved));
    assert!(healthy.iter().all(|range| steps(range) == 0 && warehouse.sent(&range.range_id).len() == 1));
    let backlog = machine.analytical.health_reader().backlog().await.unwrap();
    assert_eq!((backlog.pending, backlog.quarantined), (1, damages.len() as u32));
    assert_eq!(backlog.quarantine_rules.by_rule.values().sum::<u32>(), damages.len() as u32);
}

/// Its transfer is given up after ten seconds. The next start of the loops sends the range again.
#[tokio::test(start_paused = true)]
async fn a_step_that_ends_halfway_gives_its_place_back() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let ranges = captures(1..=PLACES as u32);
    let mut warehouse = ScriptedWarehouse::arriving_after(0);
    warehouse.call_takes = secs(20);
    let mut machine = Machine::new(root.path());
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    outbox.finish(ranges.clone());
    assert!(tokio::time::timeout(secs(10), run(&mut worker, sleep(secs(100)))).await.is_err());
    assert!(ranges.iter().all(|range| warehouse.sent(&range.range_id).len() == 1));
    run(&mut worker, sleep(secs(400))).await.0.unwrap();
    assert!(ranges.iter().all(|range| warehouse.sent(&range.range_id).len() == 2));
    drop(worker);
    assert_eq!(machine.analytical.health_reader().backlog().await.unwrap().pending, 0);
}

#[tokio::test(start_paused = true)]
async fn one_refusal_for_too_many_calls_pauses_all_places() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let ranges = captures(1..=40);
    let mut warehouse = ScriptedWarehouse::arriving_after(0);
    warehouse.call_takes = Duration::from_millis(100);
    warehouse.busy = Some((Duration::ZERO..secs(45), Some(30)));
    let mut machine = Machine::new(root.path());
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    outbox.finish(ranges.clone());
    run(&mut worker, sleep(secs(300))).await.0.unwrap();
    // Once at the start and once after the first pause. The second pause outlasts the busy time.
    let refusals = warehouse.refusals.load(Ordering::SeqCst);
    assert!(refusals <= 2 * PLACES, "the warehouse had to refuse {refusals} calls");
    drop(worker);
    assert_eq!(machine.analytical.health_reader().backlog().await.unwrap().pending, 0);
}

#[tokio::test(start_paused = true)]
async fn an_hour_of_refusals_costs_no_range_its_retries() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let ranges = captures(1..=60);
    let mut warehouse = ScriptedWarehouse::arriving_after(0);
    warehouse.call_takes = Duration::from_millis(100);
    // By then some ranges wait for their rows and others for their marker.
    warehouse.busy = Some((secs(90)..secs(90 + 3_600), None));
    let mut machine = Machine::new(root.path());
    machine.policy.max_attempts = 3;
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let script = async {
        for (ranges, pause) in ranges.chunks(20).zip([60, 540, 4_200]) {
            outbox.finish(ranges.to_vec());
            sleep(secs(pause)).await;
        }
    };
    run(&mut worker, script).await.0.unwrap();
    drop(worker);
    let backlog = machine.analytical.health_reader().backlog().await.unwrap();
    assert_eq!((backlog.pending, backlog.quarantined), (0, 0));
    assert!(ranges.iter().all(|range| !warehouse.sent(&range.range_id).is_empty()));
    let refusals = warehouse.refusals.load(Ordering::SeqCst);
    assert!(refusals <= 25 * PLACES, "the warehouse had to refuse {refusals} calls in an hour");
}

/// The scan's page is older than what delivery has done since, because the store takes its time to answer.
#[tokio::test(start_paused = true)]
async fn a_range_that_was_retired_while_a_page_was_on_its_way_is_not_sent_again() {
    let root = tempfile::tempdir().unwrap();
    let mut store = ScriptedStore::new();
    store.page_takes = secs(130);
    let outbox = ScriptedOutbox::new(&store);
    let warehouse = ScriptedWarehouse::arriving_after(0);
    let mut machine = Machine::new(root.path());
    let range = captures(1..=1).remove(0);
    machine.holds(&store, std::slice::from_ref(&range)).await;
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    run(&mut worker, sleep(secs(400))).await.0.unwrap();
    assert_eq!(warehouse.sent(&range.range_id).len(), 1);
}

#[test]
fn a_full_outbox_never_stops_the_worker_that_empties_it() {
    let policy = DeliveryPolicy { max_attempts: 2, ..Default::default() };
    let emitted = std::sync::atomic::AtomicU32::new(0);
    let callback = |_: Option<&DeliveryEntry>, result: Result<DeliveryEntry>| {
        assert!(result.is_err());
        emitted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    };
    let report = Report(&callback);
    for full in [OutboxProblem::CapturesFull, OutboxProblem::BytesFull] {
        let mut failed = 0;
        for _ in 0..policy.max_attempts * 2 {
            handle_turn(Err(full.error()), &report, policy, "archive", &mut failed).unwrap();
        }
    }
    assert_eq!(emitted.load(std::sync::atomic::Ordering::SeqCst), 8);
    for refused in [OutboxProblem::Integrity, OutboxProblem::SourceUnconfirmed, OutboxProblem::Capacity] {
        assert!(handle_turn(Err(refused.error()), &report, policy, "archive", &mut 0).is_err());
    }
    let mut failed = 0;
    let transport = || DeliveryProblem::Transport.error();
    handle_turn(Err(transport()), &report, policy, "archive", &mut failed).unwrap();
    assert!(handle_turn(Err(transport()), &report, policy, "archive", &mut failed).is_err());
}
