use super::*;
use crate::delivery::scripted::{Machine, Manifest, ScriptedOutbox, ScriptedStore, ScriptedWarehouse, captures};
use crate::{ending::Ending, failing::Stage};
use culprit_evidence::{
    analytical::test_support::FixtureDomain,
    delivery::{object_store::state::order_key, recovery::RecoveryOrder},
};
use culprit_model::error_detail::OutboxProblem;
use culprit_protocol::{DeliveryEntry, DeliveryPhase};
use std::{
    collections::BTreeSet,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::time::{sleep, sleep_until};

const fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}
/// Runs all loops on the test's clock until the script ends. Also returns the second in which the worker ended.
async fn run(
    worker: &mut DeliveryWorker<'_, FixtureDomain>,
    script: impl Future<Output = ()>,
) -> (Result<(), Ended>, u64) {
    run_reporting(worker, &|_, _| Ok(()), script).await
}
async fn run_reporting(
    worker: &mut DeliveryWorker<'_, FixtureDomain>,
    report: &ReportDelivery<'_>,
    script: impl Future<Output = ()>,
) -> (Result<(), Ended>, u64) {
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
async fn an_idle_worker_looks_only_after_a_write_and_now_and_then() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let warehouse = ScriptedWarehouse::arriving_after(0);
    let mut machine = Machine::new(root.path());
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let [first, second] = captures(1..=2).try_into().unwrap();
    let looks = || outbox.looks.load(Ordering::SeqCst);
    let script = async {
        sleep(secs(600)).await;
        let idle = looks();
        assert!((60..=121).contains(&idle), "{idle} looks in ten minutes without a write");
        outbox.finish([first.clone()]);
        sleep(secs(60)).await;
        assert!(looks() > idle);
        outbox.finish([second.clone()]);
        sleep(secs(60)).await;
    };
    run(&mut worker, script).await.0.unwrap();
    for (range, committed) in [(first, 600_000), (second, 660_000)] {
        let sent = warehouse.sent(&range.range_id);
        assert!(sent.len() == 1 && sent[0] <= committed + 1_000, "ready at {committed} ms and sent at {sent:?} ms");
    }
}

/// Time alone makes it due. Nobody writes anything in between.
#[tokio::test(start_paused = true)]
async fn a_range_that_rests_is_due_on_time_in_an_idle_journal() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let machine = Machine::new(root.path());
    let range = captures(1..=1).remove(0);
    machine.holds(&store, std::slice::from_ref(&range)).await;
    machine.wait_until(&range, 2_000).await;
    let mut queue = Queue::default();
    for (now, is_due) in [(0, false), (1_999, false), (2_000, true)] {
        queue.look(&machine.analytical, now).await.unwrap();
        let place = queue.take();
        assert_eq!(
            place.map(|place| place.range.entry.range_id.clone()),
            is_due.then(|| range.range_id.clone()),
            "{now}"
        );
    }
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
async fn a_lost_owner_ends_the_worker_when_the_open_calls_have_ended() {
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
    assert_eq!(result.unwrap_err().ending(), Some(Ending::OwnerLost));
    assert!((150..=152).contains(&ended), "ended at {ended} s");
    drop(worker);
    let phases = [published, slow].map(|range| machine.analytical.status(&range.range_id));
    let [published, slow] = phases;
    assert_eq!(published.await.unwrap().phase, DeliveryPhase::Published);
    assert_eq!(slow.await.unwrap().phase, DeliveryPhase::AwaitingData, "its transfer had ended and was saved");
}

/// Both collectors would read the same databases, and only one of them could still save what it read.
#[tokio::test(start_paused = true)]
async fn a_commit_that_the_archive_refuses_to_an_earlier_owner_ends_the_worker() {
    for (problem, ending) in [(DeliveryProblem::Fenced, Some(Ending::OwnerLost)), (DeliveryProblem::Transport, None)] {
        let root = tempfile::tempdir().unwrap();
        let store = ScriptedStore::new();
        *store.next_commit_fails.lock().unwrap() = Some(problem);
        let outbox = ScriptedOutbox::new(&store);
        let warehouse = ScriptedWarehouse::arriving_after(0);
        let mut machine = Machine::new(root.path());
        let mut worker = machine.worker(&outbox, &store, &warehouse);
        outbox.finish(captures(1..=1));
        let (result, _) = run(&mut worker, sleep(secs(60))).await;
        assert_eq!(result.err().and_then(|ended| ended.ending()), ending, "{problem:?}");
        assert_eq!(outbox.is_empty(), ending.is_none(), "{problem:?}");
    }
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
    let told = outbox.set_aside.lock().unwrap();
    assert_eq!(*told, std::slice::from_ref(&failing.capture.observation_id), "the queue knows that no reader got it");
}

#[tokio::test(start_paused = true)]
async fn a_range_that_was_set_aside_is_sent_again_after_the_journal_forgets_it() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let ranges = captures(1..=3);
    let mut warehouse = ScriptedWarehouse::arriving_after(0);
    warehouse.refused = [ranges[0].range_id.clone()].into();
    let mut machine = Machine::new(root.path());
    machine.policy.max_attempts = 3;
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    outbox.finish(ranges.clone());
    run(&mut worker, sleep(secs(200))).await.0.unwrap();
    drop(worker);
    let mut machine = machine.restarted(root.path());
    assert_eq!(machine.analytical.health_reader().backlog().await.unwrap().quarantined, 1);

    assert_eq!(machine.analytical.forget_quarantined().await.unwrap(), 1);
    assert_eq!(machine.analytical.forget_quarantined().await.unwrap(), 0, "it leaves the others alone");
    warehouse.refused.clear();
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    run(&mut worker, sleep(secs(200))).await.0.unwrap();
    drop(worker);
    assert_eq!(ranges.iter().map(|range| warehouse.sent(&range.range_id).len()).collect::<Vec<_>>(), [4, 1, 1]);
    let left = store.pending_ranges(None, 10, RecoveryOrder::OldestFirst).await.unwrap();
    assert!(left.range_ids.is_empty(), "the archive still waits for {:?}", left.range_ids);
}

/// Rows that arrive without a column never match the archive, so their range would be given up for good.
#[tokio::test(start_paused = true)]
async fn nothing_is_sent_until_the_warehouse_has_every_column_and_no_restart_is_needed() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let ranges = captures(1..=3);
    let warehouse = ScriptedWarehouse::arriving_after(0);
    let lacks = |columns: &[&str]| {
        *warehouse.missing.lock().unwrap() = Some(columns.iter().map(|name| (*name).into()).collect());
    };
    lacks(&["Findings", "Published.Purpose"]);
    let mut machine = Machine::new(root.path());
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let obstacles = worker.obstacles();
    let reported = std::sync::Mutex::new(vec![]);
    let report = |_: Option<&DeliveryEntry>, result: Result<DeliveryEntry>| {
        reported.lock().unwrap().extend(result.err().map(|error| error.message));
        Ok(())
    };
    outbox.finish(ranges.clone());
    let sent = || ranges.iter().map(|range| warehouse.sent(&range.range_id).len()).collect::<Vec<_>>();
    let script = async {
        sleep(secs(600)).await;
        assert_eq!(sent(), [0, 0, 0]);
        assert!(outbox.is_empty(), "the archive goes on");
        let text = obstacles.columns().expect("the reason");
        assert!(text.contains("Findings, Published.Purpose"), "{text}");
        let told = std::mem::take(&mut *reported.lock().unwrap());
        assert!((2..=10).contains(&told.len()) && told.iter().all(|told| *told == text), "{told:?}");
        // No answer isn't a new one, so what was missing still is.
        *warehouse.missing.lock().unwrap() = None;
        sleep(secs(300)).await;
        assert_eq!((sent(), obstacles.columns()), (vec![0, 0, 0], Some(text)));
        lacks(&[]);
        sleep(secs(600)).await;
    };
    run_reporting(&mut worker, &report, script).await.0.unwrap();
    assert_eq!((sent(), obstacles.columns()), (vec![1, 1, 1], None));
    drop(worker);
    let backlog = machine.analytical.health_reader().backlog().await.unwrap();
    assert_eq!((backlog.pending, backlog.quarantined), (0, 0), "the wait costs no attempts");
}

/// No answer may hide a missing column, so it doesn't start anything. Each range is sent once when the answer is complete.
#[tokio::test(start_paused = true)]
async fn nothing_is_sent_before_the_warehouse_has_answered_once_that_it_has_every_column() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let ranges = captures(1..=3);
    let warehouse = ScriptedWarehouse::arriving_after(0);
    let answers = |missing: Option<&[&str]>| {
        *warehouse.missing.lock().unwrap() = missing.map(|names| names.iter().map(|name| (*name).into()).collect());
    };
    answers(None);
    let mut machine = Machine::new(root.path());
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let obstacles = worker.obstacles();
    outbox.finish(ranges.clone());
    let sent = || ranges.iter().map(|range| warehouse.sent(&range.range_id).len()).collect::<Vec<_>>();
    let script = async {
        sleep(secs(600)).await;
        assert_eq!((sent(), obstacles.columns()), (vec![0, 0, 0], None));
        assert!(outbox.is_empty(), "the archive goes on");
        let text = obstacles.unverified_columns().expect("the reason");
        assert!(text.contains(&DeliveryProblem::Transport.error().message), "{text}");
        warehouse.silent.store(true, Ordering::SeqCst);
        sleep(secs(600)).await;
        assert_eq!((sent(), obstacles.unverified_columns()), (vec![0, 0, 0], Some(text)), "it doesn't even refuse");
        warehouse.silent.store(false, Ordering::SeqCst);
        answers(Some(&["Findings"]));
        sleep(secs(600)).await;
        assert_eq!((sent(), obstacles.unverified_columns()), (vec![0, 0, 0], None));
        assert!(obstacles.columns().is_some());
        answers(Some(&[]));
        sleep(secs(600)).await;
    };
    run(&mut worker, script).await.0.unwrap();
    assert_eq!((sent(), obstacles.columns(), obstacles.unverified_columns()), (vec![1, 1, 1], None, None));
    drop(worker);
    let backlog = machine.analytical.health_reader().backlog().await.unwrap();
    assert_eq!((backlog.pending, backlog.quarantined), (0, 0), "the wait costs no attempts");
}

/// The refusal doesn't say what is wrong, so nobody would learn that a column is gone until every range is given up.
#[tokio::test(start_paused = true)]
async fn a_column_that_is_dropped_while_the_collector_runs_pauses_sending_and_is_named() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let ranges = captures(1..=60);
    let (before, after) = ranges.split_at(20);
    let warehouse = ScriptedWarehouse::arriving_after(0);
    let mut machine = Machine::new(root.path());
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let obstacles = worker.obstacles();
    let sent = || ranges.iter().filter(|range| !warehouse.sent(&range.range_id).is_empty()).count();
    let refusals = || warehouse.refusals.load(Ordering::SeqCst);
    let script = async {
        outbox.finish(before.to_vec());
        sleep(secs(600)).await;
        assert_eq!((sent(), refusals()), (before.len(), 0));
        *warehouse.missing.lock().unwrap() = Some(vec!["Findings.Count".into()]);
        outbox.finish(after.to_vec());
        sleep(secs(30)).await;
        let refused = refusals();
        assert!((1..=PLACES).contains(&refused), "each place learns it at most once: {refused}");
        for minute in 1..=30 {
            let text = obstacles.columns().unwrap_or_else(|| panic!("no reason after {minute} minutes"));
            assert!(text.contains("Findings.Count"), "{text}");
            sleep(secs(60)).await;
        }
        assert_eq!((sent(), refusals()), (before.len(), refused), "it asks for the column and sends nothing");
        assert!(outbox.is_empty(), "the archive goes on");
        *warehouse.missing.lock().unwrap() = Some(vec![]);
        sleep(secs(900)).await;
        assert_eq!((sent(), obstacles.columns()), (ranges.len(), None));
    };
    run(&mut worker, script).await.0.unwrap();
    drop(worker);
    let backlog = machine.analytical.health_reader().backlog().await.unwrap();
    assert_eq!((backlog.pending, backlog.quarantined), (0, 0));
}

/// Every range would be given up in turn, or the process would end, although one table explains all of them. What still
/// arrives in the other tables doesn't say that this one was corrected.
#[tokio::test(start_paused = true)]
async fn an_answer_with_other_columns_pauses_sending_until_the_table_is_corrected() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let ranges = captures(1..=40);
    let warehouse = ScriptedWarehouse::arriving_after(0);
    *warehouse.changed.lock().unwrap() = ranges.iter().step_by(2).map(|range| range.range_id.clone()).collect();
    let mut machine = Machine::new(root.path());
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let obstacles = worker.obstacles();
    let told = std::sync::Mutex::new(vec![]);
    let report = |_: Option<&DeliveryEntry>, result: Result<DeliveryEntry>| {
        told.lock().unwrap().extend(result.err().map(|error| error.message));
        Ok(())
    };
    let script = async {
        // The first ones are read back after a minute.
        outbox.finish(ranges[..PLACES].to_vec());
        sleep(secs(120)).await;
        outbox.finish(ranges[PLACES..].to_vec());
        let sent = || ranges.iter().filter(|range| !warehouse.sent(&range.range_id).is_empty()).count();
        let before = sent();
        for step in 1..=60 {
            sleep(secs(10)).await;
            let text = obstacles.columns().unwrap_or_else(|| panic!("no reason in step {step}"));
            assert!(text.contains("Count (long)") && text.to_lowercase().contains("nothing is sent"), "{text}");
        }
        assert_eq!(sent(), before);
        assert!(outbox.is_empty(), "the archive goes on");
        let told = std::mem::take(&mut *told.lock().unwrap());
        assert!(!told.is_empty() && told.iter().all(|told| told.contains("Count (long)")), "{told:?}");
        warehouse.changed.lock().unwrap().clear();
        sleep(secs(900)).await;
        assert_eq!(obstacles.columns(), None);
    };
    run_reporting(&mut worker, &report, script).await.0.unwrap();
    assert!(ranges.iter().all(|range| warehouse.sent(&range.range_id).len() == 1), "nothing was sent twice");
    drop(worker);
    let backlog = machine.analytical.health_reader().backlog().await.unwrap();
    assert_eq!((backlog.pending, backlog.quarantined), (0, 0), "no range is given up");
}

/// A refused sign-in is no answer of the warehouse, and it is over with the next answer.
#[tokio::test(start_paused = true)]
async fn a_failed_sign_in_to_the_warehouse_ends_nothing_and_is_named_until_it_answers() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let ranges = captures(1..=6);
    let warehouse = ScriptedWarehouse::arriving_after(0);
    let mut machine = Machine::new(root.path());
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let obstacles = worker.obstacles();
    let told = std::sync::Mutex::new(BTreeSet::new());
    let report = |_: Option<&DeliveryEntry>, result: Result<DeliveryEntry>| {
        told.lock().unwrap().extend(result.err().map(|error| error.message));
        Ok(())
    };
    let script = async {
        // At the start nobody can even ask for the columns. Later it happens in the middle of the work.
        for (step, ranges) in ranges.chunks(3).enumerate() {
            warehouse.signed_out.store(true, Ordering::SeqCst);
            outbox.finish(ranges.to_vec());
            sleep(secs(600)).await;
            assert_eq!(obstacles.sign_in().as_deref(), Some("no token"), "step {step}");
            assert_eq!(obstacles.unverified_columns(), None, "one reason is enough");
            assert!(outbox.is_empty(), "the archive goes on");
            warehouse.signed_out.store(false, Ordering::SeqCst);
            sleep(secs(600)).await;
            assert_eq!((obstacles.sign_in(), obstacles.columns()), (None, None), "step {step}");
        }
    };
    run_reporting(&mut worker, &report, script).await.0.unwrap();
    assert!(ranges.iter().all(|range| !warehouse.sent(&range.range_id).is_empty()));
    assert_eq!(*told.lock().unwrap(), BTreeSet::from(["no token".to_owned()]), "the log says why");
    drop(worker);
    let backlog = machine.analytical.health_reader().backlog().await.unwrap();
    assert_eq!((backlog.pending, backlog.quarantined), (0, 0));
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
    // The end falls between two steps, so that it isn't chance whether the last one still counts.
    run_reporting(&mut worker, &report, sleep(secs(198))).await.0.unwrap();
    drop(worker);
    let failures = failures.into_inner().unwrap();
    let steps = |range: &crate::delivery::scripted::Manifest| failures.get(&range.range_id).copied().unwrap_or(0);
    for (range, (_, rule)) in damaged.iter().zip(damages) {
        let entry = machine.analytical.status(&range.range_id).await.unwrap();
        assert_eq!((entry.phase, entry.problem), (DeliveryPhase::Quarantined, Some(DeliveryProblem::Integrity)));
        assert_eq!((entry.quarantine_rule.unwrap().to_string().as_str(), steps(range)), (rule, 1));
    }
    assert!((30..=40).contains(&steps(unsaved)), "{} steps with 5 seconds between them", steps(unsaved));
    assert!(healthy.iter().all(|range| steps(range) == 0 && warehouse.sent(&range.range_id).len() == 1));
    let backlog = machine.analytical.health_reader().backlog().await.unwrap();
    assert_eq!((backlog.pending, backlog.quarantined), (1, damages.len() as u32));
    assert_eq!(backlog.quarantine_rules.by_rule.values().sum::<u32>(), damages.len() as u32);
}

/// The rule of each failure and of each quarantine that is reported.
fn rule_of(result: &Result<DeliveryEntry>) -> Option<String> {
    match result {
        Ok(entry) => entry.quarantine_rule.as_ref().map(ToString::to_string),
        Err(error) => error.diagnostic().and_then(|diagnostic| diagnostic.locator_in_test()).map(str::to_owned),
    }
}
/// Archives until nothing waits any more, and returns the rules that were reported.
async fn archive(worker: &mut DeliveryWorker<'_, FixtureDomain>, outbox: &ScriptedOutbox) -> Vec<String> {
    let rules = std::sync::Mutex::new(Vec::new());
    let report = |_: Option<&DeliveryEntry>, result: Result<DeliveryEntry>| {
        rules.lock().unwrap().extend(rule_of(&result));
        Ok(())
    };
    // A turn each minute, because a capture that failed rests.
    for minute in 0..40 {
        if outbox.is_empty() {
            break;
        }
        let now = minute * 60_000;
        if let Err(error) = worker.archive.work_once(now, &CancellationToken::new(), &Report(&report)).await {
            assert_eq!(Ending::of(&error), None, "{error:?} would end the worker");
        }
    }
    assert!(outbox.is_empty(), "a capture still waits behind a damaged one");
    rules.into_inner().unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_damaged_archive_row_is_registered_again_and_keeps_its_commit() {
    let ranges = captures(1..=3);
    let id = &ranges[0].range_id;
    for committed in [false, true] {
        for (damage, rule) in [
            ("delivery_manifests SET sha=manifest", "delivery.journal.manifest_digest"),
            ("deliveries SET state=json_set(state,'$.unknown',1)", "delivery.journal.state_decodes"),
        ] {
            let root = tempfile::tempdir().unwrap();
            let store = ScriptedStore::new();
            let outbox = ScriptedOutbox::new(&store);
            let warehouse = ScriptedWarehouse::arriving_after(0);
            let mut machine = Machine::new(root.path());
            outbox.finish(ranges.clone());
            outbox.loses_next_mark.store(committed, Ordering::SeqCst);
            *store.next_commit_fails.lock().unwrap() = (!committed).then_some(DeliveryProblem::Transport);
            let mut worker = machine.worker(&outbox, &store, &warehouse);
            assert!(worker.archive_turn(0, &CancellationToken::new()).await.is_err());
            assert_eq!(store.commits(), u64::from(committed), "those behind the first capture wait for it");
            let journal = rusqlite::Connection::open(root.path().join("archive/delivery.sqlite3")).unwrap();
            assert_eq!(journal.execute(&format!("UPDATE {damage} WHERE id=?1"), [id]).unwrap(), 1);

            // The outbox checks that it hears of its captures in their order.
            assert_eq!(archive(&mut worker, &outbox).await, [rule]);
            assert_eq!(store.commits(), 3, "each capture is committed once");
            assert!(outbox.quarantined.lock().unwrap().is_empty());
            let left: u32 = journal.query_row("SELECT count(*) FROM deliveries", [], |row| row.get(0)).unwrap();
            assert_eq!(left, 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_capture_that_cannot_be_archived_is_quarantined_and_the_next_one_goes_on() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let mut outbox = ScriptedOutbox::new(&store);
    let warehouse = ScriptedWarehouse::arriving_after(0);
    let ranges = captures(1..=5);
    let id = |range: usize| ranges[range].capture.observation_id.clone();
    outbox.damaged = [(id(1), false), (id(2), true)].into();
    outbox.finish(ranges.clone());
    let mut machine = Machine::new(root.path());
    // The first row is damaged each time, and so is what the journal says about the fourth one.
    let journal = rusqlite::Connection::open(root.path().join("archive/delivery.sqlite3")).unwrap();
    for (name, range, damage) in [
        ("first", 0, "delivery_manifests SET sha=''"),
        ("fourth", 3, "deliveries SET state=json_remove(state,'$.times')"),
    ] {
        let range = &ranges[range].range_id;
        let trigger = format!(
            "CREATE TRIGGER {name} AFTER INSERT ON deliveries WHEN new.id='{range}'
             BEGIN UPDATE {damage} WHERE id='{range}'; END"
        );
        journal.execute_batch(&trigger).unwrap();
    }
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let reported = archive(&mut worker, &outbox).await;

    let (digest, state) = ("delivery.journal.manifest_digest", "delivery.journal.state_decodes");
    let files = "outbox.test.files_match";
    // Of the two with damaged files, the Outbox reports the second one itself. Of the third one the archive has a complete
    // copy, and only the delivery knows that.
    assert_eq!(reported, [digest, digest, files, state, state]);
    let quarantined = outbox.quarantined.lock().unwrap();
    let expected = [(id(0), digest), (id(1), files), (id(2), files), (id(3), state)];
    for (observation, rule) in &expected {
        assert_eq!(quarantined[observation].as_ref().unwrap().to_string(), *rule);
    }
    assert_eq!(quarantined.len(), expected.len());
    assert_eq!(store.commits(), 2, "the last capture, and the one that was damaged after its commit");
}

/// Nobody planned for this failure, so only the shared rule says what becomes of the capture.
#[tokio::test(start_paused = true)]
async fn a_capture_that_always_fails_costs_only_itself_over_two_restarts() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let mut outbox = ScriptedOutbox::new(&store);
    let warehouse = ScriptedWarehouse::arriving_after(0);
    let ranges = captures(1..=5);
    let (known, waiting) = ranges.split_at(2);
    let strange = &waiting[0].capture.observation_id;
    outbox.strange = [strange.clone()].into();
    let mut machine = Machine::new(root.path());
    machine.holds(&store, known).await;
    outbox.finish(waiting.to_vec());
    let reported = Mutex::new(0);
    let report = |_: Option<&DeliveryEntry>, result: Result<DeliveryEntry>| {
        *reported.lock().unwrap() += u32::from(result.is_err());
        Ok(())
    };
    // The clock of each start begins at zero, and a pause that is left goes on. The tries fall on 0 and 60 s, then on
    // 180 s, and the last one on 420 s.
    for (seconds, tries, committed) in [(100, 2, 2), (200, 3, 2), (430, 4, 4)] {
        let mut worker = machine.worker(&outbox, &store, &warehouse);
        let (result, ended) = run_reporting(&mut worker, &report, sleep(secs(seconds))).await;
        assert!(result.is_ok() && ended == seconds, "the worker ended after {ended} s: {result:?}");
        drop(worker);
        assert_eq!((*reported.lock().unwrap(), store.commits()), (tries, committed), "after {seconds} s");
        assert!(known.iter().all(|range| warehouse.sent(&range.range_id).len() == 1), "delivery goes on");
        let failing = machine.archive_failing();
        let named = failing.resting(Stage::Archive, seconds as i64 * 1_000).map(|(piece, _)| piece).collect::<Vec<_>>();
        assert_eq!(named, if tries < 4 { vec![strange.as_str()] } else { vec![] });
        assert_eq!(failing.given_up(Stage::Archive, strange).is_some(), tries == 4);
        machine = machine.restarted(root.path());
    }
    let quarantined = outbox.quarantined.lock().unwrap();
    assert_eq!(quarantined[strange].as_ref().unwrap().to_string(), "delivery.test.unplanned");
    assert!(quarantined.len() == 1 && outbox.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_range_that_always_fails_costs_only_itself_over_two_restarts() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let ranges = captures(1..=6);
    let strange = &ranges[0].range_id;
    let warehouse = ScriptedWarehouse::arriving_after(0);
    warehouse.strange.lock().unwrap().insert(strange.clone());
    let mut machine = Machine::new(root.path());
    machine.holds(&store, &ranges).await;
    // It is tried after 0, 1, 3, 7, 15 and 23 minutes, and each start begins at zero.
    for (seconds, tries) in [(100, 2), (500, 4), (1_500, 6)] {
        let mut worker = machine.worker(&outbox, &store, &warehouse);
        let (result, ended) = run(&mut worker, sleep(secs(seconds))).await;
        assert!(result.is_ok() && ended == seconds, "the worker ended after {ended} s: {result:?}");
        drop(worker);
        assert_eq!(warehouse.sent(strange).len(), tries, "after {seconds} s");
        assert!(ranges[1..].iter().all(|range| warehouse.sent(&range.range_id).len() == 1), "the others go on");
        machine = machine.restarted(root.path());
    }
    let entry = machine.analytical.status(strange).await.unwrap();
    assert_eq!(entry.phase, DeliveryPhase::Quarantined);
    assert_eq!(entry.quarantine_rule.unwrap().to_string(), "delivery.test.unplanned");
    let failing = machine.analytical.health_reader().failing();
    assert!(failing.given_up(Stage::Delivery, strange).is_some() && failing.given_up_in_all(Stage::Delivery) == 1);
}

/// Then not the ranges are broken but what sends them.
#[tokio::test(start_paused = true)]
async fn when_every_range_fails_the_same_way_none_is_given_up_and_all_arrive_later() {
    const HOUR: u64 = 3_600;
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let ranges = captures(1..=6);
    let warehouse = ScriptedWarehouse::arriving_after(0);
    warehouse.strange.lock().unwrap().extend(ranges.iter().map(|range| range.range_id.clone()));
    let mut machine = Machine::new(root.path());
    machine.holds(&store, &ranges).await;
    let health = machine.analytical.health_reader();
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let script = async {
        sleep(secs(2 * HOUR)).await;
        let failing = health.failing();
        assert_eq!(failing.broken(Stage::Delivery, 2 * HOUR as i64 * 1_000), Some("delivery.test.unplanned"));
        for range in &ranges {
            // One alone is given up after 23 minutes. How often each of these is tried depends on the order in which they fail.
            let sent = warehouse.sent(&range.range_id);
            let goes_on = sent.last().is_some_and(|last| *last >= HOUR as i64 * 1_000);
            assert!(goes_on && sent.len() <= 11, "tried in the second hour too, and still only now and then: {sent:?}");
        }
        assert_eq!(health.backlog().await.unwrap().quarantined, 0);
        warehouse.strange.lock().unwrap().clear();
        sleep(secs(HOUR / 2)).await;
    };
    let (result, ended) = run(&mut worker, script).await;
    assert!(result.is_ok() && ended == 2 * HOUR + HOUR / 2, "the worker ended after {ended} s: {result:?}");
    let (failing, now) = (health.failing(), ended as i64 * 1_000);
    assert_eq!((failing.broken(Stage::Delivery, now), failing.resting(Stage::Delivery, now).count()), (None, 0));
    let backlog = health.backlog().await.unwrap();
    assert_eq!((backlog.pending, backlog.quarantined, failing.given_up_in_all(Stage::Delivery)), (0, 0, 0));
}

#[tokio::test(start_paused = true)]
async fn a_scan_reaches_what_is_behind_ranges_that_the_archive_lost() {
    // The scan reads 128 ranges at a time, so the second case fills the first pages from both ends.
    for (lost, memory_full) in [(2, false), (130, false), (130, true)] {
        let root = tempfile::tempdir().unwrap();
        let ranges = captures(1..=2 * lost + 1);
        let healthy = &ranges[lost as usize];
        let mut store = ScriptedStore::new();
        for (place, range) in ranges.iter().enumerate().filter(|(_, range)| *range != healthy) {
            let problem = match place % 3 {
                0 => DeliveryProblem::NotReady,
                1 => DeliveryProblem::Integrity,
                _ => {
                    store.lost_commits.insert(place as u64 + 1);
                    continue;
                }
            };
            store.lost.insert(range.range_id.clone(), problem);
        }
        ranges.iter().for_each(|range| store.commit_elsewhere(range));
        let outbox = ScriptedOutbox::new(&store);
        let warehouse = ScriptedWarehouse::arriving_after(0);
        let mut machine = Machine::new(root.path());
        if memory_full {
            for made_up in 0..crate::delivery::journal::MAX_LOST {
                machine.analytical.pass_over(&made_up.to_string(), &DeliveryProblem::NotReady.error()).await.unwrap();
            }
        }
        let reported = std::sync::Mutex::new(std::collections::BTreeMap::<String, u32>::new());
        let report = |before: Option<&DeliveryEntry>, result: Result<DeliveryEntry>| {
            if result.is_err() {
                *reported.lock().unwrap().entry(before.unwrap().range_id.clone()).or_default() += 1;
            }
            Ok(())
        };
        let mut worker = machine.worker(&outbox, &store, &warehouse);
        run_reporting(&mut worker, &report, sleep(secs(200))).await.0.unwrap();
        drop(worker);

        assert_eq!(warehouse.sent(&healthy.range_id).len(), 1, "{lost} lost ranges, memory full: {memory_full}");
        let lost_ids = store.lost.keys().cloned().chain(store.lost_commits.iter().map(|order| order_key(*order)));
        let expected = if memory_full { Default::default() } else { lost_ids.map(|id| (id, 1)).collect() };
        assert_eq!(*reported.lock().unwrap(), expected);
        let backlog = machine.analytical.health_reader().backlog().await.unwrap();
        let known = if memory_full { crate::delivery::journal::MAX_LOST } else { 2 * lost as usize };
        let counted = backlog.quarantine_rules.by_rule.values().sum::<u32>() + backlog.quarantine_rules.unknown;
        assert_eq!((backlog.pending, backlog.quarantined, counted), (0, known as u32, known as u32));
    }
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

#[tokio::test(start_paused = true)]
async fn a_stop_never_waits_for_a_page_of_a_slow_archive() {
    let root = tempfile::tempdir().unwrap();
    let mut store = ScriptedStore::new();
    store.page_takes = secs(1_000);
    let outbox = ScriptedOutbox::new(&store);
    let warehouse = ScriptedWarehouse::arriving_after(0);
    let mut machine = Machine::new(root.path());
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let (result, ended) = run(&mut worker, sleep(secs(20))).await;
    result.unwrap();
    assert_eq!(ended, 20);
}

#[test]
fn a_turn_that_fails_is_tried_again_for_ever_unless_the_owner_or_the_journal_is_lost() {
    let policy = DeliveryPolicy { max_attempts: 2, ..Default::default() };
    let told = AtomicUsize::new(0);
    let callback = |_: Option<&DeliveryEntry>, result: Result<DeliveryEntry>| {
        assert!(result.is_err());
        told.fetch_add(1, Ordering::SeqCst);
        // Whoever is told can't end the worker either.
        Err(DeliveryProblem::Fenced.error())
    };
    let report = Report(&callback);
    let costs_a_turn = [
        OutboxProblem::CapturesFull.error(),
        OutboxProblem::BytesFull.error(),
        OutboxProblem::Integrity.error(),
        OutboxProblem::Capacity.error(),
        DeliveryProblem::Transport.error(),
    ];
    for error in &costs_a_turn {
        let mut failed = 0;
        for turn in 1..=policy.max_attempts * 2 {
            handle_turn(Err(error.clone()), &report, policy, "archive", &mut failed).unwrap();
            assert_eq!(failed, turn);
        }
        handle_turn(Ok(()), &report, policy, "archive", &mut failed).unwrap();
        assert_eq!(failed, 0);
    }
    for (error, ending) in [
        (OutboxProblem::SourceUnconfirmed.error(), Ending::WorkUnconfirmed),
        (DeliveryProblem::Fenced.error(), Ending::OwnerLost),
    ] {
        let ended = handle_turn(Err(error), &report, policy, "archive", &mut 0).unwrap_err();
        assert_eq!(ended.ending(), Some(ending));
    }
    assert_eq!(told.load(Ordering::SeqCst), 4 * costs_a_turn.len() + 2);
}

/// How the rows of one range travel when the warehouse says to look every `check` seconds and expects them after
/// `expected`: the time in seconds from their arrival to the marker, and how often the warehouse was asked for them.
async fn marker_after_rows((check, expected): (u32, u32), arrival: u32, range: Manifest) -> (i64, usize) {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let warehouse = ScriptedWarehouse::arriving_after(i64::from(arrival) * 1_000);
    let mut machine = Machine::new(root.path());
    machine.policy.visibility_delay_ms = check * 1_000;
    machine.policy.visibility_expected_ms = Some(expected * 1_000);
    outbox.finish([range.clone()]);
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let (result, _) = run(&mut worker, sleep(secs(400))).await;
    result.unwrap();
    let sent = warehouse.sent(&range.range_id);
    assert_eq!(sent.len(), 1, "nothing is sent twice");
    let arrived = sent[0] + i64::from(arrival) * 1_000;
    let late = warehouse.marked(&range.range_id).expect("the marker follows the rows") - arrived;
    (late / 1_000, warehouse.row_reads.load(Ordering::SeqCst))
}

/// What ADX says when its tables' batching window is `window` seconds. It needs some more to make the rows visible.
fn batched(window: u32) -> (u32, u32) {
    (window.min(60), window + 10)
}

#[tokio::test(start_paused = true)]
async fn the_marker_follows_soon_after_the_rows_arrive() {
    let mut late = vec![];
    for (window, arrival) in [(30, 34), (30, 41), (300, 311)] {
        late.push(marker_after_rows(batched(window), arrival, captures(1..=1).remove(0)).await.0);
    }
    assert!(late.iter().all(|seconds| *seconds <= 10), "the markers left {late:?} seconds after the rows");
}

#[tokio::test(start_paused = true)]
async fn rows_that_were_just_read_are_not_read_again_for_the_marker() {
    let (_, reads) = marker_after_rows(batched(30), 0, captures(1..=1).remove(0)).await;
    assert_eq!(reads, 1);
}

#[tokio::test(start_paused = true)]
async fn the_marker_follows_at_once_when_the_answer_to_a_write_says_that_its_rows_can_be_read() {
    let (late, reads) = marker_after_rows((60, 0), 0, captures(1..=1).remove(0)).await;
    assert_eq!((late, reads), (0, 1));
}

#[tokio::test(start_paused = true)]
async fn rows_that_a_replica_lacks_for_a_moment_are_looked_for_again_and_not_sent_again() {
    let (late, reads) = marker_after_rows((60, 0), 3, captures(1..=1).remove(0)).await;
    assert!((0..=8).contains(&late) && reads == 2, "{late} seconds late after {reads} reads");
}

#[tokio::test(start_paused = true)]
async fn a_refused_marker_is_sent_again_and_its_rows_are_not() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let mut warehouse = ScriptedWarehouse::arriving_after(0);
    // The transfer ends after 2 seconds, the rows are read until second 64, and then comes the marker.
    warehouse.call_takes = secs(2);
    warehouse.busy = Some((secs(65)..secs(67), None));
    let mut machine = Machine::new(root.path());
    let range = captures(1..=1).remove(0);
    outbox.finish([range.clone()]);
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let phases = Mutex::new(vec![]);
    let report = |before: Option<&DeliveryEntry>, _: Result<DeliveryEntry>| {
        phases.lock().unwrap().extend(before.map(|entry| entry.phase));
        Ok(())
    };
    let (result, _) = run_reporting(&mut worker, &report, sleep(secs(100))).await;
    result.unwrap();
    assert!(phases.lock().unwrap().contains(&DeliveryPhase::PublicationPending), "only a refused marker waits there");
    let times = |count: &AtomicUsize| count.load(Ordering::SeqCst);
    assert_eq!((times(&warehouse.refusals), times(&warehouse.row_reads)), (1, 2));
    assert_eq!(warehouse.sent(&range.range_id).len(), 1);
    assert!(warehouse.marked(&range.range_id).is_some());
}

/// The warehouse shows nothing for longer than delivery waits, and then both copies of the rows at once.
#[tokio::test(start_paused = true)]
async fn rows_that_arrive_only_after_they_were_sent_again_are_published_once() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let mut warehouse = ScriptedWarehouse::arriving_after(0);
    warehouse.stalled_until = 380_000;
    let mut machine = Machine::new(root.path());
    let range = captures(1..=1).remove(0);
    outbox.finish([range.clone()]);
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    let ended = Mutex::new(vec![]);
    let report = |_: Option<&DeliveryEntry>, result: Result<DeliveryEntry>| {
        ended.lock().unwrap().extend(result.ok().map(|entry| entry.phase));
        Ok(())
    };
    let (result, _) = run_reporting(&mut worker, &report, sleep(secs(600))).await;
    result.unwrap();
    let sent = warehouse.sent(&range.range_id);
    assert!(sent.len() == 2 && sent[1] < warehouse.stalled_until, "both copies wait: {sent:?}");
    assert_eq!(warehouse.markers(&range.range_id), 1);
    assert_eq!(ended.lock().unwrap().last(), Some(&DeliveryPhase::Retired));
}

#[tokio::test(start_paused = true)]
async fn a_marker_that_was_refused_before_a_restart_is_sent_after_it_and_its_rows_are_not() {
    let root = tempfile::tempdir().unwrap();
    let store = ScriptedStore::new();
    let outbox = ScriptedOutbox::new(&store);
    let mut warehouse = ScriptedWarehouse::arriving_after(0);
    // The transfer ends after 2 seconds, the rows are read until second 64, and then comes the marker.
    warehouse.call_takes = secs(2);
    warehouse.busy = Some((secs(65)..secs(67), None));
    let mut machine = Machine::new(root.path());
    let range = captures(1..=1).remove(0);
    outbox.finish([range.clone()]);
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    run(&mut worker, sleep(secs(68))).await.0.unwrap();
    drop(worker);
    let waiting = machine.analytical.status(&range.range_id).await.unwrap();
    assert_eq!((waiting.phase, warehouse.markers(&range.range_id)), (DeliveryPhase::PublicationPending, 0));

    let mut machine = machine.restarted(root.path());
    let mut worker = machine.worker(&outbox, &store, &warehouse);
    run(&mut worker, sleep(secs(200))).await.0.unwrap();
    drop(worker);
    assert_eq!((warehouse.sent(&range.range_id).len(), warehouse.markers(&range.range_id)), (1, 1));
    assert_eq!(warehouse.refusals.load(Ordering::SeqCst), 1);
    assert_eq!(machine.analytical.health_reader().backlog().await.unwrap().pending, 0);
}
