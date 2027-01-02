use super::*;
use crate::delivery::scripted::{Machine, NEVER, ScriptedStore, captures};
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::DeliveryTimes;
use futures_util::future::{maybe_done, poll_immediate};

const MIB: u64 = 1024 * 1024;

fn due(name: &str, due_at_ms: i64, mib: u64) -> DueRange {
    let entry = DeliveryEntry {
        range_id: name.into(),
        phase: DeliveryPhase::Committed,
        attempt: 0,
        retry_at_ms: due_at_ms.to_string(),
        problem: None,
        quarantine_rule: None,
        times: DeliveryTimes::default(),
    };
    DueRange { entry, due_at_ms, manifest_bytes: mib * MIB }
}
fn queue<const N: usize>(due: [DueRange; N]) -> Queue {
    Queue { due: due.into(), ..Queue::default() }
}
fn name(place: &Option<Place>) -> &str {
    place.as_ref().map_or("none", |place| &place.range.entry.range_id)
}

#[tokio::test(start_paused = true)]
async fn smaller_ranges_go_past_a_large_one_only_for_a_while() {
    let mut queue = queue([
        due("newer large", 9, 33),
        due("largest", 1, 40),
        due("older large", 2, 33),
        due("small 1", 5, 8),
        due("small 2", 6, 8),
        due("small 3", 7, 8),
    ]);
    let first = queue.take();
    let small = [queue.take(), queue.take()];
    assert_eq!([name(&first), name(&small[0]), name(&small[1])], ["newer large", "small 1", "small 2"]);
    tokio::time::advance(MAX_PASSED).await;
    assert_eq!(name(&queue.take()), "none", "the longest waiting one was passed for long enough");
    drop(first);
    let largest = queue.take();
    assert_eq!(name(&largest), "largest");
    // The other large one starts its own wait, so a small one still finds room.
    assert_eq!(name(&queue.take()), "small 3");
    drop(largest);
    assert_eq!(name(&queue.take()), "older large");
}

#[tokio::test(start_paused = true)]
async fn a_range_that_is_too_large_for_any_company_runs_alone() {
    let mut queue = queue([due("small 1", 1, 8), due("huge", 2, 65), due("small 2", 3, 0)]);
    let small = queue.take();
    assert_eq!(name(&small), "small 1");
    tokio::time::advance(Duration::from_secs(1)).await;
    let other = queue.take();
    assert_eq!(name(&other), "small 2");
    queue.due.push_back(due("small 3", 4, 0));
    tokio::time::advance(MAX_PASSED).await;
    drop(small);
    assert_eq!(name(&queue.take()), "none");
    drop(other);
    let huge = queue.take();
    assert_eq!(name(&huge), "huge");
    assert_eq!(name(&queue.take()), "none");
    drop(huge);
    assert_eq!(name(&queue.take()), "small 3");
}

/// What the queue has for a free place at this time. Its own pauses don't pass, because nobody moves the clock for them.
async fn next(queue: &mut Queue, machine: &Machine, now: i64) -> Option<Place> {
    queue.look(&machine.analytical, now).await.unwrap();
    queue.take()
}

/// A retry after a wait, a step that ended without a write, and one that couldn't be saved. Nobody writes when their time
/// comes, and each of them is handed out at the first turn after it, also while another range has a place.
#[tokio::test(start_paused = true)]
async fn what_becomes_due_by_time_alone_is_handed_out_without_a_write() {
    let root = tempfile::tempdir().unwrap();
    let (store, machine) = (ScriptedStore::new(), Machine::new(root.path()));
    let ranges = captures(1..=2);
    let [first, second] = [&ranges[0], &ranges[1]];
    machine.holds(&store, &ranges).await;
    machine.wait_until(first, 0).await;
    machine.wait_until(second, 60_000).await;
    let mut queue = Queue::default();

    let written = machine.analytical.written();
    let place = next(&mut queue, &machine, 0).await;
    assert_eq!(name(&place), first.range_id);
    for (now, handed_out) in [(0, "none"), (59_999, "none"), (60_000, &second.range_id)] {
        assert_eq!(name(&next(&mut queue, &machine, now).await), handed_out, "{now}");
    }
    assert_eq!(machine.analytical.written(), written);

    machine.wait_until(second, 600_000).await;
    let written = machine.analytical.written();
    assert_eq!(name(&next(&mut queue, &machine, 60_000).await), "none", "the first one still has its place");
    drop(place);
    assert_eq!(name(&next(&mut queue, &machine, 60_000).await), first.range_id);
    queue.heed(&first.range_id, &Err(DeliveryProblem::Storage.error()), 60_000, DeliveryPolicy::default());
    for (now, handed_out) in [(60_000, "none"), (64_999, "none"), (65_000, &first.range_id)] {
        assert_eq!(name(&next(&mut queue, &machine, now).await), handed_out, "{now}");
    }
    assert_eq!(machine.analytical.written(), written);
}

/// No write wakes the queue. Each turn compares how often somebody has written, so one that comes too early isn't lost.
#[tokio::test(start_paused = true)]
async fn a_range_that_is_saved_during_a_look_is_handed_out_by_the_next_one() {
    let root = tempfile::tempdir().unwrap();
    let (store, machine) = (ScriptedStore::new(), Machine::new(root.path()));
    let range = captures(1..=1).remove(0);
    machine.holds(&store, std::slice::from_ref(&range)).await;
    machine.wait_until(&range, NEVER).await;
    let mut queue = Queue::default();
    {
        // It asks what is due, and after that when the next one is. The range is saved after both.
        let mut look = std::pin::pin!(maybe_done(queue.look(&machine.analytical, 0)));
        poll_immediate(look.as_mut()).await;
        machine.analytical.next_due().await.unwrap();
        poll_immediate(look.as_mut()).await;
        machine.wait_until(&range, 0).await;
        look.as_mut().await;
        look.take_output().unwrap().unwrap();
    }
    assert_eq!(name(&queue.take()), "none");
    assert_eq!(name(&next(&mut queue, &machine, 0).await), range.range_id);
}

/// `owner.lock` keeps a second process out, but not on every network drive.
#[tokio::test(start_paused = true)]
async fn what_another_process_has_written_is_found_after_five_seconds() {
    let root = tempfile::tempdir().unwrap();
    let (store, machine) = (ScriptedStore::new(), Machine::new(root.path()));
    let range = captures(1..=1).remove(0);
    machine.holds(&store, std::slice::from_ref(&range)).await;
    machine.wait_until(&range, NEVER).await;
    let mut queue = Queue::default();
    assert_eq!(name(&next(&mut queue, &machine, 0).await), "none");
    let file = root.path().join("analytical").join(crate::journal_open::DELIVERY_JOURNAL_FILENAME);
    let other = rusqlite::Connection::open(file).unwrap();
    other.execute("UPDATE deliveries SET state=json_set(state,'$.retry_at_ms',0)", []).unwrap();
    tokio::time::advance(Duration::from_millis(4_999)).await;
    assert_eq!(name(&next(&mut queue, &machine, 0).await), "none");
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(name(&next(&mut queue, &machine, 0).await), range.range_id);
}
