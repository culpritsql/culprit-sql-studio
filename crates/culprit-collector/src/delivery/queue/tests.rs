use super::*;
use culprit_protocol::DeliveryTimes;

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
