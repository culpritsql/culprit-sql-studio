use super::*;

const MIB: u64 = 1_024 * 1_024;

fn some(id: &str) -> Option<String> {
    Some(id.into())
}

fn request(group: Option<&str>, waits: bool, bytes: u64) -> QueuePlace {
    QueuePlace::of_request(group.map(str::to_owned), waits, Counter::new(bytes))
}

/// Whether a read of the first, who waits, and of the second, who has memory, finds both in one queue, and how it knows.
fn compete(waiting: &QueuePlace, having: &QueuePlace) -> Option<bool> {
    let queues = Queues::of([(waiting, true), (having, false)]);
    let [waiting, having] = [waiting, having].map(|place| queues.resource(place).map(memory_queue));
    waiting.filter(|waiting| Some(waiting) == having.as_ref()).map(|queue| queue.is_concluded)
}

#[test]
fn a_pool_that_the_server_names_is_a_proof_and_no_amount_or_group_counts() {
    let named = |pool, group, semaphore| QueuePlace::new(some(pool), some(group), some(semaphore));
    assert_eq!(compete(&named("2", "2", "0"), &named("2", "256", "0")), Some(false), "groups can share a pool");
    assert_eq!(compete(&named("2", "2", "0"), &named("3", "2", "0")), None);
    assert_eq!(compete(&named("2", "2", "0"), &named("2", "2", "1")), None);
    // The server had an answer for the first one only.
    assert_eq!(compete(&named("2", "2", "0"), &request(some("2").as_deref(), false, 900 * MIB)), None);
}

#[test]
fn without_a_pool_those_of_one_group_likely_compete() {
    let waits = request(Some("2"), true, 0);
    assert_eq!(compete(&waits, &request(Some("2"), false, 5 * MIB)), Some(true));
    assert_eq!(compete(&waits, &request(Some("2"), false, 5 * MIB - 1)), None, "it can be in the queue for small ones");
    assert_eq!(compete(&waits, &request(Some("256"), false, 900 * MIB)), None, "its group can be in another pool");
    // Azure SQL Database hides the pool and names the queue, so the amount doesn't matter.
    let of_azure = |semaphore| QueuePlace::new(None, some("2"), some(semaphore));
    assert_eq!(compete(&of_azure("0"), &of_azure("0")), Some(true));
    assert_eq!(compete(&of_azure("0"), &of_azure("1")), None);
}

#[test]
fn without_a_pool_and_a_group_nobody_knows_who_competes() {
    for missing in [None, Some("0")] {
        assert_eq!(compete(&request(missing, true, 0), &request(missing, false, 900 * MIB)), None, "{missing:?}");
        assert_eq!(compete(&request(missing, true, 0), &request(Some("2"), false, 900 * MIB)), None, "{missing:?}");
    }
}

/// The two groups can share a pool or not, and then the memory of either can be what the other one waits for.
#[test]
fn without_a_pool_requests_of_two_groups_that_wait_leave_all_queues_unknown() {
    let places = [request(Some("2"), true, 0), request(Some("256"), true, 0), request(Some("2"), false, 900 * MIB)];
    let queues = Queues::of(places.iter().zip([true, true, false]));
    assert_eq!(queues, Queues::Unknown);
    assert!(places.iter().all(|place| queues.resource(place).is_none()));
}

#[test]
fn what_the_server_says_later_counts_instead_of_the_amount() {
    let seen = request(Some("2"), false, 900 * MIB);
    assert_eq!(seen.answered(None, some("1")), QueuePlace::new(None, some("2"), some("1")));
    assert_eq!(seen.answered(some("3"), some("0")), QueuePlace::new(some("3"), some("2"), some("0")));
    assert_eq!(seen.answered(None, None), seen);
    // Who names the pool has to name the queue too.
    assert_eq!(seen.answered(some("3"), None), QueuePlace::new(some("3"), some("2"), None));
}
