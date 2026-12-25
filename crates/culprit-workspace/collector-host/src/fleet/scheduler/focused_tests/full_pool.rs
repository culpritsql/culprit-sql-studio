//! Who goes first in a pool that was full and rests for minutes after every read.
use super::*;

const HOUR: u64 = 3_600;
const FULL: std::ops::Range<u64> = HOUR..5 * HOUR;

/// A poll without a dataset.
fn short(id: impl Into<String>, every_seconds: u32, dataset: Option<SnapshotDataset>) -> FleetSchedule {
    let collection = match dataset {
        Some(dataset) => ScheduledCollection::Snapshot { dataset },
        None => ScheduledCollection::Activity { policy: Default::default() },
    };
    let budget = CollectionBudget {
        statement_timeout_ms: 1_000,
        total_timeout_ms: 15_000,
        max_queries: 12,
        ..Default::default()
    };
    FleetSchedule { id: id.into(), every_seconds, jitter_seconds: 0, collection, budget }
}

/// Every database of the pool has a poll and as many other reads.
fn pool(databases: usize, other_reads: usize) -> FleetInventory {
    let datasets = [SnapshotDataset::Operational, SnapshotDataset::Settings, SnapshotDataset::Statistics];
    let mut fleet = single_target(300);
    let first = fleet.targets.remove(0);
    fleet.targets.extend((0..databases).map(|index| {
        let mut target = first.clone();
        (target.id, target.connection) = (format!("db-{index}"), format!("db-{index}"));
        target.schedules = vec![short("poll", 300, None)];
        for (index, dataset) in datasets.iter().take(other_reads).enumerate() {
            target.schedules.push(short(format!("other-{index}"), 1_800, Some(*dataset)));
        }
        target
    }));
    fleet
}

fn is_poll(work: &Work) -> bool {
    matches!(work, Work::Scheduled(job) if job.schedule.id == "poll")
}

/// How long it takes from the last refusal for lack of room until the first read that nobody refuses.
fn back_after(databases: usize, other_reads: usize, polls_refused: bool, restarts: bool) -> Duration {
    let case = format!("{databases} databases, polls refused: {polls_refused}, restarts: {restarts}");
    let fleet = pool(databases, other_reads);
    let (mut scheduler, mut state) = initialize(&fleet);
    let (mut now, mut after_another) = (0, false);
    loop {
        assert!(now < 12 * HOUR, "{case}: not back after {} hours", (now - FULL.end) / HOUR);
        let wait = scheduler.wait(seconds(now)).as_secs();
        if restarts && after_another && wait > 60 {
            now += wait / 2;
            scheduler = Scheduler::new(&fleet, "one").unwrap();
            scheduler.restore(state.clone(), seconds(now), wall(now as i64)).unwrap();
        }
        now += scheduler.wait(seconds(now)).as_secs();
        let poll_due = scheduler
            .jobs
            .iter()
            .any(|job| job.job.schedule.id == "poll" && scheduler.periodic_ready_at(job) <= seconds(now));
        let work = reserve(&mut scheduler, &mut state, now);
        if restarts && FULL.start + HOUR < now && after_another && poll_due {
            assert!(is_poll(&work), "{case}: two other reads in a row at {now} s");
        }
        after_another = !is_poll(&work);
        let outcome = match (FULL.contains(&now), is_poll(&work) == polls_refused) {
            (true, _) => Outcome::Pressure,
            (false, true) => Outcome::ReadUnavailable,
            (false, false) if now >= FULL.end => return seconds(now - FULL.end),
            (false, false) => Outcome::Complete,
        };
        now += 1;
        finish(&mut scheduler, &mut state, now, outcome);
    }
}

/// The login has rights in its database only, or it can't even read the activity.
#[test]
fn a_pool_that_was_full_is_back_at_its_second_turn_whichever_reads_are_refused() {
    let turns = MAX_FAILURE_DELAY * 2 + seconds(2);
    for (databases, other_reads) in [(2, 1), (5, 3)] {
        for (polls_refused, restarts) in [(false, false), (false, true), (true, false)] {
            let back = back_after(databases, other_reads, polls_refused, restarts);
            assert!(back <= turns, "{databases} databases were back after {back:?}, polls refused: {polls_refused}");
        }
    }
}

#[test]
fn an_investigation_and_another_read_do_not_both_go_before_the_poll_of_a_resting_pool() {
    let mut fleet = pool(1, 1);
    fleet.targets[0].schedules[0].every_seconds = 1_000;
    fleet.targets[0].schedules[1].every_seconds = 2_500;
    let (mut scheduler, mut state) = initialize(&fleet);
    let now = std::cell::Cell::new(0);
    let turns = |count: usize, outcome: fn() -> Outcome, scheduler: &mut Scheduler, state: &mut ScheduleState| {
        let turn = |_| {
            let at = now.get() + scheduler.wait(seconds(now.get())).as_secs();
            now.set(at + 1);
            let work = reserve(scheduler, state, at);
            let (reason, source_work) = (FocusRetry::Pressure, SourceWorkState::Quiescent);
            let pressed = Outcome::FocusedRetry { reason, attempt: None, source_work };
            let (turn, outcome) = match &work {
                Work::Focused(_) => ("investigation", pressed),
                work if is_poll(work) => ("poll", outcome()),
                _ => ("other", outcome()),
            };
            finish(scheduler, state, at + 1, outcome);
            turn
        };
        (0..count).map(turn).collect::<Vec<_>>()
    };
    assert_eq!(turns(3, || Outcome::Complete, &mut scheduler, &mut state), ["poll", "other", "poll"]);
    enqueue(&mut scheduler, &mut state, job(&fleet, "waits", "page-target"), now.get());
    // From now on the pool rests for 15 minutes after each refusal.
    scheduler.resources.get_mut("shared").unwrap().pressure_failures = 10;
    // The poll isn't due before the third turn. The other read is due then as well, but a question goes before it.
    let full = turns(9, || Outcome::Pressure, &mut scheduler, &mut state);
    assert_eq!(full[..3], ["investigation", "investigation", "poll"]);
    assert_eq!(full[3..], ["investigation", "poll"].repeat(3));
}
