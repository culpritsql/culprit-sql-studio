//! A poll that ran out of time is soon tried again, twice at most.
use super::*;
use crate::fleet::scheduler::tests::pools::pool_member;

/// So long such a poll holds the slot.
const TOOK: u64 = 2;

fn out_of_time() -> Outcome {
    Outcome::after_stop(CollectionStop::TimedOut, Some(ErrorCode::Timeout), Some(SourceWorkState::Quiescent))
}

/// These databases in one pool, each with a poll every minute.
fn polls_of(databases: usize) -> FleetInventory {
    let mut targets = (0..databases).map(|index| pool_member(index, "shared")).collect::<Vec<_>>();
    targets.iter_mut().for_each(|target| target.schedules.truncate(1));
    FleetInventory { targets }
}

/// The next read when its time has come: which database it asked, and how long the next one then waits.
fn next(scheduler: &mut Scheduler, now: &mut u64, took: u64, outcome: Outcome) -> (String, u64) {
    *now += scheduler.wait(seconds(*now)).as_secs();
    let Work::Scheduled(job) = scheduler.take(seconds(*now)).unwrap().unwrap() else { panic!("only polls") };
    *now += took;
    scheduler.finish(seconds(*now), outcome).unwrap();
    (job.connection, scheduler.wait(seconds(*now)).as_secs())
}

#[test]
fn a_poll_that_ran_out_of_time_is_tried_twice_more_and_then_waits_as_before() {
    let mut scheduler = Scheduler::new(&polls_of(1), "one").unwrap();
    let mut now = 0;
    for _ in 0..2 {
        let waits = [(); 6].map(|()| next(&mut scheduler, &mut now, TOOK, out_of_time()).1);
        assert_eq!(waits, [10, 10, 60, 120, 240, 480], "three tries count as one poll without an answer");
        next(&mut scheduler, &mut now, TOOK, Outcome::Complete);
    }
    // An answer on the second try leaves nothing behind.
    assert_eq!(next(&mut scheduler, &mut now, TOOK, out_of_time()).1, 10);
    next(&mut scheduler, &mut now, TOOK, Outcome::Complete);
    assert_eq!((scheduler.jobs[0].failures, scheduler.wait(seconds(now))), (0, seconds(60)));
    assert_eq!(scheduler.silent.rests_until("shared", "0"), Duration::ZERO);
}

#[test]
fn only_a_short_poll_whose_time_was_over_is_soon_tried_again() {
    let after = |fleet: &FleetInventory, took, outcome| {
        next(&mut Scheduler::new(fleet, "one").unwrap(), &mut 0, took, outcome).1
    };
    let ended = |stop, code| Outcome::after_stop(stop, code, Some(SourceWorkState::Quiescent));
    let fleet = polls_of(1);
    assert_eq!(after(&fleet, 10, out_of_time()), 10);
    assert!(after(&fleet, 11, out_of_time()) >= 60, "it held the slot for longer than the next one would wait");
    for (stop, code) in [
        (CollectionStop::SourceUnavailable, Some(ErrorCode::ConnectionFailed)),
        (CollectionStop::SourceUnavailable, Some(ErrorCode::AuthFailed)),
        (CollectionStop::NoConnection, None),
        (CollectionStop::DatabaseUnavailable, None),
        (CollectionStop::SourceChanged, None),
        (CollectionStop::CancellationUnconfirmed, None),
    ] {
        assert!(after(&fleet, TOOK, ended(stop, code)) >= 58, "{stop:?} {code:?}");
    }
    let still_runs = Outcome::after_stop(CollectionStop::TimedOut, None, Some(SourceWorkState::Unconfirmed));
    assert!(after(&fleet, TOOK, still_runs) >= 60);
    // The next read of deadlocks also covers the time of this one. A long read isn't a poll.
    let mut deadlocks = fleet.clone();
    deadlocks.targets[0].schedules[0] = pool_member(0, "shared").schedules.remove(1);
    let mut long = fleet;
    long.targets[0].schedules[0].budget.statement_timeout_ms = 1_001;
    for other in [deadlocks, long] {
        assert!(after(&other, TOOK, out_of_time()) >= 60);
    }
}

/// Each login that isn't accepted counts on its own, also when it was the second try of a slow poll. The next login that is
/// accepted begins a new count of them.
#[test]
fn a_server_that_accepts_no_connection_is_not_soon_tried_again() {
    let no_connection = || Outcome::after_stop(CollectionStop::NoConnection, None, Some(SourceWorkState::Quiescent));
    let mut scheduler = Scheduler::new(&polls_of(1), "one").unwrap();
    let mut now = 0;
    assert_eq!(next(&mut scheduler, &mut now, TOOK, out_of_time()).1, 10);
    let waits = [(); 3].map(|()| next(&mut scheduler, &mut now, TOOK, no_connection()).1);
    assert_eq!(waits, [60, 60, 120]);
    assert_eq!(next(&mut scheduler, &mut now, TOOK, out_of_time()).1, 10, "it has one of its two tries left");
    assert_eq!(next(&mut scheduler, &mut now, TOOK, no_connection()).1, 60);
    assert_eq!(next(&mut scheduler, &mut now, TOOK, out_of_time()).1, 120, "both tries are used up");
}

/// With one silent database, only that one is asked again. A second one shows that it's probably their server.
#[test]
fn a_pool_whose_server_is_slow_gets_no_second_tries() {
    let mut scheduler = Scheduler::new(&polls_of(3), "one").unwrap();
    let mut now = 0;
    let (slow, _) = next(&mut scheduler, &mut now, TOOK, out_of_time());
    let since = now;
    for _ in 0..2 {
        assert_ne!(next(&mut scheduler, &mut now, TOOK, Outcome::Complete).0, slow, "the others keep their pace");
    }
    assert_eq!(scheduler.wait(seconds(now)), seconds(since + 10 - now));
    assert_eq!(next(&mut scheduler, &mut now, TOOK, Outcome::Complete).0, slow);

    let mut scheduler = Scheduler::new(&polls_of(3), "one").unwrap();
    let mut now = 0;
    let (first, _) = next(&mut scheduler, &mut now, TOOK, out_of_time());
    let (second, wait) = next(&mut scheduler, &mut now, TOOK, out_of_time());
    assert_ne!(first, second);
    assert_eq!((wait, scheduler.resting_pools().count()), (60, 1));
}

/// The new run doesn't know how many tries there were. It begins at the saved time and has two of its own.
#[test]
fn a_second_try_survives_a_restart() {
    let fleet = activity_poll();
    let (mut scheduler, mut state) = initialize(&fleet);
    reserve(&mut scheduler, &mut state, 0);
    finish(&mut scheduler, &mut state, TOOK, out_of_time());
    let mut restarted = Scheduler::new(&fleet, "one").unwrap();
    restarted.restore(state.clone(), seconds(TOOK), wall(TOOK as i64)).unwrap();
    let mut now = TOOK;
    for wait in [10, 10, 10, 60] {
        assert_eq!(restarted.wait(seconds(now)), seconds(wait));
        now += wait;
        reserve(&mut restarted, &mut state, now);
        now += TOOK;
        finish(&mut restarted, &mut state, now, out_of_time());
    }
}
