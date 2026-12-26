//! A read with a long period that ended without its rows comes back before the period is over.
use super::*;
use crate::fleet::scheduler::{early_retry::POOL_GAP, tests::FleetTarget};

const PERIOD: u32 = 6 * 3_600;

fn catalog(dataset: SnapshotDataset, every_seconds: u32) -> FleetSchedule {
    FleetSchedule {
        id: "catalog".into(),
        every_seconds,
        jitter_seconds: 0,
        collection: ScheduledCollection::Snapshot { dataset },
        budget: CollectionBudget { total_timeout_ms: 15_000, ..Default::default() },
    }
}

fn poll() -> FleetSchedule {
    let mut poll = inventory().targets.remove(0).schedules.remove(0);
    let budget = &mut poll.budget;
    (budget.statement_timeout_ms, budget.total_timeout_ms, budget.max_queries) = (1_000, 15_000, 12);
    poll
}

/// These databases, each with one catalog and, if asked, a poll every minute.
fn catalogs(pools: &[&str], with_polls: bool) -> FleetInventory {
    let mut fleet = inventory();
    let target = fleet.targets.remove(0);
    fleet.targets = (pools.iter().enumerate())
        .map(|(index, pool)| FleetTarget {
            id: format!("db{index}"),
            connection: format!("db{index}"),
            admission_group: (*pool).into(),
            schedules: with_polls.then(poll).into_iter().chain([catalog(SnapshotDataset::Tables, PERIOD)]).collect(),
            ..target.clone()
        })
        .collect();
    fleet
}

fn restarted(fleet: &FleetInventory, state: &ScheduleState, now: u64) -> Scheduler {
    let mut scheduler = Scheduler::new(fleet, "one").unwrap();
    scheduler.restore(state.clone(), seconds(now), wall(now as i64)).unwrap();
    scheduler
}

fn ended(stop: CollectionStop) -> Outcome {
    Outcome::after_stop(stop, None, Some(SourceWorkState::Quiescent))
}

/// The wait up to the next full second, so that a test can use whole ones.
fn wait(scheduler: &Scheduler, now: u64) -> u64 {
    scheduler.wait(seconds(now)).as_secs_f64().ceil() as u64
}

#[test]
fn every_catalog_that_stopped_comes_back_soon_and_later_each_time_also_across_restarts() {
    for dataset in [
        SnapshotDataset::Settings,
        SnapshotDataset::Tables,
        SnapshotDataset::Columns,
        SnapshotDataset::Indexes,
        SnapshotDataset::ForeignKeys,
        SnapshotDataset::CheckConstraints,
        SnapshotDataset::Objects,
        SnapshotDataset::Triggers,
        SnapshotDataset::Partitions,
        SnapshotDataset::Native(tests::Native::MissingIndexes),
    ] {
        let mut fleet = single_target(PERIOD);
        fleet.targets[0].schedules = vec![catalog(dataset, PERIOD)];
        for restart in [false, true] {
            let (mut scheduler, mut state) = initialize(&fleet);
            let mut now = 0;
            let mut stopped_waits = |stops: usize| {
                let mut waits = vec![];
                for _ in 0..stops {
                    reserve(&mut scheduler, &mut state, now);
                    finish(&mut scheduler, &mut state, now, ended(CollectionStop::TimedOut));
                    if restart {
                        scheduler = restarted(&fleet, &state, now);
                    }
                    waits.push(wait(&scheduler, now));
                    now += waits.last().unwrap();
                }
                reserve(&mut scheduler, &mut state, now);
                finish(&mut scheduler, &mut state, now, Outcome::Complete);
                assert_eq!(wait(&scheduler, now), u64::from(PERIOD), "a good read goes back to its period");
                now += u64::from(PERIOD);
                waits
            };
            let waits = stopped_waits(7);
            for (wait, least) in waits.iter().zip([900, 1_800, 3_600, 7_200, 14_400]) {
                assert!((least..=least + least / 10).contains(wait), "{waits:?}");
            }
            assert_eq!(waits[5..], [u64::from(PERIOD); 2], "it is never later than without early retries");
            // The next failure starts from the beginning.
            assert!(stopped_waits(1)[0] < 1_000);
        }
    }
}

#[test]
fn only_a_failure_that_may_pass_brings_a_long_read_back_early() {
    use ErrorCode as Code;
    use SourceWorkState as Work;
    let unavailable = CollectionStop::SourceUnavailable;
    let early = [
        (CollectionStop::TimedOut, None, Work::Quiescent),
        (CollectionStop::SourceChanged, None, Work::Quiescent),
        (unavailable, Some(Code::ConnectionFailed), Work::Quiescent),
        (unavailable, Some(Code::Timeout), Work::Quiescent),
    ];
    let regular = [
        (unavailable, Some(Code::PermissionDenied), Work::Quiescent),
        (unavailable, Some(Code::Unsupported), Work::Quiescent),
        // Data that was malformed once is malformed again.
        (CollectionStop::InvalidPage, None, Work::Quiescent),
        (CollectionStop::RowLimit, None, Work::Quiescent),
        (CollectionStop::TimedOut, None, Work::NotStarted),
        (CollectionStop::TimedOut, None, Work::Unconfirmed),
        (CollectionStop::CancellationUnconfirmed, None, Work::Unconfirmed),
    ];
    let waits = |period, (stop, code, work)| {
        let mut fleet = single_target(period);
        fleet.targets[0].schedules = vec![catalog(SnapshotDataset::Tables, period)];
        let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
        scheduler.take(Duration::ZERO).unwrap().unwrap();
        scheduler.finish(Duration::ZERO, Outcome::after_stop(stop, code, Some(work))).unwrap();
        wait(&scheduler, 0)
    };
    for failure in early {
        assert!((900..=990).contains(&waits(PERIOD, failure)), "{failure:?}");
        // A read that comes as often as this keeps its own backoff.
        assert_eq!(waits(900, failure), 900, "{failure:?}");
    }
    for failure in regular {
        assert_eq!(waits(PERIOD, failure), u64::from(PERIOD), "{failure:?}");
    }
    // A busy server refused it before it asked anything. That is no failure, so it stays due.
    assert_eq!(waits(PERIOD, (CollectionStop::Pressure, None, Work::Quiescent)), 60);
}

/// Every catalog stops once. Returns when each pool was asked again before `end`.
fn retries(fleet: &FleetInventory, restart: bool, end: u64) -> BTreeMap<String, Vec<u64>> {
    let (mut scheduler, mut state) = initialize(fleet);
    let (mut now, mut tries) = (0, BTreeMap::<String, u32>::new());
    let mut retries = BTreeMap::<_, Vec<_>>::new();
    while now < end {
        now += wait(&scheduler, now);
        let Some(Work::Scheduled(job)) = scheduler.take(seconds(now)).unwrap() else {
            now += 1;
            continue;
        };
        let update = scheduler.admission_checkpoint(seconds(now), wall(now as i64)).unwrap();
        persist(&mut scheduler, &mut state, update);
        let tried = tries.entry(job.key.clone()).or_default();
        *tried += 1;
        let outcome = if *tried == 1 { ended(CollectionStop::TimedOut) } else { Outcome::Complete };
        if *tried == 2 {
            retries.entry(job.resource.clone()).or_default().push(now);
        }
        now += 10;
        finish(&mut scheduler, &mut state, now, outcome);
        if restart {
            scheduler = restarted(fleet, &state, now);
        }
    }
    retries
}

#[test]
fn a_pool_gets_one_early_retry_at_a_time_and_no_other_pool_waits_for_it() {
    let fleet = catalogs(&["west", "west", "west", "west", "east"], false);
    for restart in [false, true] {
        let retries = retries(&fleet, restart, u64::from(PERIOD));
        assert_eq!((retries["west"].len(), retries["east"].len()), (4, 1), "{retries:?}");
        let gaps = retries["west"].windows(2).map(|pair| pair[1] - pair[0]).collect::<Vec<_>>();
        assert!(gaps.iter().all(|gap| *gap >= POOL_GAP.as_secs() + 10), "{gaps:?}");
        assert!(retries["east"][0] < retries["west"][3], "{retries:?}");
    }
}

#[test]
fn an_early_retry_that_asked_nothing_leaves_the_turn_to_the_next_one() {
    for (outcome, pause) in [(Outcome::NotStarted, 0), (Outcome::Complete, POOL_GAP.as_secs())] {
        let fleet = catalogs(&["west", "west"], false);
        let (mut scheduler, mut state) = initialize(&fleet);
        let mut now = 0;
        for _ in 0..2 {
            now += wait(&scheduler, now);
            reserve(&mut scheduler, &mut state, now);
            finish(&mut scheduler, &mut state, now, ended(CollectionStop::TimedOut));
        }
        // Both waits are over by then.
        now += 1_100;
        reserve(&mut scheduler, &mut state, now);
        finish(&mut scheduler, &mut state, now, outcome);
        let next = wait(&scheduler, now);
        assert!((pause..pause.max(RESOURCE_GAP.as_secs()) + 1).contains(&next), "{next}");
    }
}

#[test]
fn more_early_retries_than_fit_into_a_period_wait_no_longer_than_without_them() {
    let crowd = catalogs(&["west"; 90], false);
    let retries = &retries(&crowd, false, 2 * u64::from(PERIOD))["west"];
    assert_eq!(retries.len(), 90);
    let early = retries.iter().filter(|at| **at < u64::from(PERIOD)).count();
    assert!((50..90).contains(&early), "{early}");
    // The first tries took 70 s each. Every read whose period is over is due, whatever its pool retried last.
    assert!(*retries.last().unwrap() < u64::from(PERIOD) + 90 * 70 + 900, "{retries:?}");
}

/// One database that is polled, and whose catalog stopped at the start.
fn waiting_retry() -> (FleetInventory, Scheduler, ScheduleState) {
    let fleet = catalogs(&["west"], true);
    let (mut scheduler, mut state) = initialize(&fleet);
    for outcome in [Outcome::Complete, ended(CollectionStop::TimedOut)] {
        let at = wait(&scheduler, 0);
        reserve(&mut scheduler, &mut state, at);
        finish(&mut scheduler, &mut state, at, outcome);
    }
    assert!(scheduler.jobs[1].early_by > Duration::ZERO);
    (fleet, scheduler, state)
}

/// What ran until `end`, with the outcome of every poll chosen by its time.
fn follow(
    (scheduler, state): (&mut Scheduler, &mut ScheduleState),
    from: u64,
    end: u64,
    poll: impl Fn(u64) -> Outcome,
) -> Vec<(u64, String)> {
    let (mut now, mut ran) = (from, vec![]);
    loop {
        now += wait(scheduler, now);
        if now >= end {
            return ran;
        }
        let Work::Scheduled(job) = reserve(scheduler, state, now) else { panic!("no follow-up was enqueued") };
        let outcome = if job.schedule.id == "catalog" { Outcome::Complete } else { poll(now) };
        ran.push((now, job.schedule.id));
        now += 1;
        finish(scheduler, state, now, outcome);
    }
}

fn first_catalog(ran: &[(u64, String)]) -> Option<u64> {
    ran.iter().find(|(_, id)| id == "catalog").map(|(at, _)| *at)
}

#[test]
fn an_early_retry_waits_until_a_full_pool_has_room_again() {
    for (room_at, restart) in [(3_000, false), (3_000, true), (u64::MAX, false)] {
        let (fleet, mut scheduler, mut state) = waiting_retry();
        let at = 10 + wait(&scheduler, 10);
        reserve(&mut scheduler, &mut state, at);
        finish(&mut scheduler, &mut state, at, Outcome::Pressure);
        if restart {
            scheduler = restarted(&fleet, &state, at);
        }
        let poll = |now| if now < room_at { Outcome::Pressure } else { Outcome::Complete };
        let ran = follow((&mut scheduler, &mut state), at, 2 * u64::from(PERIOD), poll);
        let retried = first_catalog(&ran);
        if room_at == u64::MAX {
            assert_eq!(retried, None, "every poll was refused");
        } else {
            // The good activity poll measured no load, so the catalog waits for the end of its rest.
            let refused = ran.iter().rfind(|(at, _)| *at < room_at).unwrap().0;
            let retried = retried.unwrap();
            assert!((refused + 900..refused + 1_000).contains(&retried), "{retried} after {refused}");
        }
    }
}

#[test]
fn an_early_retry_never_starts_while_a_read_in_its_pool_may_still_run() {
    let (_, mut scheduler, mut state) = waiting_retry();
    scheduler.hold(["west".to_owned()].into());
    assert!(scheduler.take(seconds(7_200)).unwrap().is_none());
    scheduler.hold(BTreeSet::new());
    let retried = first_catalog(&follow((&mut scheduler, &mut state), 7_200, 7_400, |_| Outcome::Complete));
    assert!(retried.is_some());
}

/// Five databases in three pools for six hours. Every catalog read takes 15 s. Returns the longest time between two polls
/// of a database, and how many catalog reads there were.
fn beside_polls(every_seconds: u32, stops: bool) -> (Duration, usize) {
    let mut fleet = catalogs(&["west", "west", "north", "east", "east"], true);
    fleet.targets.iter_mut().for_each(|target| target.schedules[1].every_seconds = every_seconds);
    let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
    let (mut now, mut polls, mut tries) = (Duration::ZERO, BTreeMap::<_, Vec<_>>::new(), 0);
    while now < seconds(u64::from(PERIOD)) {
        now += scheduler.wait(now);
        let Some(Work::Scheduled(job)) = scheduler.take(now).unwrap() else {
            now += seconds(1);
            continue;
        };
        let (outcome, took) = if job.schedule.id == "catalog" {
            tries += 1;
            (if stops { ended(CollectionStop::TimedOut) } else { Outcome::Complete }, 15)
        } else {
            polls.entry(job.target).or_default().push(now);
            (Outcome::Complete, 2)
        };
        now += seconds(took);
        scheduler.finish(now, outcome).unwrap();
    }
    let gaps = polls.values().flat_map(|times| times.windows(2).map(|pair| pair[1] - pair[0]));
    (gaps.max().unwrap(), tries)
}

#[test]
fn early_retries_hold_up_no_poll_for_longer_than_other_reads_do() {
    let (usual, _) = beside_polls(900, false);
    let (retried, tries) = beside_polls(PERIOD, true);
    assert!((20..=25).contains(&tries), "each of the five catalogs is tried four more times in its period: {tries}");
    assert!(retried <= usual, "{retried:?} instead of {usual:?}");
}

#[test]
fn a_saved_early_retry_that_cannot_be_right_is_refused() {
    let (fleet, _, state) = waiting_retry();
    let resume = |state: ScheduleState| Scheduler::new(&fleet, "one").unwrap().restore(state, Duration::ZERO, wall(2));
    resume(state.clone()).unwrap();
    let too_early = |job: &mut JobState| job.early_by_ms = u64::from(PERIOD) * 1_000 + 1;
    let without_failure = |job: &mut JobState| (job.failures, job.early_by_ms) = (0, 1_000);
    for change in [&too_early as &dyn Fn(&mut JobState), &without_failure] {
        let mut wrong = state.clone();
        for job in wrong.jobs.values_mut().filter(|job| job.failures > 0) {
            change(job);
        }
        assert!(resume(wrong).is_err());
    }
}
