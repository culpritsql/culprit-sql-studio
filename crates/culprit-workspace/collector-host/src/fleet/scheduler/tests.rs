use super::pressure::{AskedRead, Looks};
use super::*;
use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::{TelemetryCollection, collector_fleet::ActivityPolicy};
mod not_offered;
pub(super) mod pools;
mod silent;

/// These rules must hold without knowing any engine, so an engine's own dataset is only a name here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) enum Native {
    WaitCounters,
    MissingIndexes,
}
pub(super) type SnapshotDataset = DatasetFields<Native>;
pub(super) type FleetInventory = super::FleetInventory<Native>;
pub(super) type FleetTarget = collector_fleet::FleetTarget<SnapshotDataset>;
pub(super) type FleetSchedule = super::FleetSchedule<Native>;
pub(super) type Scheduler = super::Scheduler<Native>;
pub(super) type Work = super::Work<Native>;
type Job = super::Job<Native>;

fn scheduled(work: Work) -> Job {
    let Work::Scheduled(job) = work else { panic!("expected scheduled source") };
    job
}
/// It adds to everything.
pub(super) fn background(target: &str) -> AskedRead<'_> {
    AskedRead { target, uses: ReadUse::EVERYTHING, is_poll: false, has_check: true, looks: Looks::EVERYWHERE }
}
pub(super) fn seconds(value: u64) -> Duration {
    Duration::from_secs(value)
}
pub(super) fn inventory() -> FleetInventory {
    FleetInventory {
        targets: ["a", "b", "c"]
            .into_iter()
            .map(|name| FleetTarget {
                id: name.into(),
                subject: culprit_protocol::CollectionSubject::Database,
                connection: name.into(),
                shard: "one".into(),
                admission_group: if name == "c" { "separate" } else { "shared" }.into(),
                schedules: vec![FleetSchedule {
                    id: "live".into(),
                    every_seconds: 60,
                    jitter_seconds: 0,
                    collection: ScheduledCollection::Activity { policy: ActivityPolicy::default() },
                    budget: CollectionBudget::default(),
                }],
            })
            .collect(),
    }
}
#[test]
fn only_a_proven_pre_dispatch_stop_can_leave_resource_clocks_unchanged() {
    for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut] {
        assert!(matches!(Outcome::after_stop(stop, None, Some(SourceWorkState::NotStarted)), Outcome::NotStarted));
        assert!(matches!(Outcome::after_stop(stop, None, None), Outcome::Failed));
    }
    let ended = Some(SourceWorkState::Quiescent);
    assert!(matches!(Outcome::after_stop(CollectionStop::Cancelled, None, ended), Outcome::Failed));
    assert!(matches!(Outcome::after_stop(CollectionStop::TimedOut, None, ended), Outcome::OutOfTime));
    assert!(matches!(Outcome::after_stop(CollectionStop::NoConnection, None, ended), Outcome::NoConnection));
    let before_start = Some(SourceWorkState::NotStarted);
    assert!(matches!(Outcome::after_stop(CollectionStop::PressureUnavailable, None, before_start), Outcome::Pressure));
    let unavailable = Outcome::after_stop(CollectionStop::SourceUnavailable, None, before_start);
    assert!(matches!(unavailable, Outcome::ReadStopped));
    // A wrong saved connection is known before anything is sent. An answer that says the same is the server's.
    let wrong = |work| Outcome::after_stop(CollectionStop::SourceUnavailable, Some(ErrorCode::InvalidInput), work);
    assert!(matches!(wrong(before_start), Outcome::NotStarted));
    assert!(matches!(wrong(ended), Outcome::ReadStopped));
    for code in [ErrorCode::Unsupported, ErrorCode::PermissionDenied] {
        let refused = |work| Outcome::after_stop(CollectionStop::SourceUnavailable, Some(code), work);
        assert!(matches!(refused(before_start), Outcome::NotStarted), "nothing was asked: {code:?}");
        assert!(matches!(refused(ended), Outcome::ReadUnavailable), "the server was asked: {code:?}");
        assert!(matches!(refused(None), Outcome::Failed), "the read may still run: {code:?}");
    }
    let failed =
        Outcome::after_stop(CollectionStop::SourceUnavailable, Some(ErrorCode::ConnectionFailed), before_start);
    assert!(matches!(failed, Outcome::Unanswered));
}

#[test]
fn a_failure_is_the_reads_own_only_when_the_read_has_ended_and_the_server_answered() {
    use CollectionStop as Stop;
    let own = [
        Stop::InvalidPage,
        Stop::PageLimit,
        Stop::QueryLimit,
        Stop::ByteLimit,
        Stop::RowLimit,
        Stop::MissingDefinitions,
        Stop::RetentionGap,
    ];
    let shared = [
        Stop::Pending,
        Stop::Cancelled,
        Stop::CancellationUnconfirmed,
        Stop::SourceChanged,
        Stop::StorageFailed,
        Stop::SourceUnavailable,
    ];
    let busy = [Stop::Pressure, Stop::PressureUnavailable];
    // The pool's polls wait two seconds after a failure of the read's own, and a minute after any other.
    let waits = |stop, code, source_work| {
        let mut fleet = inventory();
        fleet.targets.truncate(2);
        for target in &mut fleet.targets {
            let budget = &mut target.schedules[0].budget;
            (budget.statement_timeout_ms, budget.total_timeout_ms, budget.max_queries) = (1_000, 15_000, 12);
        }
        let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
        assert_eq!(scheduled(scheduler.take(Duration::ZERO).unwrap().unwrap()).target, "a");
        scheduler.finish(Duration::ZERO, Outcome::after_stop(stop, code, source_work)).unwrap();
        let is_late = stop.is_only_early() && source_work == Some(SourceWorkState::Quiescent);
        let is_tried_again = stop == Stop::TimedOut && source_work == Some(SourceWorkState::Quiescent);
        // The refusal of a busy server is no failure of the read.
        let has_failed = !is_late && !is_tried_again && !busy.contains(&stop);
        assert_eq!(scheduler.jobs[0].failures, u32::from(has_failed), "{stop:?}");
        scheduler.wait(Duration::ZERO)
    };
    let failed = Some(ErrorCode::QueryFailed);
    let settled = Some(SourceWorkState::Quiescent);
    // Samples that the server hasn't written yet are no failure at all, nor is a clock that was set back.
    for stop in own.into_iter().chain([Stop::SourceNotReady, Stop::ClockMovedBack]) {
        assert_eq!(waits(stop, failed, settled), seconds(2), "{stop:?}");
    }
    for stop in shared {
        assert_eq!(waits(stop, failed, settled), RESOURCE_GAP, "{stop:?}");
    }
    // Without an answer it can be only this database, so another one of the pool is asked first.
    assert_eq!(waits(Stop::TimedOut, Some(ErrorCode::Timeout), settled), seconds(2));
    assert_eq!(waits(Stop::SourceUnavailable, Some(ErrorCode::ConnectionFailed), settled), seconds(2));
    for source_work in [None, Some(SourceWorkState::Active), Some(SourceWorkState::Unconfirmed)] {
        let others = [Stop::TimedOut, Stop::SourceNotReady, Stop::AdmissionExpired];
        for stop in own.into_iter().chain(shared).chain(busy).chain(others) {
            for code in [failed, Some(ErrorCode::PermissionDenied)] {
                assert_eq!(waits(stop, code, source_work), RESOURCE_GAP, "{stop:?} {source_work:?}");
            }
        }
    }
    for stop in busy {
        assert_eq!(waits(stop, failed, settled), RESOURCE_GAP, "{stop:?}");
    }
}

#[test]
fn settled_reads_pay_at_least_the_rest_reserved_for_their_budget() {
    let mut fleet = inventory();
    let schedule = &mut fleet.targets[0].schedules[0];
    for (limit_ms, minimum, measured) in [(30_000, seconds(2), seconds(5)), (30_001, RESOURCE_GAP, RESOURCE_GAP)] {
        schedule.budget.total_timeout_ms = limit_ms;
        assert_eq!(ScheduleClass::minimum_rest(&schedule.budget), minimum);
        for (elapsed, expected) in [(seconds(1), minimum), (seconds(5), measured), (seconds(90), RESOURCE_GAP)] {
            let periodic = cadence::Spacing::periodic(schedule, elapsed, ReadCost::default());
            let focused = cadence::Spacing::focused(&schedule.budget, elapsed, ReadCost::default(), Duration::ZERO);
            assert_eq!(periodic.batch, expected);
            assert_eq!(focused.batch, expected);
            assert_eq!(focused.focus, RESOURCE_GAP);
        }
    }
}

/// A read may still run in the pool that "a" and "b" share. Both wait, and "c" on another server keeps its pace.
#[test]
fn a_held_resource_starts_nothing_and_makes_no_other_wait() {
    let mut fleet = inventory();
    fleet.targets[2].schedules[0].collection =
        ScheduledCollection::DeadlockHistory { window_seconds: 3600, overlap_seconds: 0 };
    let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
    assert_eq!(scheduler.resource_of("b"), Some("shared"));
    scheduler.hold(["shared".to_owned()].into());
    let mut now = Duration::ZERO;
    for _ in 0..5 {
        assert_eq!(scheduled(scheduler.take(now).unwrap().expect("the other server is due")).connection, "c");
        now += seconds(1);
        scheduler.finish(now, Outcome::Complete).unwrap();
        assert!(scheduler.take(now).unwrap().is_none());
        now += scheduler.wait(now);
    }
    // Both held databases are overdue by minutes now. They still start one after the other.
    scheduler.hold(BTreeSet::new());
    let first = scheduled(scheduler.take(now).unwrap().unwrap());
    assert_eq!(first.resource, "shared");
    now += seconds(1);
    scheduler.finish(now, Outcome::Complete).unwrap();
    let next = scheduler.take(now).unwrap().map(scheduled);
    assert!(next.is_none_or(|job| job.resource != "shared"), "the pool keeps its rest between two reads");
}

/// "a" is no longer the database that its progress belongs to. "b" is in the same pool and goes on.
#[test]
fn a_held_target_waits_alone_and_its_overdue_poll_hurries_nobody() {
    let mut scheduler = Scheduler::new(&inventory(), "one").unwrap();
    assert_eq!(scheduler.keys_of("a").len(), 1);
    scheduler.hold_targets(["a".to_owned()].into());
    let (mut now, mut turns) = (Duration::ZERO, vec![]);
    while turns.len() < 8 {
        match scheduler.take(now).unwrap().map(scheduled) {
            Some(job) => {
                turns.push(job.target);
                now += seconds(1);
                scheduler.finish(now, Outcome::Complete).unwrap();
            }
            None => now += scheduler.wait(now),
        }
    }
    assert!(!turns.iter().any(|target| target == "a"), "{turns:?}");
    assert_eq!(turns.iter().filter(|target| *target == "b").count(), 4, "{turns:?}");
    assert!(!scheduler.is_all_held());
    assert!(scheduler.until_next_poll(now) > Duration::ZERO, "the poll of a held target is not the next one");
    scheduler.hold_targets(["a", "b", "c"].map(str::to_owned).into());
    assert!(scheduler.is_all_held());
    assert!(scheduler.take(now + seconds(3600)).unwrap().is_none());
    scheduler.hold_targets(BTreeSet::new());
    assert_eq!(scheduled(scheduler.take(now + seconds(3600)).unwrap().unwrap()).target, "a", "it waited longest");
}

#[test]
fn incident_polls_keep_their_turns_while_short_background_steps_share_the_pool() {
    let mut fleet = inventory();
    fleet.targets.truncate(2);
    for target in &mut fleet.targets {
        let activity = &mut target.schedules[0];
        activity.budget.statement_timeout_ms = 1_000;
        activity.budget.total_timeout_ms = 15_000;
        activity.budget.max_queries = 12;
        let mut history = activity.clone();
        history.id = "deadlocks".into();
        history.collection = ScheduledCollection::DeadlockHistory { window_seconds: 3600, overlap_seconds: 0 };
        target.schedules.push(history);
        target.schedules.push(FleetSchedule {
            id: "catalog".into(),
            every_seconds: 300,
            jitter_seconds: 0,
            collection: ScheduledCollection::Snapshot { dataset: SnapshotDataset::Tables },
            budget: CollectionBudget { total_timeout_ms: 15_000, ..Default::default() },
        });
    }
    let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
    let mut background = Vec::new();
    let mut polls = BTreeMap::<_, Vec<_>>::new();
    for second in 0..600 {
        let now = seconds(second);
        let Some(work) = scheduler.take(now).unwrap() else { continue };
        let job = scheduled(work);
        if job.schedule.id == "catalog" {
            background.push(second);
        } else {
            polls.entry((job.target, job.schedule.id)).or_default().push(second);
        }
        scheduler.finish(now + seconds(1), Outcome::Complete).unwrap();
    }
    assert_eq!(polls.len(), 4);
    for times in polls.values() {
        assert!(times.len() >= 9, "{times:?}");
        assert!(times.windows(2).all(|pair| (61..=67).contains(&(pair[1] - pair[0]))), "{times:?}");
    }
    assert_eq!(background.len(), 4);
    assert!(background.windows(2).all(|pair| pair[1] - pair[0] >= 3));
}

#[test]
fn pressure_and_uncertain_failures_block_incident_polls_on_the_whole_resource() {
    for outcome in [Outcome::Pressure, Outcome::Failed] {
        let mut fleet = inventory();
        fleet.targets.truncate(2);
        let poll = &mut fleet.targets[1].schedules[0];
        poll.budget.statement_timeout_ms = 1_000;
        poll.budget.total_timeout_ms = 15_000;
        poll.budget.max_queries = 7;
        let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
        assert!(scheduler.take(seconds(0)).unwrap().is_some());
        scheduler.finish(seconds(1), outcome).unwrap();
        assert_eq!(scheduler.wait(seconds(1)), RESOURCE_GAP);
        assert!(scheduler.take(seconds(60)).unwrap().is_none());
        assert!(scheduler.take(seconds(61)).unwrap().is_some());
    }
}

#[test]
fn shared_resource_cooldown_leaves_independent_targets_runnable_and_preserves_fairness() {
    let mut scheduler = Scheduler::new(&inventory(), "one").unwrap();
    assert_eq!(scheduler.take(seconds(0)).unwrap().map(scheduled).unwrap().connection, "a");
    assert!(scheduler.take(seconds(0)).is_err());
    scheduler.finish(seconds(10), Outcome::More).unwrap();
    assert_eq!(scheduler.take(seconds(10)).unwrap().map(scheduled).unwrap().connection, "c");
    scheduler.finish(seconds(10), Outcome::Complete).unwrap();
    assert!(scheduler.take(seconds(69)).unwrap().is_none());
    assert_eq!(scheduler.take(seconds(70)).unwrap().map(scheduled).unwrap().connection, "b");
    scheduler.finish(seconds(70), Outcome::Pressure).unwrap();
    assert_eq!(scheduler.take(seconds(70)).unwrap().map(scheduled).unwrap().connection, "c");
    scheduler.finish(seconds(70), Outcome::Complete).unwrap();
    assert_eq!(scheduler.take(seconds(130)).unwrap().map(scheduled).unwrap().connection, "a");
}
#[test]
fn missing_ticks_never_create_a_catchup_burst_or_shorter_minimum_cadence() {
    let mut value = inventory();
    value.targets.truncate(1);
    value.targets[0].schedules[0].every_seconds = 3_600;
    value.targets[0].schedules[0].jitter_seconds = 300;
    let mut scheduler = Scheduler::new(&value, "one").unwrap();
    scheduler.take(seconds(86_400)).unwrap().map(scheduled).unwrap();
    scheduler.finish(seconds(86_410), Outcome::Complete).unwrap();
    assert!(scheduler.take(seconds(90_009)).unwrap().is_none());
    assert_eq!(failure_delay(3_600, 99), seconds(3_600));
    assert_eq!(failure_delay(60, 99), seconds(900));
    assert!(scheduler.finish(seconds(90_010), Outcome::Failed).is_err());
}

#[test]
fn pending_native_work_retries_at_its_cadence_without_growing_failure_backoff() {
    let mut inventory = inventory();
    inventory.targets.truncate(1);
    inventory.targets[0].schedules[0].every_seconds = 180;
    let mut scheduler = Scheduler::new(&inventory, "one").unwrap();
    for attempt in 0..8 {
        let started = seconds(attempt * 190);
        assert!(scheduler.take(started).unwrap().is_some());
        scheduler.finish(started + seconds(10), Outcome::More).unwrap();
        assert!(scheduler.take(started + seconds(189)).unwrap().is_none());
    }
}
#[test]
fn a_full_queue_costs_a_job_neither_its_turn_nor_its_source_a_rest() {
    let mut inventory = inventory();
    inventory.targets.truncate(2);
    let mut scheduler = Scheduler::new(&inventory, "one").unwrap();
    for at in 0..8 {
        assert!(scheduler.take(seconds(at)).unwrap().is_some());
        scheduler.finish(seconds(at), Outcome::NoRoom).unwrap();
        assert_eq!(scheduler.wait(seconds(at)), Duration::ZERO);
    }
    assert!(scheduler.take(seconds(8)).unwrap().is_some());
    scheduler.finish(seconds(8), Outcome::Complete).unwrap();
    assert!(scheduler.take(seconds(9)).unwrap().is_none(), "a read that ran still rests its shared source");
}
#[test]
fn work_that_was_put_off_says_when_it_may_start_again() {
    let mut scheduler = Scheduler::new(&inventory(), "one").unwrap();
    let mut now = Duration::ZERO;
    for _ in 0..4 {
        now += scheduler.wait(now);
        scheduler.take(now).unwrap().unwrap();
        now += Duration::from_millis(1_500);
        scheduler.finish(now, Outcome::Pressure).unwrap();
        let rest = scheduler.rest(now).unwrap();
        assert!(rest >= MIN_RESOURCE_GAP_SECONDS);
        // The same work can't start a second earlier, and the answer is rounded up.
        let key = scheduler.completed.clone().unwrap();
        let WorkKey::Scheduled { key } = key else { panic!("periodic work") };
        let ready = scheduler.periodic_ready_at(&scheduler.jobs[scheduler.static_index(&key).unwrap()]);
        assert!(ready > now + seconds(u64::from(rest) - 1) && ready <= now + seconds(u64::from(rest)));
    }
}

#[test]
fn an_expired_history_is_read_again_soon_and_never_counts_as_a_failure() {
    let mut inventory = inventory();
    inventory.targets.truncate(1);
    let schedule = &mut inventory.targets[0].schedules[0];
    schedule.every_seconds = 300;
    schedule.collection = ScheduledCollection::ResourceHistory { window_seconds: 300, overlap_seconds: 30 };
    for (resume, wait) in [(true, 60), (false, 300)] {
        let mut scheduler = Scheduler::new(&inventory, "one").unwrap();
        // Two failures double the wait. The expiry ends the streak.
        for time in [0, 300] {
            assert!(scheduler.take(seconds(time)).unwrap().is_some());
            scheduler.finish(seconds(time), Outcome::Failed).unwrap();
        }
        assert!(scheduler.take(seconds(900)).unwrap().is_some());
        scheduler.finish(seconds(900), Outcome::Expired { resume }).unwrap();
        assert_eq!(scheduler.jobs[0].failures, 0);
        assert!(scheduler.take(seconds(900 + wait - 1)).unwrap().is_none());
        assert!(scheduler.take(seconds(900 + wait)).unwrap().is_some());
    }
}

/// Two databases of one pool, and each has an activity poll.
fn two_polls() -> FleetInventory {
    let mut value = inventory();
    value.targets.truncate(2);
    for target in &mut value.targets {
        let budget = &mut target.schedules[0].budget;
        (budget.statement_timeout_ms, budget.total_timeout_ms, budget.max_queries) = (1_000, 15_000, 12);
    }
    value
}

/// The server refuses even the activity polls, first those of one database and then those of the other.
#[test]
fn a_full_pool_is_asked_once_a_minute_and_its_other_reads_rest_longer_each_time() {
    let value = two_polls();
    let mut scheduler = Scheduler::new(&value, "one").unwrap();
    for (time, rest) in [(0, 60), (60, 120), (120, 240), (180, 480), (240, 900), (300, 900)] {
        assert!(time == 0 || scheduler.take(seconds(time - 1)).unwrap().is_none(), "{time}");
        scheduler.take(seconds(time)).unwrap().map(scheduled).unwrap();
        scheduler.finish(seconds(time), Outcome::Pressure).unwrap();
        for target in ["a", "b"] {
            assert_eq!(scheduler.resources["shared"].pressure.rests_until(background(target)), seconds(time + rest));
        }
    }
}

fn whole_pool() -> CollectionSubject {
    CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: culprit_model::EngineId::from_static("mssql"),
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new("fixture-server"),
            native: NativeIdentity::new("fixture-pool"),
        },
    }
}

/// A timeout doesn't show that a full pool has room again. A read whose end is unknown holds its pool anyway.
#[test]
fn a_timeout_does_not_shorten_the_rest_of_a_full_pool() {
    for source_work in [Some(SourceWorkState::Quiescent), None] {
        let value = two_polls();
        let mut scheduler = Scheduler::new(&value, "one").unwrap();
        for time in [0, 60, 120] {
            scheduler.take(seconds(time)).unwrap().map(scheduled).unwrap();
            scheduler.finish(seconds(time), Outcome::Pressure).unwrap();
        }
        scheduler.take(seconds(180)).unwrap().map(scheduled).unwrap();
        scheduler.finish(seconds(180), Outcome::after_stop(CollectionStop::TimedOut, None, source_work)).unwrap();
        assert_eq!(
            scheduler.resources["shared"].pressure.rests_until(background("a")),
            seconds(360),
            "{source_work:?}"
        );
        assert!(scheduler.take(seconds(239)).unwrap().is_none(), "{source_work:?}");
        assert!(scheduler.take(seconds(240)).unwrap().is_some(), "{source_work:?}");
    }
}

/// A pool with two databases next to one database outside any pool. Each of them refuses everything for 45 minutes.
#[test]
fn whatever_is_full_waits_alone_and_is_asked_once_a_minute_until_a_read_succeeds() {
    for (full, databases) in [("shared", 2), ("separate", 1)] {
        let mut fleet = inventory();
        for target in &mut fleet.targets {
            let budget = &mut target.schedules[0].budget;
            (budget.statement_timeout_ms, budget.total_timeout_ms, budget.max_queries) = (1_000, 15_000, 12);
        }
        let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
        let mut attempts = Vec::new();
        let mut polls = BTreeMap::<_, Vec<_>>::new();
        for second in 0..3_600 {
            let Some(work) = scheduler.take(seconds(second)).unwrap() else { continue };
            let job = scheduled(work);
            let outcome = if job.resource == full && second < 2_700 {
                attempts.push(second);
                Outcome::Pressure
            } else {
                polls.entry((job.resource, job.target)).or_default().push(second);
                Outcome::Complete
            };
            scheduler.finish(seconds(second), outcome).unwrap();
        }
        // At the start every read is due, and this loop starts one a second.
        assert!(attempts[0] <= 1);
        assert_eq!(attempts, (0..45).map(|minute| attempts[0] + minute * 60).collect::<Vec<_>>());
        assert_eq!(polls.len(), 3);
        for ((resource, target), times) in polls {
            // Once one read has succeeded, the next one follows after the usual two seconds.
            assert!(
                resource != full || times[0] <= attempts[0] + 2_700 + 2 * (databases - 1),
                "{full}: {target} {times:?}"
            );
            assert!(times.windows(2).all(|pair| pair[1] - pair[0] <= 75), "{full}: {target} {times:?}");
        }
    }
}

#[test]
fn database_and_pool_jobs_share_route_admission_but_have_independent_turns_and_checkpoints() {
    let mut inventory = inventory();
    inventory.targets.truncate(1);
    let mut pool = inventory.targets[0].clone();
    pool.id = "pool-owner".into();
    pool.subject = whole_pool();
    pool.schedules[0].collection = ScheduledCollection::ResourceHistory { window_seconds: 300, overlap_seconds: 30 };
    inventory.targets.push(pool);
    let mut scheduler = Scheduler::new(&inventory, "one").unwrap();
    let database = scheduler.take(seconds(0)).unwrap().map(scheduled).unwrap();
    assert_eq!(database.target, "a");
    assert_eq!(database.subject, CollectionSubject::Database);
    scheduler.finish(seconds(10), Outcome::Complete).unwrap();
    assert!(scheduler.take(seconds(69)).unwrap().is_none());
    let pool = scheduler.take(seconds(70)).unwrap().map(scheduled).unwrap();
    assert_eq!(database.connection, pool.connection);
    assert_eq!(database.schedule.id, pool.schedule.id);
    assert_eq!(database.resource, pool.resource);
    assert_eq!(pool.target, "pool-owner");
    assert!(matches!(pool.subject, CollectionSubject::Shared { .. }));
    assert_ne!(database.key, pool.key);
    assert_ne!(database.family, pool.family);
    scheduler.finish(seconds(70), Outcome::Pressure).unwrap();
    assert!(scheduler.take(seconds(129)).unwrap().is_none());
    assert_eq!(scheduler.take(seconds(130)).unwrap().map(scheduled).unwrap().target, "a");
}

#[test]
fn recent_history_and_backfill_keep_independent_turns_and_durable_job_keys() {
    let mut inventory = inventory();
    inventory.targets.truncate(1);
    inventory.targets[0].schedules[0].collection =
        ScheduledCollection::QueryHistory { lookback_seconds: 86_400, reconcile_seconds: 3_600 };
    let mut scheduler = Scheduler::new(&inventory, "one").unwrap();
    let recent = scheduler.take(seconds(0)).unwrap().map(scheduled).unwrap();
    assert!(recent.lane == HistoryLane::Current);
    scheduler.finish(seconds(0), Outcome::More).unwrap();
    let backfill = scheduler.take(seconds(60)).unwrap().map(scheduled).unwrap();
    assert!(backfill.lane == HistoryLane::Backfill);
    assert_ne!(recent.key, backfill.key);
    scheduler.finish(seconds(60), Outcome::More).unwrap();
    assert!(scheduler.take(seconds(120)).unwrap().map(scheduled).unwrap().lane == HistoryLane::Current);
}

#[test]
fn splitting_history_into_lanes_cannot_accelerate_its_configured_native_cadence() {
    let mut inventory = inventory();
    inventory.targets.truncate(1);
    inventory.targets[0].schedules[0].every_seconds = 600;
    inventory.targets[0].schedules[0].collection =
        ScheduledCollection::QueryHistory { lookback_seconds: 86_400, reconcile_seconds: 3_600 };
    let mut scheduler = Scheduler::new(&inventory, "one").unwrap();
    scheduler.take(seconds(0)).unwrap().map(scheduled).unwrap();
    scheduler.finish(seconds(10), Outcome::More).unwrap();
    assert!(scheduler.take(seconds(609)).unwrap().is_none());
    assert!(scheduler.take(seconds(610)).unwrap().map(scheduled).unwrap().lane == HistoryLane::Backfill);
}

#[test]
fn frequent_observations_do_not_wait_behind_an_entire_catalog_sweep_and_never_accelerate_resource_admission() {
    let mut value = inventory();
    value.targets.truncate(1);
    let catalog_count = 24;
    for index in 0..catalog_count {
        value.targets.push(FleetTarget {
            id: format!("catalog-database-{index}"),
            subject: culprit_protocol::CollectionSubject::Database,
            connection: format!("catalog-database-{index}"),
            shard: "one".into(),
            admission_group: "shared".into(),
            schedules: vec![FleetSchedule {
                id: format!("catalog-{index}"),
                every_seconds: 3600,
                jitter_seconds: 0,
                collection: ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings },
                budget: CollectionBudget::default(),
            }],
        });
    }
    let mut scheduler = Scheduler::new(&value, "one").unwrap();
    let mut activity_times = vec![];
    let mut catalogs = std::collections::BTreeSet::new();
    for minute in 0..120 {
        let now = seconds(minute * 60);
        let job = scheduler.take(now).unwrap().map(scheduled).unwrap();
        if job.schedule.collection.collection() == TelemetryCollection::Activity {
            activity_times.push(minute * 60);
        } else {
            catalogs.insert(job.schedule.id);
        }
        scheduler.finish(now, Outcome::Complete).unwrap();
        assert!(scheduler.take(now + seconds(59)).unwrap().is_none());
    }
    assert!(activity_times.len() >= 50);
    assert!(activity_times.windows(2).all(|pair| pair[1] - pair[0] <= 180), "{activity_times:?}");
    assert_eq!(catalogs.len(), catalog_count, "infrequent sources must still receive service");
}

#[test]
fn a_read_without_room_lets_polls_pass_and_starts_as_soon_as_it_fits() {
    let mut fleet = inventory();
    fleet.targets[2].schedules[0].collection = ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings };
    let is_poll = |schedule: &FleetSchedule| schedule.collection.collection() == TelemetryCollection::Activity;
    let only_polls = |due: Due<'_, Native>| matches!(due, Due::Scheduled(schedule) if is_poll(schedule));
    let five_minutes = |room_for_all: bool| {
        let (mut scheduler, mut polls, mut others) = (Scheduler::new(&fleet, "one").unwrap(), 0, 0);
        for now in (0..=300).step_by(10).map(seconds) {
            while let Some(work) = scheduler.take_fitting(now, |_| true, |due| room_for_all || only_polls(due)).unwrap()
            {
                if is_poll(&scheduled(work).schedule) {
                    polls += 1
                } else {
                    others += 1
                }
                scheduler.finish(now, Outcome::Complete).unwrap();
            }
        }
        (scheduler, polls, others)
    };
    let (_, polls, others) = five_minutes(true);
    assert!(polls > 1 && others > 1);
    let (mut full, polls_when_full, others_when_full) = five_minutes(false);
    assert_eq!((polls_when_full, others_when_full), (polls, 0));
    let now = seconds(300);
    assert!(full.wait_fitting(now, |_| true, only_polls) > Duration::ZERO, "a full queue must not spin");
    assert_eq!(full.wait_allowed(now, |_| true), Duration::ZERO);
    assert_eq!(scheduled(full.take(now).unwrap().unwrap()).target, "c");
}
