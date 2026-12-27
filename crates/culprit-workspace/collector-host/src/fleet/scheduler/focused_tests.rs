use super::pressure::AskedRead;
use super::tests::{FleetInventory, FleetSchedule, Scheduler, SnapshotDataset, Work, background, inventory, seconds};
use super::*;
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::{CaptureRevision, LimitedResource, MeasuredLoad, MeasurementScope};

fn wall(seconds: i64) -> DateTime<Utc> {
    "2026-11-14T12:00:00Z".parse::<DateTime<Utc>>().unwrap() + TimeDelta::seconds(seconds)
}
/// A request that a poll saw at `seen` while it waited for another one.
fn seen_waiting(seen: i64) -> LiveRequest {
    LiveRequest { first_seen_at: wall(seen), runs_since: None, statement: None, before_polls: false }
}
fn single_target(period: u32) -> FleetInventory {
    let mut inventory = inventory();
    inventory.targets.truncate(1);
    inventory.targets[0].schedules[0].every_seconds = period;
    inventory
}
/// Of one database, once a minute.
fn activity_poll() -> FleetInventory {
    let mut inventory = single_target(60);
    let budget = &mut inventory.targets[0].schedules[0].budget;
    (budget.statement_timeout_ms, budget.total_timeout_ms, budget.max_queries) = (1_000, 15_000, 12);
    inventory
}
fn initialize(inventory: &FleetInventory) -> (Scheduler, ScheduleState) {
    let mut scheduler = Scheduler::new(inventory, "one").unwrap();
    let state = scheduler.initial_state(Duration::ZERO, wall(0)).unwrap();
    scheduler.persisted(state.clock.clone()).unwrap();
    (scheduler, state)
}
// In-memory transport exercises the actual checkpoint transitions; journal tests cover their atomic SQLite application.
fn persist(scheduler: &mut Scheduler, state: &mut ScheduleState, update: ScheduleUpdate) {
    if let Some((key, value)) = update.job {
        state.jobs.insert(key, value);
    }
    state.resources.insert(update.resource.0, update.resource.1);
    if let Some((key, value)) = update.family {
        state.families.insert(key, value);
    }
    match update.focused {
        Some(FocusMutation::Insert { key, state: value } | FocusMutation::Update { key, state: value }) => {
            state.focused.insert(key, value);
        }
        Some(FocusMutation::Remove { key }) => {
            state.focused.remove(&key);
        }
        None => {}
    }
    match update.focused_family {
        Some(FocusFamilyMutation::Upsert { key, state: value }) => {
            state.focused_families.insert(key, value);
        }
        Some(FocusFamilyMutation::Remove { key }) => {
            state.focused_families.remove(&key);
        }
        None => {}
    }
    scheduler.persisted(update.clock.clone()).unwrap();
    state.clock = update.clock;
}
fn reserve(scheduler: &mut Scheduler, state: &mut ScheduleState, at: u64) -> Work {
    let work = scheduler.take(seconds(at)).unwrap().unwrap();
    let update = scheduler.admission_checkpoint(seconds(at), wall(at as i64)).unwrap();
    persist(scheduler, state, update);
    work
}
fn finish(scheduler: &mut Scheduler, state: &mut ScheduleState, at: u64, outcome: Outcome) {
    finish_with_cost(scheduler, state, at, outcome, ReadCost::default());
}
fn finish_with_cost(scheduler: &mut Scheduler, state: &mut ScheduleState, at: u64, outcome: Outcome, cost: ReadCost) {
    scheduler.settle(seconds(at), outcome, cost, &LoadCheck::default()).unwrap();
    save(scheduler, state, at);
}
/// The source looks at its load before such a read.
fn settle(scheduler: &mut Scheduler, state: &mut ScheduleState, at: u64, outcome: Outcome, load: &LoadCheck) {
    scheduler.settle(seconds(at), outcome, ReadCost::default(), load).unwrap();
    save(scheduler, state, at);
}
fn save(scheduler: &mut Scheduler, state: &mut ScheduleState, at: u64) {
    let update = scheduler.completion_checkpoint(seconds(at), wall(at as i64)).unwrap();
    persist(scheduler, state, update);
}
/// The processor of these was measured, and it has room.
fn with_room(scopes: &[MeasurementScope]) -> LoadCheck {
    let low = |scope: &MeasurementScope| MeasuredLoad { scope: *scope, resource: LimitedResource::Cpu };
    LoadCheck { passed: scopes.iter().map(low).collect(), ..LoadCheck::default() }
}
/// The processor of this one was too busy.
fn busy(scope: MeasurementScope) -> LoadCheck {
    LoadCheck { refused_by: Some(RefusedBy { scope, resource: Some(LimitedResource::Cpu) }), ..LoadCheck::default() }
}
/// How often each load of this pool was too high.
fn refusals(state: &ScheduleState, pool: &str) -> Vec<u32> {
    state.resources[pool].rests.iter().map(|rest| rest.refusals).collect()
}
fn baseline(scheduler: &mut Scheduler, state: &mut ScheduleState, at: u64) {
    assert!(matches!(reserve(scheduler, state, at), Work::Scheduled(_)));
    finish(scheduler, state, at, Outcome::Complete);
}

#[test]
fn restored_backoff_reports_only_the_remaining_retry_before_the_first_live_attempt() {
    let inventory = single_target(60);
    let (mut scheduler, mut state) = initialize(&inventory);
    for at in [0, 60, 180] {
        reserve(&mut scheduler, &mut state, at);
        finish(&mut scheduler, &mut state, at, Outcome::ReadUnavailable);
    }
    let mut resumed = Scheduler::new(&inventory, "one").unwrap();
    resumed.restore(state, Duration::ZERO, wall(210)).unwrap();
    let mut retries = Vec::new();
    resumed
        .visit_restored_retries(seconds(10), |retry| {
            assert_eq!((retry.target, retry.connection, retry.schedule), ("a", "a", "live"));
            retries.push(retry.remaining);
            Ok(())
        })
        .unwrap();
    assert_eq!(retries, vec![seconds(200)]);
    assert!(resumed.take(seconds(209)).unwrap().is_none());
    resumed.visit_restored_retries(seconds(210), |_| panic!("already due")).unwrap();
    assert!(resumed.take(seconds(210)).unwrap().is_some());
}

#[test]
fn a_shared_history_delay_is_reported_once_and_a_healthy_schedule_is_not_a_retry() {
    let mut inventory = single_target(60);
    inventory.targets[0].schedules[0].collection =
        ScheduledCollection::QueryHistory { lookback_seconds: 86_400, reconcile_seconds: 3_600 };
    let (mut scheduler, mut state) = initialize(&inventory);
    for at in [0, 60] {
        reserve(&mut scheduler, &mut state, at);
        finish(&mut scheduler, &mut state, at, Outcome::Failed);
    }
    let mut resumed = Scheduler::new(&inventory, "one").unwrap();
    resumed.restore(state, Duration::ZERO, wall(60)).unwrap();
    let mut delays = Vec::new();
    resumed
        .visit_restored_retries(Duration::ZERO, |retry| {
            delays.push(retry.remaining);
            Ok(())
        })
        .unwrap();
    assert_eq!(delays, vec![seconds(60)]);

    let (mut healthy, mut state) = initialize(&inventory);
    baseline(&mut healthy, &mut state, 0);
    let mut resumed = Scheduler::new(&inventory, "one").unwrap();
    resumed.restore(state, Duration::ZERO, wall(0)).unwrap();
    resumed.visit_restored_retries(Duration::ZERO, |_| panic!("no failures")).unwrap();
}

#[test]
fn a_missed_start_preserves_the_failed_jobs_retry_without_charging_the_pools_next_poll() {
    let mut fleet = inventory();
    fleet.targets.truncate(2);
    let (mut scheduler, mut state) = initialize(&fleet);
    let first = reserve(&mut scheduler, &mut state, 0);
    let Work::Scheduled(first) = first else { panic!("expected scheduled poll") };
    let charged = ReadCost { statements: 1, ..Default::default() };
    assert!(scheduler.settle(seconds(2), Outcome::NotStarted, charged, &LoadCheck::default()).is_err());
    finish(&mut scheduler, &mut state, 2, Outcome::NotStarted);
    let mut resumed = Scheduler::new(&fleet, "one").unwrap();
    resumed.restore(state, Duration::ZERO, wall(2)).unwrap();
    let retry = resumed.jobs.iter().find(|job| job.job.key == first.key).unwrap();
    assert_eq!((retry.failures, retry.due), (1, seconds(60)));
    let Work::Scheduled(peer) = resumed.take(Duration::ZERO).unwrap().unwrap() else { panic!("expected second poll") };
    assert_eq!(peer.resource, first.resource);
    assert_ne!(peer.target, first.target);
}

#[test]
fn a_missed_focused_start_preserves_pressure_history_and_only_delays_its_own_family() {
    let fleet = single_target(3600);
    let (mut scheduler, mut state) = initialize(&fleet);
    baseline(&mut scheduler, &mut state, 0);
    scheduler.resources.get_mut("shared").unwrap().learn(
        OutcomeKind::Pressure,
        &LoadCheck::default(),
        background("a"),
        Duration::ZERO,
    );
    let first = job(&fleet, "first", "page-target");
    enqueue(&mut scheduler, &mut state, first.clone(), 0);
    reserve(&mut scheduler, &mut state, 60);
    let stopped = |source_work| Outcome::FocusedRetry { reason: FocusRetry::NotStarted, attempt: None, source_work };
    for state in [SourceWorkState::Active, SourceWorkState::Quiescent, SourceWorkState::Unconfirmed] {
        assert!(scheduler.finish(seconds(62), stopped(state)).is_err());
    }
    finish(&mut scheduler, &mut state, 62, stopped(SourceWorkState::NotStarted));
    assert_eq!(refusals(&state, &first.resource), [1]);
    assert_eq!(state.focused[&first.key].failures, 1);
    assert_eq!(scheduler.wait(seconds(62)), seconds(u64::from(first.cooldown_seconds)));
    let second = job(&fleet, "second", "another-target");
    enqueue(&mut scheduler, &mut state, second.clone(), 62);
    let Work::Focused(next) = reserve(&mut scheduler, &mut state, 62) else { panic!("expected second investigation") };
    assert_eq!(next.key, second.key);
}

#[test]
fn a_due_history_retry_competes_with_continuations_only_after_serving_its_full_backoff() {
    let mut fleet = inventory();
    fleet.targets.truncate(2);
    for target in &mut fleet.targets {
        target.schedules = vec![tests::pools::history()];
    }
    for (outcome, first_peer) in [(Outcome::NotStarted, 0), (Outcome::Failed, 60)] {
        let (mut scheduler, mut state) = initialize(&fleet);
        let first = reserve(&mut scheduler, &mut state, 0).key();
        finish(&mut scheduler, &mut state, 0, outcome);
        assert_eq!(scheduler.wait(Duration::ZERO), seconds(first_peer));
        for at in (first_peer..120).step_by(30) {
            assert_ne!(reserve(&mut scheduler, &mut state, at).key(), first);
            finish(&mut scheduler, &mut state, at, Outcome::ContinueBatch(NextBatch::Rest));
        }
        let mut resumed = Scheduler::new(&fleet, "one").unwrap();
        resumed.restore(state, Duration::ZERO, wall(90)).unwrap();
        assert_eq!(resumed.wait(Duration::ZERO), seconds(30));
        assert!(resumed.take(seconds(29)).unwrap().is_none());
        assert_eq!(resumed.take(seconds(30)).unwrap().unwrap().key(), first);
    }
}

#[test]
fn restored_schedules_get_a_first_turn_even_when_a_plan_queue_keeps_refilling() {
    let mut fleet = single_target(300);
    let operational = &mut fleet.targets[0].schedules[0];
    operational.budget.total_timeout_ms = 15_000;
    operational.collection = ScheduledCollection::Snapshot { dataset: SnapshotDataset::Operational };
    fleet.targets[0].schedules.push(tests::pools::history());
    let (mut scheduler, mut state) = initialize(&fleet);
    let history = reserve(&mut scheduler, &mut state, 0).key();
    finish(&mut scheduler, &mut state, 0, Outcome::ContinueBatch(NextBatch::Rest));
    let baseline = reserve(&mut scheduler, &mut state, 2).key();
    assert_ne!(baseline, history);
    finish(&mut scheduler, &mut state, 2, Outcome::Complete);
    let mut resumed = Scheduler::new(&fleet, "one").unwrap();
    resumed.restore(state.clone(), seconds(2), wall(2)).unwrap();
    for at in (30..600).step_by(30) {
        let next = reserve(&mut resumed, &mut state, at).key();
        if next == baseline {
            assert!(at >= 302, "a cold start cannot shorten the interval");
            finish(&mut resumed, &mut state, at, Outcome::Complete);
            return;
        }
        assert_eq!(next, history);
        finish(&mut resumed, &mut state, at, Outcome::ContinueBatch(NextBatch::Rest));
    }
    panic!("a full plan queue hid an operational check for two periods");
}

#[test]
fn resuming_restores_the_cadence_only_for_a_committed_single_lane_batch() {
    let mut fleet = single_target(120);
    fleet.targets[0].schedules[0].collection =
        ScheduledCollection::QueryHistory { lookback_seconds: 7_200, reconcile_seconds: 7_200 };
    fleet.targets[0].schedules[0].budget.total_timeout_ms = 15_000;
    let (mut scheduler, mut state) = initialize(&fleet);
    let mut invalid = state.clone();
    invalid.jobs.values_mut().next().unwrap().continuation = Some(NextBatch::Rest);
    assert!(Scheduler::new(&fleet, "one").unwrap().restore(invalid, Duration::ZERO, wall(0)).is_err());
    reserve(&mut scheduler, &mut state, 0);
    finish(&mut scheduler, &mut state, 2, Outcome::ContinueBatch(NextBatch::Rest));
    let mut resumed = Scheduler::new(&fleet, "one").unwrap();
    resumed.restore(state.clone(), Duration::ZERO, wall(2)).unwrap();
    assert_eq!(resumed.jobs[0].continuation, Some(NextBatch::Rest));
    assert_eq!(resumed.wait(Duration::ZERO), seconds(30));
    reserve(&mut scheduler, &mut state, 32);
    // An interrupted batch is still the next one.
    let interrupted = state.jobs.values().next().unwrap();
    assert_eq!((interrupted.continuation, interrupted.failures), (Some(NextBatch::Rest), 1));
    Scheduler::new(&fleet, "one").unwrap().restore(state.clone(), Duration::ZERO, wall(32)).unwrap();
    finish(&mut scheduler, &mut state, 35, Outcome::Complete);
    assert!(state.jobs.values().next().unwrap().continuation.is_none());
    assert_eq!(scheduler.wait(seconds(35)), seconds(120));
}
fn job(inventory: &FleetInventory, seed: &str, recipe: &str) -> FocusedJob {
    let target = &inventory.targets[0];
    let value = FocusedJob {
        key: digest(format!("intent:{seed}").as_bytes()),
        episode_id: digest(format!("episode:{seed}").as_bytes()),
        episode_stage_key: digest(format!("stage:{seed}").as_bytes()),
        recipe_id: recipe.into(),
        recipe_version: 1,
        target: target.id.clone(),
        connection: target.connection.clone(),
        subject: target.subject.clone(),
        resource: target.admission_group.clone(),
        family: focus_family_key(&target.id, recipe).unwrap(),
        budget: CollectionBudget {
            total_timeout_ms: 5_000,
            statement_timeout_ms: 1_000,
            ..CollectionBudget::default()
        },
        cooldown_seconds: 60,
        live: None,
        refused_before: false,
    };
    assert!(value.is_valid());
    value
}
fn enqueue(scheduler: &mut Scheduler, state: &mut ScheduleState, job: FocusedJob, at: u64) {
    let FocusEnrollment::Enqueued(update) = scheduler.enqueue_focus(job, seconds(at), wall(at as i64)).unwrap() else {
        panic!("expected a new focused job")
    };
    persist(scheduler, state, *update);
}
fn result(seed: &str) -> DiagnosticCaptureRef {
    let value = DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: seed.into(),
            revision: Some(CaptureRevision {
                outbox_id: "fixture-outbox".into(),
                owner_epoch: "1".into(),
                sequence: "2".into(),
            }),
        },
        manifest_sha256: digest(format!("manifest:{seed}").as_bytes()).into(),
        source_scope_id: digest(b"fixture-scope"),
    };
    assert!(value.is_valid());
    value
}

/// A follow-up reads the server too, so it waits with the group whose read may still run, and only with that one.
#[test]
fn a_held_resource_starts_no_follow_up_and_another_one_is_no_reason_to_wait() {
    let inventory = single_target(180);
    let (mut scheduler, mut state) = initialize(&inventory);
    baseline(&mut scheduler, &mut state, 0);
    enqueue(&mut scheduler, &mut state, job(&inventory, "one", "page-target"), 0);
    scheduler.hold(["shared".to_owned()].into());
    assert!(scheduler.take(seconds(60)).unwrap().is_none());
    scheduler.hold(["separate".to_owned()].into());
    assert!(matches!(scheduler.take(seconds(60)).unwrap(), Some(Work::Focused(_))));
}

#[test]
fn sixty_second_cadence_has_no_focus_slot_but_one_hundred_eighty_seconds_has_one() {
    for period in [60, 180] {
        let inventory = single_target(period);
        let (mut scheduler, mut state) = initialize(&inventory);
        baseline(&mut scheduler, &mut state, 0);
        let focus = job(&inventory, "one", "page-target");
        enqueue(&mut scheduler, &mut state, focus.clone(), 0);
        assert_eq!(scheduler.wait(Duration::ZERO), seconds(60));
        match reserve(&mut scheduler, &mut state, 60) {
            Work::Scheduled(_) => assert_eq!(period, 60),
            Work::Focused(actual) => {
                assert_eq!(period, 180);
                assert_eq!(actual, focus);
            }
        }
    }
}

#[test]
fn unavailable_focus_route_waits_for_a_periodic_turn_without_reserving_native_capacity_or_spinning() {
    let inventory = single_target(180);
    let (mut scheduler, mut state) = initialize(&inventory);
    baseline(&mut scheduler, &mut state, 0);
    let focus = job(&inventory, "no-current-native-route", "page-target");
    enqueue(&mut scheduler, &mut state, focus.clone(), 0);
    let sequence = scheduler.sequence;
    let resource = scheduler.resources["shared"].clone();
    assert!(scheduler.take_allowed(seconds(60), |_| false).unwrap().is_none());
    assert_eq!(scheduler.wait_allowed(seconds(60), |_| false), seconds(120));
    assert_eq!(scheduler.sequence, sequence);
    assert_eq!(state.focused[&focus.key].attempts, 0);
    let after = &scheduler.resources["shared"];
    assert_eq!(
        (after.due, after.attempts, after.pressure.refusals(), after.max_reservation),
        (resource.due, resource.attempts, resource.pressure.refusals(), resource.max_reservation)
    );
    assert_eq!(scheduler.wait_allowed(seconds(60), |_| true), Duration::ZERO);
    assert!(
        scheduler.take_allowed(seconds(109), |_| true).unwrap().is_none(),
        "a fresh route cannot skip the remaining fit check"
    );
    let Work::Scheduled(_) = scheduler.take_allowed(seconds(180), |_| false).unwrap().unwrap() else {
        panic!("the periodic source remains runnable without a focused route")
    };
    let update = scheduler.admission_checkpoint(seconds(180), wall(180)).unwrap();
    persist(&mut scheduler, &mut state, update);
    finish(&mut scheduler, &mut state, 180, Outcome::Complete);
    assert!(
        matches!(scheduler.take_allowed(seconds(240), |candidate| candidate.key == focus.key).unwrap(), Some(Work::Focused(actual)) if actual == focus)
    );
}

#[test]
fn fit_includes_start_native_timeout_shutdown_and_same_resource_gap_at_exact_boundary() {
    for period in [131, 132] {
        let inventory = single_target(period);
        let (mut scheduler, mut state) = initialize(&inventory);
        baseline(&mut scheduler, &mut state, 0);
        enqueue(&mut scheduler, &mut state, job(&inventory, "boundary", "page-target"), 0);
        if period == 132 {
            assert!(matches!(reserve(&mut scheduler, &mut state, 60), Work::Focused(_)));
        } else {
            assert!(scheduler.take(seconds(60)).unwrap().is_none());
            // Two minutes after it was due it doesn't look for an opening any more.
            assert_eq!(scheduler.wait(seconds(60)), seconds(60));
        }
    }
}

#[test]
fn every_periodic_collection_and_history_lane_has_precedence_over_a_focus() {
    let mut inventory = single_target(60);
    inventory.targets[0].schedules[0].collection =
        ScheduledCollection::QueryHistory { lookback_seconds: 3_600, reconcile_seconds: 600 };
    let (mut scheduler, mut state) = initialize(&inventory);
    enqueue(&mut scheduler, &mut state, job(&inventory, "history", "page-target"), 0);
    baseline(&mut scheduler, &mut state, 0);
    let Work::Scheduled(backfill) = reserve(&mut scheduler, &mut state, 60) else {
        panic!("backfill must remain protected")
    };
    assert!(backfill.lane == HistoryLane::Backfill);
}

#[test]
fn independent_resource_needs_global_serial_fit_but_not_another_resources_post_gap() {
    for other_period in [71, 80] {
        let mut inventory = single_target(180);
        let mut other = inventory.targets[0].clone();
        other.id = "independent".into();
        other.connection = "independent".into();
        other.admission_group = "other".into();
        other.schedules[0].every_seconds = other_period;
        inventory.targets.push(other);
        let (mut scheduler, mut state) = initialize(&inventory);
        baseline(&mut scheduler, &mut state, 0);
        baseline(&mut scheduler, &mut state, 0);
        enqueue(&mut scheduler, &mut state, job(&inventory, "serial", "page-target"), 0);
        if other_period == 80 {
            assert!(matches!(reserve(&mut scheduler, &mut state, 60), Work::Focused(_)));
        } else {
            assert!(scheduler.take(seconds(60)).unwrap().is_none());
        }
    }
}

#[test]
fn focused_jobs_share_static_resource_fairness_and_do_not_accelerate_each_other() {
    let inventory = single_target(3_600);
    let (mut scheduler, mut state) = initialize(&inventory);
    baseline(&mut scheduler, &mut state, 0);
    let first = job(&inventory, "first", "page-target");
    let second = job(&inventory, "second", "another-recipe");
    enqueue(&mut scheduler, &mut state, first.clone(), 0);
    enqueue(&mut scheduler, &mut state, second.clone(), 0);
    assert!(matches!(reserve(&mut scheduler, &mut state, 60), Work::Focused(actual) if actual == first));
    finish(
        &mut scheduler,
        &mut state,
        60,
        Outcome::FocusedRetry {
            reason: FocusRetry::More,
            attempt: Some(result("first-attempt").capture),
            source_work: SourceWorkState::Quiescent,
        },
    );
    assert!(scheduler.take(seconds(119)).unwrap().is_none());
    assert!(matches!(reserve(&mut scheduler, &mut state, 120), Work::Focused(actual) if actual == second));
    finish(&mut scheduler, &mut state, 120, Outcome::FocusedComplete { result: result("second-result") });
    assert!(matches!(reserve(&mut scheduler, &mut state, 180), Work::Focused(actual) if actual == first));
}

#[test]
fn focused_pressure_backoff_holds_the_whole_resource_and_survives_cancellation() {
    let inventory = single_target(3_600);
    let (mut scheduler, mut state) = initialize(&inventory);
    baseline(&mut scheduler, &mut state, 0);
    let first = job(&inventory, "pressure", "page-target");
    let second = job(&inventory, "waiting", "second-recipe");
    let queued = job(&inventory, "never-started", "third-recipe");
    enqueue(&mut scheduler, &mut state, first.clone(), 0);
    enqueue(&mut scheduler, &mut state, second.clone(), 0);
    enqueue(&mut scheduler, &mut state, queued.clone(), 0);
    for at in [60, 120] {
        assert!(matches!(reserve(&mut scheduler, &mut state, at), Work::Focused(_)));
        finish(
            &mut scheduler,
            &mut state,
            at,
            Outcome::FocusedRetry {
                reason: FocusRetry::Pressure,
                attempt: None,
                source_work: SourceWorkState::Unconfirmed,
            },
        );
    }
    assert!(scheduler.cancel_focused(&second.key, seconds(120), wall(120)).is_err());
    let update = scheduler.cancel_focused(&queued.key, seconds(120), wall(120)).unwrap();
    persist(&mut scheduler, &mut state, update);
    assert_eq!(refusals(&state, "shared"), [2]);
    assert!(scheduler.take(seconds(239)).unwrap().is_none());
    assert!(matches!(reserve(&mut scheduler, &mut state, 240), Work::Focused(_)));
}

#[test]
fn interrupted_focus_never_earns_downtime_or_erases_its_durable_native_reservation() {
    let inventory = single_target(86_400);
    let (mut scheduler, mut state) = initialize(&inventory);
    baseline(&mut scheduler, &mut state, 0);
    let focus = job(&inventory, "restart", "page-target");
    enqueue(&mut scheduler, &mut state, focus.clone(), 0);
    assert!(matches!(reserve(&mut scheduler, &mut state, 60), Work::Focused(_)));
    assert_eq!(state.clock.pending_job, Some(WorkKey::Focused { key: focus.key.clone() }));
    assert_eq!(state.focused[&focus.key].source_work, SourceWorkState::Active);
    for resumed_wall in [59, 3_600] {
        let mut resumed = Scheduler::new(&inventory, "one").unwrap();
        let mut saved = state.clone();
        resumed.restore(saved.clone(), Duration::ZERO, wall(resumed_wall)).unwrap();
        assert_eq!(resumed.focused_state(&focus.key).unwrap().source_work, SourceWorkState::Unconfirmed);
        assert!(resumed.take(Duration::ZERO).is_err(), "the interrupted marker must be rebased first");
        assert!(resumed.cancel_focused(&focus.key, Duration::ZERO, wall(resumed_wall)).is_err());
        let update = resumed.resumed_admission_checkpoint(Duration::ZERO, wall(resumed_wall)).unwrap().unwrap();
        persist(&mut resumed, &mut saved, update);
        assert_eq!(saved.focused[&focus.key].source_work, SourceWorkState::Unconfirmed);
        assert!(
            resumed.cancel_focused(&focus.key, Duration::ZERO, wall(resumed_wall)).is_err(),
            "rebasing never proves the admitted native work did not start"
        );
        assert!(resumed.take(seconds(71)).unwrap().is_none());
        assert!(matches!(reserve(&mut resumed, &mut saved, 72), Work::Focused(_)));
    }
}

#[test]
fn bounded_focus_shares_measured_rest_but_an_interrupted_source_keeps_its_full_reservation() {
    let mut inventory = single_target(600);
    let schedules = &mut inventory.targets[0].schedules;
    schedules[0].budget.total_timeout_ms = 15_000;
    schedules.push(FleetSchedule {
        id: "settings".into(),
        collection: ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings },
        ..schedules[0].clone()
    });
    let (mut scheduler, mut state) = initialize(&inventory);
    reserve(&mut scheduler, &mut state, 0);
    let mut interrupted = state.clone();
    let mut crashed = Scheduler::new(&inventory, "one").unwrap();
    crashed.restore(interrupted.clone(), Duration::ZERO, wall(3_600)).unwrap();
    let checkpoint = crashed.resumed_admission_checkpoint(Duration::ZERO, wall(3_600)).unwrap().unwrap();
    persist(&mut crashed, &mut interrupted, checkpoint);
    assert_eq!(crashed.wait(Duration::ZERO), seconds(82));

    finish_with_cost(
        &mut scheduler,
        &mut state,
        3,
        Outcome::Complete,
        ReadCost { statements: 80, ..Default::default() },
    );
    let focus = job(&inventory, "short-batch", "page-target");
    enqueue(&mut scheduler, &mut state, focus.clone(), 3);
    for wall_time in [2, 3] {
        let mut resumed = Scheduler::new(&inventory, "one").unwrap();
        resumed.restore(state.clone(), Duration::ZERO, wall(wall_time)).unwrap();
        assert_eq!(resumed.focus_ready_at(&resumed.focused[&focus.key]), seconds(8));
        assert_eq!(resumed.wait(Duration::ZERO), seconds(8));
        assert!(matches!(resumed.take(seconds(8)).unwrap(), Some(Work::Focused(_))));
    }
    for (field, value) in [
        ("batch_ms", serde_json::json!(1_000)),
        ("batch_ms", serde_json::json!(61_000)),
        ("focus_ms", serde_json::json!(7_999)),
        ("observed_at", serde_json::json!(wall(4))),
    ] {
        let mut invalid = state.clone();
        let resource = invalid.resources.get_mut("shared").unwrap();
        let mut serialized = serde_json::to_value(&*resource).unwrap();
        serialized["delays"][field] = value;
        *resource = serde_json::from_value(serialized).unwrap();
        let mut resumed = Scheduler::new(&inventory, "one").unwrap();
        assert!(resumed.restore(invalid, Duration::ZERO, wall(3)).is_err());
    }
}

#[test]
fn a_settled_denial_keeps_measured_pool_rest_and_its_own_retry_across_restart() {
    let mut fleet = inventory();
    fleet.targets.truncate(2);
    for target in &mut fleet.targets {
        let budget = &mut target.schedules[0].budget;
        budget.total_timeout_ms = 15_000;
        budget.statement_timeout_ms = 1_000;
        budget.max_queries = 8;
    }
    let (mut scheduler, mut state) = initialize(&fleet);
    reserve(&mut scheduler, &mut state, 0);
    let cost = culprit_protocol::read_metrics::ReadCost { cpu_ms: Some(81), ..Default::default() };
    finish_with_cost(&mut scheduler, &mut state, 1, Outcome::ReadUnavailable, cost);
    let mut resumed = Scheduler::new(&fleet, "one").unwrap();
    resumed.restore(state, Duration::ZERO, wall(1)).unwrap();
    assert_eq!(resumed.jobs[0].failures, 1);
    assert_eq!(resumed.jobs[0].due, seconds(60));
    // A sibling's poll goes on as after a good read. The other reads wait for what the refused one cost.
    assert_eq!(resumed.resources["shared"].batch_due, seconds(5));
    assert_eq!(resumed.wait(Duration::ZERO), seconds(2));
    assert!(resumed.take(seconds(1)).unwrap().is_none());
    let Some(Work::Scheduled(job)) = resumed.take(seconds(2)).unwrap() else { panic!("missing sibling poll") };
    assert_eq!(job.target, "b");
}

#[test]
fn a_settled_focused_refusal_charges_measured_rest_and_preserves_a_separate_retry() {
    let fleet = single_target(3600);
    let (mut scheduler, mut state) = initialize(&fleet);
    baseline(&mut scheduler, &mut state, 0);
    let focus = job(&fleet, "refused", "page-target");
    enqueue(&mut scheduler, &mut state, focus.clone(), 0);
    assert!(matches!(reserve(&mut scheduler, &mut state, 60), Work::Focused(_)));
    let refused = |source_work| Outcome::FocusedRetry { reason: FocusRetry::LocalFailure, attempt: None, source_work };
    for state in [SourceWorkState::Active, SourceWorkState::Unconfirmed] {
        assert!(scheduler.finish(seconds(61), refused(state)).is_err());
    }
    let cost = ReadCost { cpu_ms: Some(81), ..Default::default() };
    finish_with_cost(&mut scheduler, &mut state, 61, refused(SourceWorkState::Quiescent), cost);
    let resource = &scheduler.resources[&focus.resource];
    assert_eq!((resource.poll_due, resource.batch_due), (seconds(63), seconds(66)));
    assert_eq!(state.focused[&focus.key].failures, 1);
    assert_eq!(scheduler.wait(seconds(61)), seconds(u64::from(focus.cooldown_seconds)));
}

#[test]
fn a_failure_of_a_reads_own_cannot_release_an_existing_pool_pressure_delay() {
    let inventory = activity_poll();
    for own in [Outcome::ReadUnavailable, Outcome::ReadFailed] {
        let (mut scheduler, mut state) = initialize(&inventory);
        for (at, outcome) in [(0, Outcome::Pressure), (60, Outcome::Pressure), (120, own)] {
            reserve(&mut scheduler, &mut state, at);
            finish(&mut scheduler, &mut state, at, outcome);
        }
        assert_eq!(refusals(&state, "shared"), [2]);
        let mut resumed = Scheduler::new(&inventory, "one").unwrap();
        resumed.restore(state, Duration::ZERO, wall(120)).unwrap();
        // The background reads still rest for two minutes after the second refusal.
        assert_eq!(resumed.resources["shared"].pressure.rests_until(background("a")), seconds(60));
        assert_eq!(resumed.jobs[0].failures, 1, "a refusal is no failure of the read");
        assert_eq!(resumed.wait(Duration::ZERO), seconds(60));
    }
}

#[test]
fn unavailable_sources_do_not_clear_or_escalate_existing_backoff_on_restart() {
    let inventory = activity_poll();
    let (mut scheduler, mut state) = initialize(&inventory);
    for (at, outcome) in [(0, Outcome::Pressure), (60, Outcome::Pressure), (120, Outcome::NotReady)] {
        reserve(&mut scheduler, &mut state, at);
        finish(&mut scheduler, &mut state, at, outcome);
    }
    let mut resumed = Scheduler::new(&inventory, "one").unwrap();
    assert_eq!(refusals(&state, "shared"), [2]);
    resumed.restore(state, Duration::ZERO, wall(120)).unwrap();
    assert_eq!(resumed.resources["shared"].pressure.rests_until(background("a")), seconds(60));
    assert_eq!(resumed.jobs[0].failures, 0);
    assert_eq!(resumed.wait(Duration::ZERO), seconds(60));
    assert!(resumed.take(seconds(59)).unwrap().is_none());
    assert!(resumed.take(seconds(60)).unwrap().is_some());
}

#[test]
fn fractional_restart_cooldown_is_rounded_up_without_shortening_admission() {
    let inventory = single_target(3_600);
    let (mut scheduler, mut state) = initialize(&inventory);
    baseline(&mut scheduler, &mut state, 0);
    enqueue(&mut scheduler, &mut state, job(&inventory, "fraction", "page-target"), 0);
    reserve(&mut scheduler, &mut state, 60);
    scheduler.finish(seconds(60) + Duration::from_nanos(1), Outcome::More).unwrap();
    let update = scheduler.completion_checkpoint(seconds(60) + Duration::from_nanos(2), wall(60)).unwrap();
    persist(&mut scheduler, &mut state, update);
    let mut resumed = Scheduler::new(&inventory, "one").unwrap();
    resumed.restore(state, Duration::ZERO, wall(60)).unwrap();
    assert!(resumed.take(seconds(60) - Duration::from_nanos(1)).unwrap().is_none());
    assert!(matches!(resumed.take(seconds(60)).unwrap(), Some(Work::Focused(_))));
}

#[test]
fn completion_requires_exact_result_and_an_unconfirmed_attempt_cannot_be_canceled() {
    let inventory = single_target(3_600);
    let (mut scheduler, mut state) = initialize(&inventory);
    baseline(&mut scheduler, &mut state, 0);
    let focus = job(&inventory, "known-attempt", "page-target");
    enqueue(&mut scheduler, &mut state, focus.clone(), 0);
    reserve(&mut scheduler, &mut state, 60);
    assert!(scheduler.finish(seconds(60), Outcome::Complete).is_err());
    assert!(scheduler.finish(seconds(60), Outcome::Skipped { more: false }).is_err());
    finish(
        &mut scheduler,
        &mut state,
        60,
        Outcome::FocusedRetry {
            reason: FocusRetry::Failed,
            attempt: Some(result("known").capture),
            source_work: SourceWorkState::Unconfirmed,
        },
    );
    assert!(scheduler.cancel_focused(&focus.key, seconds(60), wall(60)).is_err());
    assert!(scheduler.retire_focused(&focus.key, seconds(60), wall(60)).is_err());
}

#[test]
fn settled_attempts_can_be_canceled_without_inventing_a_completed_result_or_erasing_cooldowns() {
    for source_work in [SourceWorkState::NotStarted, SourceWorkState::Quiescent] {
        for known_capture in [false, true] {
            let inventory = single_target(3_600);
            let (mut scheduler, mut state) = initialize(&inventory);
            baseline(&mut scheduler, &mut state, 0);
            let mut focus = job(&inventory, "settled-retry", "page-target");
            focus.cooldown_seconds = 300;
            enqueue(&mut scheduler, &mut state, focus.clone(), 0);
            reserve(&mut scheduler, &mut state, 60);
            assert_eq!(scheduler.focused_state(&focus.key).unwrap().source_work, SourceWorkState::Active);
            finish(
                &mut scheduler,
                &mut state,
                60,
                Outcome::FocusedRetry {
                    reason: FocusRetry::Failed,
                    attempt: known_capture.then(|| result("quiet-native-attempt").capture),
                    source_work,
                },
            );
            assert_eq!(state.focused[&focus.key].attempts, 1);
            assert_eq!(state.focused[&focus.key].status, FocusStatus::Pending);
            assert_eq!(state.focused[&focus.key].source_work, source_work);
            let resource = serde_json::to_value(&state.resources).unwrap();
            let family = serde_json::to_value(&state.focused_families).unwrap();
            let update = scheduler.cancel_focused(&focus.key, seconds(60), wall(60)).unwrap();
            assert!(matches!(update.focused, Some(FocusMutation::Remove { .. })));
            persist(&mut scheduler, &mut state, update);
            assert_eq!(serde_json::to_value(&state.resources).unwrap(), resource);
            assert_eq!(serde_json::to_value(&state.focused_families).unwrap(), family);
            assert!(state.focused.is_empty());
            assert!(scheduler.retire_focused_family(&focus.family, seconds(359), wall(359)).unwrap().is_none());
        }
    }
}

#[test]
fn a_metadata_rejection_cannot_clear_unknown_native_work_but_an_explicit_owner_close_can() {
    let inventory = single_target(86_400);
    let (mut scheduler, mut state) = initialize(&inventory);
    baseline(&mut scheduler, &mut state, 0);
    let focus = job(&inventory, "sticky-unknown-owner", "page-target");
    enqueue(&mut scheduler, &mut state, focus.clone(), 0);
    reserve(&mut scheduler, &mut state, 60);
    finish(&mut scheduler, &mut state, 60, Outcome::Pressure);
    assert_eq!(state.focused[&focus.key].source_work, SourceWorkState::Unconfirmed);
    assert!(scheduler.cancel_focused(&focus.key, seconds(60), wall(60)).is_err());
    reserve(&mut scheduler, &mut state, 120);
    finish(
        &mut scheduler,
        &mut state,
        120,
        Outcome::FocusedRetry { reason: FocusRetry::More, attempt: None, source_work: SourceWorkState::NotStarted },
    );
    assert_eq!(state.focused[&focus.key].source_work, SourceWorkState::Unconfirmed);
    assert!(scheduler.cancel_focused(&focus.key, seconds(120), wall(120)).is_err());
    assert_eq!(state.focused[&focus.key].failures, 0);
    assert_eq!(refusals(&state, "shared"), [1]);
    let mut resumed = Scheduler::new(&inventory, "one").unwrap();
    resumed.restore(state.clone(), seconds(120), wall(120)).unwrap();
    assert_eq!(resumed.focused_state(&focus.key).unwrap().source_work, SourceWorkState::Unconfirmed);
    assert!(resumed.cancel_focused(&focus.key, seconds(120), wall(120)).is_err());
    reserve(&mut scheduler, &mut state, 180);
    finish(
        &mut scheduler,
        &mut state,
        180,
        Outcome::FocusedRetry { reason: FocusRetry::Failed, attempt: None, source_work: SourceWorkState::Quiescent },
    );
    assert_eq!(state.focused[&focus.key].source_work, SourceWorkState::Quiescent);
    assert!(
        state.focused[&focus.key].last_attempt.is_none(),
        "closure comes from the owner, never the absence of a capture ID"
    );
    let update = scheduler.cancel_focused(&focus.key, seconds(180), wall(180)).unwrap();
    persist(&mut scheduler, &mut state, update);
    assert_eq!(scheduler.resources["shared"].attempts, 4);
}

#[test]
fn generic_retry_outcomes_without_owner_proof_remain_uncertain_and_active_is_not_a_settlement() {
    for outcome in [Outcome::Failed, Outcome::Pressure, Outcome::More, Outcome::NotReady] {
        let inventory = single_target(3_600);
        let (mut scheduler, mut state) = initialize(&inventory);
        baseline(&mut scheduler, &mut state, 0);
        let focus = job(&inventory, "no-owner-proof", "page-target");
        enqueue(&mut scheduler, &mut state, focus.clone(), 0);
        reserve(&mut scheduler, &mut state, 60);
        assert!(
            scheduler
                .finish(
                    seconds(60),
                    Outcome::FocusedRetry {
                        reason: FocusRetry::Failed,
                        attempt: None,
                        source_work: SourceWorkState::Active,
                    }
                )
                .is_err()
        );
        finish(&mut scheduler, &mut state, 60, outcome);
        assert_eq!(state.focused[&focus.key].source_work, SourceWorkState::Unconfirmed);
        assert_eq!(state.focused[&focus.key].status, FocusStatus::Pending);
        assert!(scheduler.cancel_focused(&focus.key, seconds(60), wall(60)).is_err());
    }
}

#[test]
fn completed_gc_keeps_resource_history_and_cross_version_family_cooldown() {
    let inventory = single_target(3_600);
    let (mut scheduler, mut state) = initialize(&inventory);
    baseline(&mut scheduler, &mut state, 0);
    let mut first = job(&inventory, "completed", "page-target");
    first.cooldown_seconds = 300;
    enqueue(&mut scheduler, &mut state, first.clone(), 0);
    reserve(&mut scheduler, &mut state, 60);
    let sealed = result("sealed");
    finish(&mut scheduler, &mut state, 60, Outcome::FocusedComplete { result: sealed.clone() });
    assert!(matches!(&state.focused[&first.key].status, FocusStatus::Completed { result } if result == &sealed));
    assert_eq!(state.focused[&first.key].source_work, SourceWorkState::Quiescent);
    assert!(scheduler.cancel_focused(&first.key, seconds(60), wall(60)).is_err());
    let update = scheduler.retire_focused(&first.key, seconds(60), wall(60)).unwrap();
    persist(&mut scheduler, &mut state, update);
    assert!(scheduler.retire_focused_family(&first.family, seconds(359), wall(359)).unwrap().is_none());
    let mut next = job(&inventory, "new-version", "page-target");
    next.recipe_version = 2;
    assert_eq!(first.family, next.family);
    enqueue(&mut scheduler, &mut state, next, 60);
    assert!(scheduler.take(seconds(359)).unwrap().is_none());
    assert!(matches!(reserve(&mut scheduler, &mut state, 360), Work::Focused(_)));
    assert_eq!(scheduler.resources["shared"].attempts, 2, "unfinished reservation is not yet an in-memory completion");
}

#[test]
fn removing_all_focus_jobs_does_not_make_retained_resource_history_invalid_after_restart() {
    let inventory = single_target(3_600);
    let (mut scheduler, mut state) = initialize(&inventory);
    baseline(&mut scheduler, &mut state, 0);
    let focus = job(&inventory, "retired", "page-target");
    enqueue(&mut scheduler, &mut state, focus.clone(), 0);
    reserve(&mut scheduler, &mut state, 60);
    finish(&mut scheduler, &mut state, 60, Outcome::FocusedComplete { result: result("done") });
    let update = scheduler.retire_focused(&focus.key, seconds(60), wall(60)).unwrap();
    persist(&mut scheduler, &mut state, update);
    let mut resumed = Scheduler::new(&inventory, "one").unwrap();
    resumed.restore(state, Duration::ZERO, wall(60)).unwrap();
    assert_eq!(resumed.resources["shared"].attempts, 2);
    assert_eq!(
        resumed.resources["shared"].max_reservation,
        native_reservation(&inventory.targets[0].schedules[0].budget)
    );
    let update = resumed.retire_focused_family(&focus.family, seconds(60), wall(120)).unwrap().unwrap();
    assert!(matches!(update.focused_family, Some(FocusFamilyMutation::Remove { .. })));
    assert_eq!(resumed.resources["shared"].attempts, 2);
}

#[test]
fn enrollment_is_durable_route_bound_and_deduplicates_an_episode_across_baselines() {
    let inventory = single_target(180);
    let (mut scheduler, mut state) = initialize(&inventory);
    let focus = job(&inventory, "dedup", "page-target");
    let mut wrong = focus.clone();
    wrong.connection = "different-route".into();
    assert!(scheduler.enqueue_focus(wrong, Duration::ZERO, wall(0)).is_err());
    let FocusEnrollment::Enqueued(update) = scheduler.enqueue_focus(focus.clone(), Duration::ZERO, wall(0)).unwrap()
    else {
        panic!("new focus")
    };
    assert!(scheduler.take(Duration::ZERO).is_err(), "durability must settle before admission");
    persist(&mut scheduler, &mut state, *update);
    let mut newer = focus.clone();
    newer.key = digest(b"newer-parent-baseline");
    newer.recipe_version = 2;
    assert!(
        matches!(scheduler.enqueue_focus(newer, Duration::ZERO, wall(0)).unwrap(), FocusEnrollment::Existing { key } if key == focus.key)
    );
    assert_eq!(scheduler.focused.len(), 1);
    assert_eq!(scheduler.jobs.len(), 1);
    let update = scheduler.cancel_focused(&focus.key, Duration::ZERO, wall(0)).unwrap();
    assert!(scheduler.take(Duration::ZERO).is_err(), "removal must settle durably before another turn");
    persist(&mut scheduler, &mut state, update);
    assert!(matches!(reserve(&mut scheduler, &mut state, 0), Work::Scheduled(_)));
}

/// The archive may take minutes to confirm a result. The next question of the incident doesn't wait for that, but it
/// waits for the answer, and a stage is never asked twice.
#[test]
fn an_incident_asks_its_next_question_as_soon_as_the_last_one_has_its_result() {
    let inventory = single_target(180);
    let (mut scheduler, mut state) = initialize(&inventory);
    baseline(&mut scheduler, &mut state, 0);
    let first = job(&inventory, "tasks", "tasks");
    let mut next = job(&inventory, "general", "general");
    next.episode_id = first.episode_id.clone();
    let mut again = job(&inventory, "tasks again", "tasks");
    again.episode_stage_key = first.episode_stage_key.clone();
    enqueue(&mut scheduler, &mut state, first.clone(), 0);
    let blocked = |scheduler: &mut Scheduler, job: &FocusedJob, at: u64| {
        matches!(scheduler.enqueue_focus(job.clone(), seconds(at), wall(at as i64)).unwrap(),
            FocusEnrollment::Existing { key } if key == first.key)
    };
    assert!(blocked(&mut scheduler, &next, 0));
    assert!(matches!(reserve(&mut scheduler, &mut state, 60), Work::Focused(job) if job == first));
    finish(&mut scheduler, &mut state, 60, Outcome::FocusedComplete { result: result("tasks") });
    assert!(blocked(&mut scheduler, &again, 60));
    enqueue(&mut scheduler, &mut state, next.clone(), 60);
    let mut third = job(&inventory, "third", "third");
    third.episode_id = first.episode_id.clone();
    assert!(!matches!(
        scheduler.enqueue_focus(third, seconds(60), wall(60)).unwrap(),
        FocusEnrollment::Enqueued(_) | FocusEnrollment::Capacity
    ));

    let mut resumed = Scheduler::new(&inventory, "one").unwrap();
    resumed.restore(state.clone(), Duration::ZERO, wall(60)).unwrap();
    assert_eq!(resumed.focused.len(), 2);
    state.focused.get_mut(&first.key).unwrap().job.episode_stage_key = next.episode_stage_key;
    assert!(Scheduler::new(&inventory, "one").unwrap().restore(state, Duration::ZERO, wall(60)).is_err());
}

#[test]
fn focused_job_capacity_defers_without_dropping_or_changing_static_membership() {
    let inventory = single_target(180);
    let (mut scheduler, mut state) = initialize(&inventory);
    for index in 0..MAX_FOCUSED_JOBS {
        enqueue(&mut scheduler, &mut state, job(&inventory, &index.to_string(), "page-target"), 0);
    }
    let sequence = scheduler.sequence;
    assert!(matches!(
        scheduler.enqueue_focus(job(&inventory, "overflow", "page-target"), Duration::ZERO, wall(0)).unwrap(),
        FocusEnrollment::Capacity
    ));
    assert_eq!(scheduler.sequence, sequence);
    assert_eq!(scheduler.focused.len(), MAX_FOCUSED_JOBS);
    assert_eq!(scheduler.focused_families.len(), 1);
    assert!(matches!(reserve(&mut scheduler, &mut state, 0), Work::Scheduled(_)));
}

#[test]
fn independent_family_capacity_is_bounded_and_expired_families_can_be_retired() {
    let inventory = single_target(180);
    let (mut scheduler, mut state) = initialize(&inventory);
    for index in 0..MAX_FOCUSED_FAMILIES {
        let focus = job(&inventory, &index.to_string(), &format!("recipe-{index}"));
        enqueue(&mut scheduler, &mut state, focus.clone(), 0);
        let update = scheduler.cancel_focused(&focus.key, Duration::ZERO, wall(0)).unwrap();
        persist(&mut scheduler, &mut state, update);
    }
    assert!(matches!(
        scheduler.enqueue_focus(job(&inventory, "overflow", "another-recipe"), Duration::ZERO, wall(0)).unwrap(),
        FocusEnrollment::Capacity
    ));
    let key = scheduler.focused_families.keys().next().unwrap().clone();
    let update = scheduler.retire_focused_family(&key, Duration::ZERO, wall(0)).unwrap().unwrap();
    persist(&mut scheduler, &mut state, update);
    enqueue(&mut scheduler, &mut state, job(&inventory, "new", "another-recipe"), 0);
    assert_eq!(scheduler.focused_families.len(), MAX_FOCUSED_FAMILIES);
}

#[test]
fn restore_rejects_unknown_route_duplicate_episode_and_unmatched_admitted_marker() {
    let inventory = single_target(180);
    let (mut scheduler, mut state) = initialize(&inventory);
    let first = job(&inventory, "one", "page-target");
    let second = job(&inventory, "two", "page-target");
    enqueue(&mut scheduler, &mut state, first.clone(), 0);
    enqueue(&mut scheduler, &mut state, second.clone(), 0);
    for defect in 0..8 {
        let mut saved = state.clone();
        let row = saved.focused.get_mut(&second.key).unwrap();
        match defect {
            0 => row.job.connection = "unknown".into(),
            1 => row.job.episode_id = first.episode_id.clone(),
            2 => {
                row.status = FocusStatus::Admitted;
                row.attempts = 1;
                row.failures = 1;
                row.source_work = SourceWorkState::Active;
            }
            3 => row.last_attempt = Some(result("impossible-attempt-with-zero-admissions").capture),
            4 => row.source_work = SourceWorkState::Quiescent,
            5 => row.source_work = SourceWorkState::Active,
            6 => {
                let capture = result("unconfirmed-completion");
                row.attempts = 1;
                row.last_attempt = Some(capture.capture.clone());
                row.status = FocusStatus::Completed { result: capture };
                row.source_work = SourceWorkState::Unconfirmed;
            }
            _ => {
                saved.jobs.clear();
            }
        }
        let mut resumed = Scheduler::new(&inventory, "one").unwrap();
        assert!(resumed.restore(saved, Duration::ZERO, wall(0)).is_err());
    }
}

mod catalogs;
mod early_retries;
mod expired_starts;
mod expiring;
mod first_followups;
mod full_pool;
mod live_requests;
mod lock_waits;
mod poll_gaps;
mod postponed_rests;
mod pressure;
mod rest_before;
mod restarts;
mod second_tries;

#[test]
fn three_bounded_followups_fit_the_five_database_shard_beside_polls_and_cold_history() {
    let inventory = super::tests::pools::busy_shard();
    let (mut scheduler, mut state) = initialize(&inventory);
    assert_eq!(scheduler.jobs.len(), 115);
    let mut now = 0;
    let mut enqueued = None;
    let mut focused = Vec::new();
    let mut polls = BTreeMap::<_, Vec<u64>>::new();
    let mut histories = BTreeMap::<_, Vec<u64>>::new();
    while now < 900 {
        if enqueued.is_none() && now >= 65 {
            enqueued = Some(now);
            for (index, budget_ms) in [15_000, 5_000, 5_000].into_iter().enumerate() {
                let mut followup = job(&inventory, &format!("episode-{index}"), "request-work");
                followup.budget.total_timeout_ms = budget_ms;
                enqueue(&mut scheduler, &mut state, followup, now);
            }
        }
        now += scheduler.wait(seconds(now)).as_secs();
        let (elapsed, outcome) = match reserve(&mut scheduler, &mut state, now) {
            Work::Focused(pending) => {
                focused.push(now);
                (3, Outcome::FocusedComplete { result: result(&pending.key) })
            }
            Work::Scheduled(pending) => match pending.schedule.collection {
                ScheduledCollection::Activity { .. } => {
                    polls.entry(pending.target).or_default().push(now);
                    (1, Outcome::Complete)
                }
                ScheduledCollection::DeadlockHistory { .. } => (1, Outcome::ReadUnavailable),
                ScheduledCollection::QueryHistory { .. } => {
                    histories.entry(pending.target).or_default().push(now);
                    (4, Outcome::ContinueBatch(NextBatch::Rest))
                }
                _ => (2, Outcome::Complete),
            },
        };
        now += elapsed;
        finish(&mut scheduler, &mut state, now, outcome);
    }
    assert_eq!(focused.len(), 3, "{focused:?}");
    assert!(focused[0] <= enqueued.unwrap() + 60, "{focused:?}");
    assert!(focused[2] <= enqueued.unwrap() + 300, "{focused:?}");
    assert!(focused.windows(2).all(|pair| pair[1] - pair[0] >= 63));
    assert_eq!(polls.len(), 5);
    assert_eq!(histories.len(), 5);
    for times in polls.values() {
        assert!(times.len() >= 12 && times.windows(2).all(|pair| pair[1] - pair[0] <= 75), "{times:?}");
    }
    for times in histories.values() {
        assert!(times.len() >= 5, "{times:?}");
    }
}

#[test]
fn a_focused_read_pays_its_measured_rest_before_the_next_one_across_restart() {
    let mut fleet = single_target(120);
    let schedule = &mut fleet.targets[0].schedules[0];
    schedule.collection = ScheduledCollection::Snapshot { dataset: SnapshotDataset::Operational };
    schedule.budget.total_timeout_ms = 15_000;
    let (mut scheduler, mut state) = initialize(&fleet);
    for recipe in ["blocker", "request-work"] {
        enqueue(&mut scheduler, &mut state, job(&fleet, recipe, recipe), 0);
    }
    let Work::Focused(first) = reserve(&mut scheduler, &mut state, 0) else { panic!("first follow-up") };
    let cost = ReadCost { cpu_ms: Some(161), ..Default::default() };
    finish_with_cost(&mut scheduler, &mut state, 2, Outcome::FocusedComplete { result: result(&first.key) }, cost);
    let mut resumed = Scheduler::new(&fleet, "one").unwrap();
    resumed.restore(state, Duration::ZERO, wall(2)).unwrap();
    assert_eq!(resumed.resources["shared"].batch_due, seconds(9));
    assert_eq!(resumed.resources["shared"].focus_due, seconds(60));
    assert!(resumed.take(seconds(8)).unwrap().is_none());
    assert!(matches!(resumed.take(seconds(9)).unwrap(), Some(Work::Scheduled(_))));
}

/// Every database has a pool of its own, so nothing but the order decides who goes first.
#[test]
fn a_poll_goes_first_then_follow_ups_then_the_costliest_queries_then_the_rest() {
    let short = |collection| {
        let mut target = single_target(300).targets.remove(0);
        target.schedules[0].budget.total_timeout_ms = 15_000;
        target.schedules[0].collection = collection;
        target
    };
    let poll = tests::pools::busy_shard().targets[0].schedules[0].clone();
    let mut fleet = FleetInventory { targets: Vec::new() };
    for id in ["polled", "queries", "settings", "incident", "second incident"] {
        let mut target = short(ScheduledCollection::Snapshot { dataset: SnapshotDataset::Settings });
        match id {
            "queries" => target.schedules = vec![tests::pools::history()],
            "settings" => {}
            _ => target.schedules = vec![FleetSchedule { every_seconds: 600, ..poll.clone() }],
        }
        (target.id, target.connection, target.admission_group) = (id.into(), id.into(), id.into());
        fleet.targets.push(target);
    }
    let (mut scheduler, mut state) = initialize(&fleet);
    let follow_up = |target: &str| {
        let mut one = fleet.clone();
        one.targets.retain(|candidate| candidate.id == target);
        let mut job = job(&one, target, "request-work");
        job.budget.total_timeout_ms = 5_000;
        job
    };
    let next = |scheduler: &mut Scheduler, state: &mut ScheduleState, at, outcome: Outcome| {
        let (target, outcome) = match reserve(scheduler, state, at) {
            Work::Focused(job) => (job.target, Outcome::FocusedComplete { result: result(&job.key) }),
            Work::Scheduled(job) => (job.target, outcome),
        };
        finish(scheduler, state, at + 1, outcome);
        target
    };
    let polls = [0, 1, 2].map(|at| next(&mut scheduler, &mut state, at, Outcome::Complete));
    assert_eq!(polls, ["polled", "incident", "second incident"]);
    let top_queries = Outcome::ContinueBatch(NextBatch::TopQueries);
    assert_eq!(next(&mut scheduler, &mut state, 3, top_queries), "queries");
    for target in ["incident", "second incident"] {
        enqueue(&mut scheduler, &mut state, follow_up(target), 4);
    }
    // The settings have not been read once since the start, and for more than half their period.
    let order = [400, 401, 402, 403].map(|at| next(&mut scheduler, &mut state, at, Outcome::Complete));
    assert_eq!(order, ["incident", "second incident", "queries", "settings"]);

    enqueue(&mut scheduler, &mut state, follow_up("polled"), 610);
    let Work::Scheduled(first) = reserve(&mut scheduler, &mut state, 610) else { panic!("a poll is due") };
    assert_eq!(first.target, "polled");
}

/// Five databases have read their counters when the collector restarts, so every other schedule is owed a first turn.
/// One pool is under pressure from then on, and each database has two reads that never succeed.
#[test]
fn a_restart_does_not_put_every_other_schedule_before_the_costliest_queries() {
    let fleet = tests::pools::busy_shard();
    let (mut scheduler, mut state) = initialize(&fleet);
    let mut now = 0;
    let mut restarted_at = None;
    let mut histories = BTreeMap::<_, Vec<u64>>::new();
    let mut polls = BTreeMap::<_, Vec<u64>>::new();
    while now < 1_500 {
        // The first database is in the middle of its costliest queries, and the others are still behind it.
        if restarted_at.is_none() && histories.values().any(|times: &Vec<u64>| times.len() >= 4) {
            restarted_at = Some(now);
            scheduler = Scheduler::new(&fleet, "one").unwrap();
            scheduler.restore(state.clone(), seconds(now), wall(now as i64)).unwrap();
        }
        now += scheduler.wait(seconds(now)).as_secs();
        let Work::Scheduled(job) = reserve(&mut scheduler, &mut state, now) else { panic!("nothing was enqueued") };
        let (elapsed, outcome) = match job.schedule.collection {
            _ if restarted_at.is_some() && job.resource == "west" => (1, Outcome::Pressure),
            ScheduledCollection::DeadlockHistory { .. }
            | ScheduledCollection::Snapshot { dataset: SnapshotDataset::Statistics } => (1, Outcome::ReadUnavailable),
            ScheduledCollection::Activity { .. } => {
                polls.entry(job.target).or_default().push(now);
                (2, Outcome::Complete)
            }
            ScheduledCollection::QueryHistory { .. } => {
                let times = histories.entry(job.target).or_default();
                times.push(now);
                match times.len() {
                    1 => (2, Outcome::More),
                    // The counters, four batches of SQL and plans, and the capture that publishes them.
                    2..=6 => (6, Outcome::ContinueBatch(NextBatch::TopQueries)),
                    _ => (6, Outcome::ContinueBatch(NextBatch::Rest)),
                }
            }
            _ => (4, Outcome::Complete),
        };
        now += elapsed;
        finish(&mut scheduler, &mut state, now, outcome);
    }
    let restarted_at = restarted_at.expect("every database reads its counters");
    for target in ["2", "3", "4"] {
        // Five steps of 6 seconds are 30 seconds apart, which makes 3 minutes. The polls and the other databases'
        // costliest queries may take 2 more.
        let published = histories[target][6] - histories[target][1].max(restarted_at);
        assert!(published <= 300, "{target} published after {published} s: {:?}", histories[target]);
        assert!(polls[target].windows(2).all(|pair| pair[1] - pair[0] <= 75), "{:?}", polls[target]);
    }
}
