//! What a new incident may expect of the scheduler.
use super::super::tests::pools;
use super::*;
use culprit_model::MeasurementScope;

/// One database that is polled every two minutes and has nothing else to read.
fn quiet() -> (FleetInventory, Scheduler, ScheduleState) {
    polled_with(None)
}
fn polled_with(another: Option<FleetSchedule>) -> (FleetInventory, Scheduler, ScheduleState) {
    let mut fleet = single_target(120);
    fleet.targets[0].schedules[0].budget = CollectionBudget {
        statement_timeout_ms: 1_000,
        total_timeout_ms: 15_000,
        max_queries: 12,
        ..Default::default()
    };
    fleet.targets[0].schedules.extend(another);
    let (mut scheduler, mut state) = initialize(&fleet);
    baseline(&mut scheduler, &mut state, 0);
    (fleet, scheduler, state)
}
fn answer(scheduler: &mut Scheduler, state: &mut ScheduleState, job: &FocusedJob, at: u64) {
    finish(scheduler, state, at, Outcome::FocusedComplete { result: result(&job.key) });
    let update = scheduler.retire_focused(&job.key, seconds(at), wall(at as i64)).unwrap();
    persist(scheduler, state, update);
}
/// The longest time without a turn, also before the first and after the last one.
pub(super) fn longest_gap(turns: &[u64], end: u64) -> u64 {
    let ends = turns.iter().copied().chain([end]);
    [0].into_iter().chain(turns.iter().copied()).zip(ends).map(|(from, until)| until - from).max().unwrap()
}

/// The first question about a request that a poll saw at `seen`.
fn incident(fleet: &FleetInventory, seed: &str, recipe: &str, seen: u64) -> FocusedJob {
    FocusedJob { live: Some(seen_waiting(seen as i64)), ..job(fleet, seed, recipe) }
}

fn started(work: Work) -> FocusedJob {
    let Work::Focused(job) = work else { panic!("expected a follow-up") };
    job
}

#[test]
fn the_newest_incident_is_followed_up_first() {
    let (fleet, mut scheduler, mut state) = quiet();
    for (seed, recipe, seen) in [("newer", "page-target", 1), ("older", "blocker", 0)] {
        enqueue(&mut scheduler, &mut state, incident(&fleet, seed, recipe, seen), 1);
    }
    let first = started(reserve(&mut scheduler, &mut state, 2));
    assert_eq!(first.key, job(&fleet, "newer", "page-target").key);
}

/// The rights of a whole pool may be missing, and nothing says that this time the server answers.
#[test]
fn a_question_that_was_refused_before_lets_every_other_one_go_first_and_still_gets_its_turn() {
    let (fleet, mut scheduler, mut state) = quiet();
    let refused = incident(&fleet, "refused", "page-target", 1).asked_again_after_a_refusal();
    assert!(refused.is_valid() && !FocusedJob { live: Some(seen_waiting(1)), ..refused.clone() }.is_valid());
    enqueue(&mut scheduler, &mut state, refused, 1);
    enqueue(&mut scheduler, &mut state, job(&fleet, "general", "blocker"), 2);
    enqueue(&mut scheduler, &mut state, incident(&fleet, "new", "holder", 0), 2);
    let mut order = Vec::new();
    let mut at = 3;
    while order.len() < 3 {
        at += scheduler.wait(seconds(at)).as_secs() + 1;
        match reserve(&mut scheduler, &mut state, at) {
            Work::Scheduled(_) => finish(&mut scheduler, &mut state, at, Outcome::Complete),
            Work::Focused(next) => {
                answer(&mut scheduler, &mut state, &next, at);
                order.push(next.recipe_id);
            }
        }
    }
    assert_eq!(order, ["holder", "blocker", "page-target"]);
}

#[test]
fn a_new_incident_waits_fifteen_seconds_after_the_last_follow_up_of_its_kind_and_a_retry_waits_sixty() {
    for (seed, outcome, wait) in [("newer", true, 15), ("older", false, 60)] {
        let (fleet, mut scheduler, mut state) = quiet();
        enqueue(&mut scheduler, &mut state, incident(&fleet, "older", "page-target", 0), 1);
        let first = started(reserve(&mut scheduler, &mut state, 2));
        let done = if outcome {
            Outcome::FocusedComplete { result: result(&first.key) }
        } else {
            Outcome::FocusedRetry { reason: FocusRetry::Failed, attempt: None, source_work: SourceWorkState::Quiescent }
        };
        finish(&mut scheduler, &mut state, 3, done);
        if outcome {
            enqueue(&mut scheduler, &mut state, incident(&fleet, seed, "page-target", 4), 4);
        }
        assert!(scheduler.take(seconds(3 + wait - 1)).unwrap().is_none(), "{seed}");
        assert_eq!(
            started(scheduler.take(seconds(3 + wait)).unwrap().unwrap()).key,
            job(&fleet, seed, "page-target").key
        );
    }
}

#[test]
fn a_pool_under_pressure_makes_a_new_incident_wait_too() {
    let (fleet, mut scheduler, mut state) = quiet();
    enqueue(&mut scheduler, &mut state, incident(&fleet, "older", "blocker", 0), 1);
    started(reserve(&mut scheduler, &mut state, 2));
    let pressed =
        Outcome::FocusedRetry { reason: FocusRetry::Pressure, attempt: None, source_work: SourceWorkState::Quiescent };
    finish(&mut scheduler, &mut state, 3, pressed);
    enqueue(&mut scheduler, &mut state, incident(&fleet, "newer", "page-target", 4), 4);
    assert!(scheduler.take(seconds(62)).unwrap().is_none(), "the pool rests a minute after its first refusal");
    assert_eq!(started(reserve(&mut scheduler, &mut state, 63)).key, job(&fleet, "newer", "page-target").key);
    let measured = LoadCheck { refused_by: None, passed: vec![MeasurementScope::Database] };
    settle(&mut scheduler, &mut state, 64, Outcome::FocusedComplete { result: result("newer") }, &measured);
    // Nothing was asked about the older one, so it is still a first question and rests no longer than one.
    let refused = &state.focused[&job(&fleet, "older", "blocker").key];
    assert_eq!((refused.asked, refused.failures), (false, 0));
    assert_eq!(started(scheduler.take(seconds(66)).unwrap().unwrap()).key, job(&fleet, "older", "blocker").key);
}

#[test]
fn a_question_that_was_withheld_waits_alone() {
    let (fleet, mut scheduler, mut state) = quiet();
    enqueue(&mut scheduler, &mut state, incident(&fleet, "withheld", "page-target", 0), 1);
    enqueue(&mut scheduler, &mut state, incident(&fleet, "other", "page-target", 0), 1);
    let first = started(reserve(&mut scheduler, &mut state, 2));
    let withheld =
        Outcome::FocusedRetry { reason: FocusRetry::Withheld, attempt: None, source_work: SourceWorkState::NotStarted };
    finish(&mut scheduler, &mut state, 2, withheld);
    let next = started(reserve(&mut scheduler, &mut state, 2));
    assert_ne!(next.key, first.key, "nothing was read, so the database owes no rest");
}

#[test]
fn a_restart_keeps_who_is_still_a_first_question_and_how_long_its_database_rests() {
    let (fleet, mut scheduler, mut state) = quiet();
    enqueue(&mut scheduler, &mut state, incident(&fleet, "older", "page-target", 0), 1);
    enqueue(&mut scheduler, &mut state, incident(&fleet, "newer", "page-target", 1), 1);
    assert_eq!(started(reserve(&mut scheduler, &mut state, 2)).key, job(&fleet, "newer", "page-target").key);
    let failed =
        Outcome::FocusedRetry { reason: FocusRetry::Failed, attempt: None, source_work: SourceWorkState::Quiescent };
    finish(&mut scheduler, &mut state, 3, failed);
    let mut resumed = Scheduler::new(&fleet, "one").unwrap();
    resumed.restore(state, Duration::ZERO, wall(3)).unwrap();
    assert_eq!(resumed.first_question_since(&job(&fleet, "older", "page-target").key), Some(wall(0)));
    assert_eq!(resumed.first_question_since(&job(&fleet, "newer", "page-target").key), None);
    assert_eq!(resumed.focused_keys().len(), 2);
    let first = started(resumed.take(resumed.wait(Duration::ZERO)).unwrap().unwrap());
    assert_eq!(first.key, job(&fleet, "older", "page-target").key);
}

/// Every database has an activity poll. A follow-up reserves 12 seconds here: 5 to start, 5 to read and 2 to stop.
#[test]
fn a_gap_is_missing_only_when_the_polls_of_a_round_leave_too_little_time_together() {
    let crowd = |databases: usize, every_seconds: u32| {
        let mut fleet =
            FleetInventory { targets: (0..databases).map(|index| pools::pool_member(index, "one-pool")).collect() };
        for target in &mut fleet.targets {
            target.schedules.truncate(1);
            target.schedules[0].every_seconds = every_seconds;
        }
        let budget = job(&fleet, "any", "page-target").budget;
        Scheduler::new(&fleet, "one").unwrap().leaves_gap(&budget)
    };
    assert!(crowd(11, 60), "11 polls take 44 of 60 seconds with their rests");
    assert!(!crowd(12, 60));
    assert!(crowd(12, 120));
}

/// A batch of query history reserves twenty-five seconds. Started just before the follow-up may start, it would take
/// its slot.
#[test]
fn a_background_read_does_not_take_the_slot_of_a_follow_up_that_may_start_in_a_moment() {
    let (fleet, mut scheduler, mut state) = polled_with(Some(pools::history()));
    enqueue(&mut scheduler, &mut state, incident(&fleet, "new", "page-target", 0), 1);
    let first = started(reserve(&mut scheduler, &mut state, 2));
    finish(&mut scheduler, &mut state, 4, Outcome::FocusedComplete { result: result(&first.key) });
    enqueue(&mut scheduler, &mut state, incident(&fleet, "next", "page-target", 4), 4);
    assert_eq!(scheduler.wait(seconds(4)), seconds(15), "the next one may start before the history would be done");
    assert_eq!(started(reserve(&mut scheduler, &mut state, 19)).key, job(&fleet, "next", "page-target").key);
}

/// The next incident is always there before the last one is answered, so no batch ever fits before its follow-up.
#[test]
fn a_row_of_incidents_leaves_query_history_a_turn_every_ten_minutes() {
    let (fleet, mut scheduler, mut state) = polled_with(Some(pools::history()));
    let (mut now, mut count, mut turns) = (0, 0, vec![]);
    while now < 1_800 {
        if scheduler.focused_keys().is_empty() {
            count += 1;
            let new = incident(&fleet, &format!("incident-{count}"), "page-target", now);
            enqueue(&mut scheduler, &mut state, new, now);
        }
        now += scheduler.wait(seconds(now)).as_secs_f64().ceil() as u64;
        match reserve(&mut scheduler, &mut state, now) {
            Work::Focused(pending) => {
                now += 2;
                answer(&mut scheduler, &mut state, &pending, now);
            }
            Work::Scheduled(pending) => {
                if matches!(pending.schedule.collection, ScheduledCollection::QueryHistory { .. }) {
                    turns.push(now);
                }
                now += 1;
                finish(&mut scheduler, &mut state, now, Outcome::Complete);
            }
        }
    }
    assert!(count > 60, "{count} incidents");
    assert!(longest_gap(&turns, now) <= 660, "{turns:?}");
}

/// Twenty databases of one pool get a new incident at every poll. Follow-ups may use at most a fifth of the time.
#[test]
fn a_storm_in_one_pool_leaves_the_polls_on_time_and_follow_ups_a_fifth_of_the_time() {
    const PERIOD: u64 = 300;
    let fleet = FleetInventory {
        targets: (0..20)
            .map(|index| {
                let mut target = pools::pool_member(index, "one-pool");
                target.schedules.truncate(3);
                target.schedules[..2].iter_mut().for_each(|poll| poll.every_seconds = PERIOD as u32);
                target
            })
            .collect(),
    };
    let (mut scheduler, mut state) = initialize(&fleet);
    let (mut now, mut used, mut count) = (0, 0, 0);
    let (mut polls, mut histories) = (BTreeMap::<_, Vec<u64>>::new(), vec![]);
    while now < 3_600 {
        now += scheduler.wait(seconds(now)).as_secs_f64().ceil() as u64;
        match reserve(&mut scheduler, &mut state, now) {
            Work::Focused(pending) => {
                (now, used) = (now + 3, used + 3);
                answer(&mut scheduler, &mut state, &pending, now);
            }
            Work::Scheduled(pending) => {
                now += 1;
                finish(&mut scheduler, &mut state, now, Outcome::Complete);
                if matches!(pending.schedule.collection, ScheduledCollection::QueryHistory { .. }) {
                    histories.push(now - 1);
                }
                if matches!(pending.schedule.collection, ScheduledCollection::Activity { .. }) {
                    polls.entry(pending.target.clone()).or_default().push(now - 1);
                    count += 1;
                    let mut new = incident(&fleet, &format!("incident-{count}"), "page-target", now);
                    new.target = pending.target.clone();
                    new.connection = pending.connection.clone();
                    new.family = focus_family_key(&pending.target, "page-target").unwrap();
                    if let FocusEnrollment::Enqueued(update) =
                        scheduler.enqueue_focus(new, seconds(now), wall(now as i64)).unwrap()
                    {
                        persist(&mut scheduler, &mut state, *update);
                    }
                }
            }
        }
    }
    assert_eq!(polls.len(), 20);
    for times in polls.values() {
        assert!(times.windows(2).all(|pair| pair[1] - pair[0] <= PERIOD + 15), "{times:?}");
    }
    assert!(used > 0 && used * 5 <= now, "{used} of {now} seconds");
    assert!(longest_gap(&histories, now) <= 660, "{histories:?}");
}

/// Three databases of one pool, each with two polls every minute, and one new incident. The polls go first, and each of
/// the other five takes a second and two of rest.
#[test]
fn a_small_pool_starts_the_follow_up_seconds_after_the_poll_and_keeps_every_poll_on_time() {
    let mut fleet = FleetInventory { targets: (0..3).map(|index| pools::pool_member(index, "one-pool")).collect() };
    fleet.targets.iter_mut().for_each(|target| target.schedules.truncate(3));
    let (mut scheduler, mut state) = initialize(&fleet);
    let (mut now, mut opened, mut followed) = (0, None, None);
    let mut polls = BTreeMap::<_, Vec<u64>>::new();
    while now < 600 {
        now += scheduler.wait(seconds(now)).as_secs_f64().ceil() as u64;
        match reserve(&mut scheduler, &mut state, now) {
            Work::Focused(pending) => {
                followed = Some(now);
                now += 3;
                finish(&mut scheduler, &mut state, now, Outcome::FocusedComplete { result: result(&pending.key) });
            }
            Work::Scheduled(pending) => {
                let polled = matches!(pending.schedule.collection, ScheduledCollection::Activity { .. });
                if polled {
                    polls.entry(pending.target.clone()).or_default().push(now);
                }
                now += 1;
                finish(&mut scheduler, &mut state, now, Outcome::Complete);
                // The incident belongs to the first database, once every timer has settled into its place.
                if polled && opened.is_none() && now >= 180 && pending.target == fleet.targets[0].id {
                    opened = Some(now);
                    enqueue(&mut scheduler, &mut state, incident(&fleet, "new", "page-target", now), now);
                }
            }
        }
    }
    let late = followed.expect("a follow-up") - opened.expect("an incident");
    assert!(late <= 17, "{late} s after the poll");
    for times in polls.values() {
        assert!(times.len() >= 9 && times.windows(2).all(|pair| pair[1] - pair[0] <= 75), "{times:?}");
    }
}
