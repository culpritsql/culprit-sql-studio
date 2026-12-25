//! The statement that took a lock can be gone in seconds, so the question about it goes before the polls that are due.
use super::super::tests::pools;
use super::*;
use culprit_model::MeasurementScope;

const IN_TIME: u64 = 75;
/// How many databases each pool has.
const POOLS: [&[usize]; 6] = [&[1], &[2], &[3], &[1, 1, 1, 1, 1], &[2, 2, 1], &[3, 3]];

/// Databases with an activity and a deadlock poll every minute, as many in each pool as `pools` says.
fn databases(pools: &[usize]) -> FleetInventory {
    let pool_of = pools.iter().enumerate().flat_map(|(pool, databases)| std::iter::repeat_n(pool, *databases));
    let member = |(index, pool)| {
        let mut target = pools::pool_member(index, &format!("pool-{pool}"));
        target.schedules.truncate(2);
        target
    };
    FleetInventory { targets: pool_of.enumerate().map(member).collect() }
}

/// The first question about a lock wait that a poll of the first database found at `seen`.
fn lock_wait(fleet: &FleetInventory, seed: &str, seen: u64) -> FocusedJob {
    let live = FocusedJob { first_seen_at: Some(wall(seen as i64)), ..job(fleet, seed, "blocking") };
    FocusedJob { before_polls: true, ..live }
}

fn is_activity(work: &Work) -> bool {
    matches!(work, Work::Scheduled(poll) if matches!(poll.schedule.collection, ScheduledCollection::Activity { .. }))
}

#[derive(Default)]
struct Beside {
    /// The time from the end of a poll to the question about what it found, for the first question after a start.
    first_question: Option<u64>,
    /// The longest such time of all later questions.
    later_question: u64,
    /// The longest time from one start of an activity poll to its next, and the same for the deadlock polls.
    gaps: [u64; 2],
    asked: u64,
    /// The most refusals between two deadlock polls of the first database.
    refusals: u32,
}

impl Beside {
    fn longest_gap(&self) -> u64 {
        self.gaps[0].max(self.gaps[1])
    }
}

/// Two hours in which every fifth poll of the first database finds a new lock wait. Each poll takes `poll_takes` seconds
/// and uses 60 ms of CPU, which is 3 seconds of rest.
fn two_hours(pools: &[usize], poll_takes: u64, question_takes: u64) -> Beside {
    replay(pools, [poll_takes, question_takes], 5, false)
}

/// The server refuses the questions for its load or answers them. It lets every deadlock poll go on.
fn replay(pools: &[usize], [poll_takes, question_takes]: [u64; 2], finds_every: u32, refused: bool) -> Beside {
    let fleet = databases(pools);
    let (mut scheduler, mut state) = initialize(&fleet);
    let (mut now, mut polled, mut refusals) = (0, 0, 0);
    let mut open: Option<(FocusedJob, Option<u64>)> = None;
    let (mut polls, mut seen) = (BTreeMap::new(), Beside::default());
    while now < 7_200 {
        now += scheduler.wait(seconds(now)).as_secs_f64().ceil() as u64;
        let work = reserve(&mut scheduler, &mut state, now);
        let finds = is_activity(&work);
        match work {
            Work::Focused(question) => {
                let (_, found) = open.as_mut().expect("a lock wait");
                let waited = found.take().map_or(0, |found| now - found);
                if seen.first_question.is_none() {
                    seen.first_question = Some(waited);
                } else {
                    seen.later_question = seen.later_question.max(waited);
                }
                now += question_takes;
                if refused {
                    refusals += 1;
                    let (reason, source_work) = (FocusRetry::Pressure, SourceWorkState::Quiescent);
                    let outcome = Outcome::FocusedRetry { reason, attempt: None, source_work };
                    finish(&mut scheduler, &mut state, now, outcome);
                    continue;
                }
                open = None;
                finish(&mut scheduler, &mut state, now, Outcome::FocusedComplete { result: result(&question.key) });
                let update = scheduler.retire_focused(&question.key, seconds(now), wall(now as i64)).unwrap();
                persist(&mut scheduler, &mut state, update);
            }
            Work::Scheduled(poll) => {
                let gap = &mut seen.gaps[usize::from(!finds)];
                *gap = (*gap).max(polls.insert(poll.key, now).map_or(0, |last| now - last));
                now += poll_takes;
                let cost = ReadCost { cpu_ms: Some(60), ..ReadCost::default() };
                let passed = if finds { vec![] } else { vec![MeasurementScope::Database, MeasurementScope::Server] };
                let load = LoadCheck { refused_by: None, passed };
                scheduler.settle(seconds(now), Outcome::Complete, cost, &load).unwrap();
                save(&mut scheduler, &mut state, now);
                if poll.target != fleet.targets[0].id {
                    continue;
                }
                if !finds {
                    seen.refusals = seen.refusals.max(std::mem::take(&mut refusals));
                    continue;
                }
                polled += 1;
                if polled % finds_every == 0 {
                    // The last wait is over by now.
                    if let Some((last, found)) = open.take() {
                        assert!(refused || found.is_none(), "the last question was never asked");
                        let update = scheduler.cancel_focused(&last.key, seconds(now), wall(now as i64)).unwrap();
                        persist(&mut scheduler, &mut state, update);
                    }
                    seen.asked += 1;
                    let question = lock_wait(&fleet, &format!("wait-{}", seen.asked), now);
                    enqueue(&mut scheduler, &mut state, question.clone(), now);
                    open = Some((question, Some(now)));
                }
            }
        }
    }
    seen
}

/// Nobody knows yet how long such a question takes, so its whole time limit counts. If a poll could then be too late,
/// the polls that are due go first.
#[test]
fn the_first_question_after_a_start_may_wait_for_the_polls_that_are_due() {
    for pools in POOLS {
        for poll_takes in [1, 2] {
            let seen = two_hours(pools, poll_takes, 2);
            let (waited, gap) = (seen.first_question.expect("a question"), seen.longest_gap());
            println!("{pools:?} databases, polls of {poll_takes} s: first question after {waited} s, gap {gap} s");
            assert!(waited < 60, "{pools:?}: {waited} s after the poll, so its database was polled again before");
            assert!(gap <= IN_TIME, "{pools:?}: {gap} s without a poll");
        }
    }
}

#[test]
fn every_later_question_about_a_lock_wait_starts_within_ten_seconds_of_its_poll() {
    let mut longest = 0;
    for pools in POOLS {
        for poll_takes in [1, 2] {
            let seen = two_hours(pools, poll_takes, 2);
            let (waited, gap) = (seen.later_question, seen.longest_gap());
            println!("{pools:?} databases, polls of {poll_takes} s: later questions after {waited} s, gap {gap} s");
            longest = longest.max(waited);
            assert!(seen.asked > 15);
            assert!(gap <= IN_TIME, "{pools:?}: {gap} s without a poll");
        }
    }
    println!("the longest time that a later question waited: {longest} s");
    assert!(longest <= 10, "{longest} s after the poll");
}

/// The questions here may take 12 seconds with their start and their end. One that has taken all of them could make a poll
/// too late, so the polls that are due go first.
#[test]
fn a_question_that_would_make_a_poll_too_late_waits_for_the_polls() {
    for pools in [&[2][..], &[3]] {
        for poll_takes in [1, 2] {
            let seen = two_hours(pools, poll_takes, 12);
            let gap = seen.longest_gap();
            println!(
                "{pools:?} databases, polls of {poll_takes} s, questions of 12 s: after {} s, longest gap {gap} s",
                seen.later_question
            );
            assert!(gap <= IN_TIME, "{pools:?}: {gap} s without a poll");
        }
    }
}

/// After a refusal nobody asks the server for a minute whether its load is lower, and a deadlock poll does that. It reads
/// afterwards what happened in the meantime. An activity poll can't, so it never waits for a load.
#[test]
fn new_lock_waits_that_are_all_refused_cost_a_deadlock_poll_one_rest_at_most() {
    for pools in [&[1][..], &[2], &[3]] {
        for finds_every in [1, 5] {
            let seen = replay(pools, [1, 2], finds_every, true);
            let [activity, deadlocks] = seen.gaps;
            println!(
                "{pools:?} databases, a new wait every {finds_every} polls, all refused: longest gap {activity} s \
                 (activity) and {deadlocks} s (deadlocks), {} refusals in a row",
                seen.refusals
            );
            assert!(seen.asked > 15);
            assert_eq!(seen.refusals, 1, "{pools:?}");
            assert!(activity <= IN_TIME, "{pools:?}: {activity} s without an activity poll");
            assert!(deadlocks <= IN_TIME + 60, "{pools:?}: {deadlocks} s without a deadlock poll");
        }
    }
}

/// What starts first after the second activity poll of a database, which finds these lock waits. The deadlock poll is due
/// by then. The first poll has found one too, so the collector knows how long such a question takes.
fn after_the_second_poll(
    fleet: &FleetInventory,
    waits: impl Fn(u64) -> Vec<FocusedJob>,
    count: usize,
    prepare: impl FnOnce(&mut Scheduler),
) -> Vec<Work> {
    let (mut scheduler, mut state) = initialize(fleet);
    let (mut now, mut polled, mut was_asked) = (0, 0, false);
    while polled < 2 {
        now += scheduler.wait(seconds(now)).as_secs_f64().ceil() as u64;
        match reserve(&mut scheduler, &mut state, now) {
            Work::Focused(question) => {
                was_asked = true;
                let outcome = Outcome::FocusedComplete { result: result(&question.key) };
                finish(&mut scheduler, &mut state, now, outcome);
            }
            work => {
                finish(&mut scheduler, &mut state, now, Outcome::Complete);
                if is_activity(&work) && matches!(work, Work::Scheduled(poll) if poll.target == "0") {
                    polled += 1;
                    if polled == 1 {
                        enqueue(&mut scheduler, &mut state, lock_wait(fleet, "earlier", now), now);
                    }
                }
            }
        }
    }
    assert!(was_asked, "nobody knows how long a question takes");
    for question in waits(now) {
        enqueue(&mut scheduler, &mut state, question, now);
    }
    prepare(&mut scheduler);
    // Every other poll of the pool is due by now, and none is late.
    now += 14;
    let mut order = vec![];
    while order.len() < count {
        let Some(work) = scheduler.take(seconds(now)).unwrap() else { break };
        let update = scheduler.admission_checkpoint(seconds(now), wall(now as i64)).unwrap();
        persist(&mut scheduler, &mut state, update);
        let outcome = match &work {
            Work::Focused(question) => Outcome::FocusedComplete { result: result(&question.key) },
            Work::Scheduled(_) => Outcome::Complete,
        };
        finish(&mut scheduler, &mut state, now, outcome);
        order.push(work);
        now += 2;
    }
    order
}

#[test]
fn nothing_goes_before_a_pool_or_a_database_that_is_held() {
    let fleet = databases(&[2]);
    let next = |prepare: fn(&mut Scheduler)| {
        after_the_second_poll(&fleet, |now| vec![lock_wait(&fleet, "new", now)], 1, prepare).pop()
    };
    assert!(matches!(next(|_| {}), Some(Work::Focused(_))));
    assert!(next(|scheduler| scheduler.hold(["pool-0".to_owned()].into())).is_none());
    let held = next(|scheduler| scheduler.hold_targets(["0".to_owned()].into()));
    assert!(matches!(held, Some(Work::Scheduled(poll)) if poll.target == "1"));
}

/// Two sessions of a database wait for different locks. After each poll only one question goes first.
#[test]
fn only_one_question_goes_before_the_polls_until_its_database_is_polled_again() {
    let fleet = databases(&[1]);
    // Of different kinds, so that the rest between two questions of one kind doesn't decide.
    let family = focus_family_key(&fleet.targets[0].id, "lock-owner").unwrap();
    let waits = |now| {
        let second = lock_wait(&fleet, "second", now);
        let second = FocusedJob { recipe_id: "lock-owner".into(), family: family.clone(), ..second };
        vec![lock_wait(&fleet, "first", now), second]
    };
    let order = after_the_second_poll(&fleet, waits, 3, |_| {});
    let is_question = order.iter().map(|work| matches!(work, Work::Focused(_))).collect::<Vec<_>>();
    assert_eq!(is_question, [true, false, true]);
}
