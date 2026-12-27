//! The first question about a lock wait that a poll has just found doesn't wait for the rest after an expensive poll. The
//! pool rests for as long after the question.
use super::super::tests::{FleetTarget, pools};
use super::*;
use culprit_model::MeasurementScope;

const POOL: &str = "west";
/// A poll for which the server had no plan yet: 12 seconds of rest.
const COLD: ReadCost = ReadCost { statements: 0, bytes: None, cpu_ms: Some(237), logical_reads: None };
/// 3 seconds of rest.
const ANSWER: ReadCost = ReadCost { statements: 0, bytes: None, cpu_ms: Some(60), logical_reads: None };

/// The schedules of `pool_member` by their place.
const ACTIVITY: usize = 0;
const DEADLOCKS: usize = 1;
const SETTINGS: usize = 4;

/// So many databases of one pool, each with these reads.
fn databases(count: usize, reads: &[usize]) -> FleetInventory {
    let member = |index| {
        let target = pools::pool_member(index, POOL);
        let schedules = reads.iter().map(|read| target.schedules[*read].clone()).collect();
        FleetTarget { schedules, ..target }
    };
    FleetInventory { targets: (0..count).map(member).collect() }
}

/// A question about a wait for a lock that a poll of this database found at `seen`.
fn lock_wait(fleet: &FleetInventory, target: usize, recipe: &str, seen: u64) -> FocusedJob {
    let only = FleetInventory { targets: vec![fleet.targets[target].clone()] };
    let live = LiveRequest { before_polls: true, ..seen_waiting(seen as i64) };
    FocusedJob { live: Some(live), ..job(&only, &format!("{target}-{recipe}"), recipe) }
}

/// The scheduler, what it has saved, and the time.
struct Run {
    scheduler: Scheduler,
    state: ScheduleState,
    now: u64,
}

impl Run {
    fn new(fleet: &FleetInventory) -> Self {
        let (scheduler, state) = initialize(fleet);
        Self { scheduler, state, now: 0 }
    }

    /// Starts what may go on next.
    fn start(&mut self) -> Work {
        self.now += self.scheduler.wait(seconds(self.now)).as_secs_f64().ceil() as u64;
        reserve(&mut self.scheduler, &mut self.state, self.now)
    }

    /// It ends after a second.
    fn end(&mut self, outcome: Outcome, cost: ReadCost, load: &LoadCheck) {
        self.now += 1;
        self.scheduler.settle(seconds(self.now), outcome, cost, load).unwrap();
        save(&mut self.scheduler, &mut self.state, self.now);
    }

    /// The next read is an activity poll, and it's expensive.
    fn poll(&mut self) {
        let Work::Scheduled(poll) = self.start() else { panic!("no question is open") };
        assert!(matches!(poll.schedule.collection, ScheduledCollection::Activity { .. }));
        self.end(Outcome::Complete, COLD, &LoadCheck::default());
    }

    fn found(&mut self, question: &FocusedJob) {
        enqueue(&mut self.scheduler, &mut self.state, question.clone(), self.now);
    }

    fn answer(&mut self, question: &FocusedJob) {
        self.end(Outcome::FocusedComplete { result: result(&question.key) }, ANSWER, &LoadCheck::default());
    }

    /// When the next question starts, and what the event says about the rest before it.
    fn asked(&mut self) -> (u64, Option<PoolRest>, FocusedJob) {
        let Work::Focused(question) = self.start() else { panic!("a question comes next") };
        (self.now, self.scheduler.rested(), question)
    }

    /// From when on the pool lets short reads, other questions and long reads start.
    fn rests_until(&self) -> [Duration; 3] {
        let pool = &self.scheduler.resources[POOL];
        [pool.batch_due, pool.focus_due, pool.due]
    }
}

#[test]
fn a_question_starts_two_seconds_after_an_expensive_poll_and_the_other_reads_no_earlier_than_before() {
    let around = |before_polls: bool| {
        let fleet = databases(1, &[ACTIVITY, SETTINGS]);
        let mut run = Run::new(&fleet);
        run.poll();
        let found = run.now;
        let mut question = lock_wait(&fleet, 0, "blocking", found);
        question.live.as_mut().unwrap().before_polls = before_polls;
        run.found(&question);
        let (asked, rest, _) = run.asked();
        run.answer(&question);
        let until = run.rests_until();
        let Work::Scheduled(settings) = run.start() else { panic!("the background read is next") };
        assert_eq!(settings.schedule.id, fleet.targets[0].schedules[1].id);
        assert_eq!(run.scheduler.rested().map(|rest| rest.postponed_ms), Some(0));
        ((asked - found, rest.unwrap()), (until, run.now - found))
    };
    // It's the same question, but one that waits for the whole rest.
    let (whole, others) = around(false);
    assert_eq!(whole, (12, PoolRest { ms: 12_000, postponed_ms: 0, reason: RestReason::Cpu }));
    assert_eq!(others.1, 12 + 1 + 3);
    let (first, after_it) = around(true);
    assert_eq!(first, (2, PoolRest { ms: 2_000, postponed_ms: 10_000, reason: RestReason::Cpu }));
    assert_eq!(after_it, others, "what is left of the rest comes after the question");
}

/// Of the same database and of another one in the pool that was polled as well.
#[test]
fn only_one_question_of_a_pool_puts_the_rest_off() {
    for (count, second, recipe) in [(1, 0, "lock-owner"), (2, 1, "blocking")] {
        let fleet = databases(count, &[ACTIVITY]);
        let mut run = Run::new(&fleet);
        (0..count).for_each(|_| run.poll());
        let found = run.now;
        run.found(&lock_wait(&fleet, 0, "blocking", found));
        run.found(&lock_wait(&fleet, second, recipe, found));
        let (asked, _, question) = run.asked();
        assert_eq!(asked - found, 2);
        run.answer(&question);
        let (asked, rest, _) = run.asked();
        let rest = rest.map(|rest| rest.postponed_ms);
        assert_eq!((asked - found, rest), (12 + 1 + 3, Some(0)), "{count} databases");
    }
}

/// The source looks at its load right before the question, and it can still refuse it.
#[test]
fn a_refused_question_and_the_next_ones_wait_for_the_load() {
    let fleet = databases(1, &[ACTIVITY]);
    let mut run = Run::new(&fleet);
    run.poll();
    run.found(&lock_wait(&fleet, 0, "blocking", run.now));
    let (_, _, question) = run.asked();
    let (reason, source_work) = (FocusRetry::Pressure, SourceWorkState::Quiescent);
    let refused = busy(MeasurementScope::Database);
    run.end(Outcome::FocusedRetry { reason, attempt: None, source_work }, ReadCost::default(), &refused);
    let refused_at = run.now;
    let removed = run.scheduler.cancel_focused(&question.key, seconds(run.now), wall(run.now as i64)).unwrap();
    persist(&mut run.scheduler, &mut run.state, removed);
    // The next poll finds two other lock waits, and nobody has measured since then that the load is lower.
    run.poll();
    let found = run.now;
    assert!(found < refused_at + 60);
    run.found(&lock_wait(&fleet, 0, "lock-owner", found));
    let looks =
        FocusedJob { live: lock_wait(&fleet, 0, "blocking", found).live, ..job(&fleet, "another wait", "blocking") };
    run.found(&looks);
    let (asked, rest, first) = run.asked();
    assert_eq!(first.key, looks.key, "the source of this kind of question looks at the load again");
    assert!(asked >= refused_at + 60 && asked >= found + 12, "{asked} s, refused at {refused_at} s");
    assert_eq!(rest.map_or(0, |rest| rest.postponed_ms), 0);
    // The other source may look at nothing, so its question waits until this one has found room.
    let room = with_room(&[MeasurementScope::Database]);
    run.end(Outcome::FocusedComplete { result: result(&looks.key) }, ANSWER, &room);
    assert_eq!(run.asked().2.recipe_id, "lock-owner");
}

/// The scheduler knows whose load was too high, but not which one, and not what a question uses. So a poll that is refused
/// again and again keeps every question about its database back, for as long as that goes on.
#[test]
fn today_refused_polls_also_hold_back_a_question_that_its_source_would_let_through() {
    let fleet = databases(1, &[ACTIVITY, DEADLOCKS]);
    let mut run = Run::new(&fleet);
    let refused = busy(MeasurementScope::Database);
    let (mut refusals, mut question) = (0, None);
    while run.now < 1_200 {
        match run.start() {
            Work::Scheduled(poll) if matches!(poll.schedule.collection, ScheduledCollection::Activity { .. }) => {
                run.end(Outcome::Complete, ReadCost::default(), &LoadCheck::default());
                if refusals == 1 && question.is_none() {
                    let found = lock_wait(&fleet, 0, "blocking", run.now);
                    run.found(&found);
                    question = Some(found);
                }
            }
            Work::Scheduled(_) => {
                refusals += 1;
                run.end(Outcome::Pressure, ReadCost::default(), &refused);
            }
            Work::Focused(_) => panic!("it went out after {} s and {refusals} refused polls", run.now),
        }
    }
    let question = question.expect("an activity poll found a wait after the first refusal");
    assert!(refusals >= 15, "{refusals} refused polls");

    // The first poll that measures room lets it go.
    let room = with_room(&[MeasurementScope::Database, MeasurementScope::Server]);
    let asked = loop {
        match run.start() {
            Work::Scheduled(poll) if matches!(poll.schedule.collection, ScheduledCollection::Activity { .. }) => {
                run.end(Outcome::Complete, ReadCost::default(), &LoadCheck::default());
            }
            Work::Scheduled(_) => run.end(Outcome::Complete, ReadCost::default(), &room),
            Work::Focused(asked) => break asked,
        }
    };
    assert_eq!(asked.key, question.key);
    assert!(run.now < 1_200 + 2 * 75, "{} s", run.now);
}

/// Nobody knows whether the read before it still runs.
#[test]
fn a_question_waits_for_unconfirmed_work_in_its_pool() {
    let fleet = databases(1, &[ACTIVITY]);
    let mut run = Run::new(&fleet);
    run.poll();
    run.found(&lock_wait(&fleet, 0, "blocking", run.now));
    run.scheduler.hold([POOL.to_owned()].into());
    let on_time = seconds(run.now + 2);
    assert!(run.scheduler.take(on_time).unwrap().is_none());
    run.scheduler.hold(BTreeSet::new());
    assert!(matches!(run.scheduler.take(on_time).unwrap(), Some(Work::Focused(_))));

    // After the poll that found the wait, the next one can fail.
    for (outcome, wait) in [(Outcome::Complete, 2), (Outcome::Failed, 60)] {
        let fleet = databases(1, &[ACTIVITY, DEADLOCKS]);
        let mut run = Run::new(&fleet);
        run.poll();
        let found = run.now;
        let Work::Scheduled(_) = run.start() else { panic!("the deadlock poll is due") };
        run.end(outcome, ReadCost::default(), &LoadCheck::default());
        run.found(&lock_wait(&fleet, 0, "blocking", found));
        assert_eq!(run.scheduler.wait(seconds(run.now)), seconds(wait));
    }
}

/// The rest that a question put off is longer than what the next poll needs. The collector stops while that poll runs, or
/// during the question.
#[test]
fn a_restart_keeps_the_rest_that_was_put_off() {
    let fleet = databases(1, &[ACTIVITY]);
    let mut run = Run::new(&fleet);
    assert!(matches!(run.start(), Work::Scheduled(_)));
    run.end(Outcome::Complete, ReadCost { cpu_ms: Some(1_200), ..COLD }, &LoadCheck::default());
    let found = run.now;
    let question = lock_wait(&fleet, 0, "blocking", found);
    run.found(&question);
    let restored = |run: &Run| {
        let mut resumed = Scheduler::new(&fleet, "one").unwrap();
        resumed.restore(run.state.clone(), Duration::ZERO, wall(run.now as i64)).unwrap();
        resumed
    };
    assert_eq!(run.asked().1.map(|rest| rest.postponed_ms), Some(58_000));
    restored(&run);
    run.answer(&question);
    let ended = run.now;
    let left = |until: Duration| until - seconds(ended);
    assert_eq!(run.rests_until().map(left), [3 + 58, 60 + 58, 60 + 58].map(seconds));
    let resumed = restored(&run);
    let pool = &resumed.resources[POOL];
    assert_eq!([pool.batch_due, pool.question_rests_until, pool.due], [3 + 58, 3 + 58, 60 + 58].map(seconds));
    assert!(matches!(run.start(), Work::Scheduled(_)), "the next poll");
    let [rests_until, ..] = run.rests_until();
    assert_eq!(rests_until, seconds(ended + 3 + 58));
    assert!(seconds(run.now) < rests_until, "it started at {} s", run.now);
    restored(&run);
}
