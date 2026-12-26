//! Who goes first in a pool that is or was full.
use super::*;
use culprit_model::MeasurementScope;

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
pub(super) fn pool(databases: usize, other_reads: usize) -> FleetInventory {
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

/// What the server measured before it let a read go on.
fn measured() -> LoadCheck {
    LoadCheck { refused_by: None, passed: vec![MeasurementScope::Database, MeasurementScope::Server] }
}

/// How long it takes from the last refusal for lack of room until the first read that nobody refuses.
fn back_after(databases: usize, other_reads: usize, polls_refused: bool, restarts: bool) -> Duration {
    let case = format!("{databases} databases, polls refused: {polls_refused}, restarts: {restarts}");
    let fleet = pool(databases, other_reads);
    let (mut scheduler, mut state) = initialize(&fleet);
    let (mut now, mut tries) = (0, Vec::new());
    loop {
        assert!(now < 12 * HOUR, "{case}: not back after {} hours", (now - FULL.end) / HOUR);
        let wait = scheduler.wait(seconds(now)).as_secs();
        if restarts && wait > 30 {
            now += wait / 2;
            scheduler = Scheduler::new(&fleet, "one").unwrap();
            scheduler.restore(state.clone(), seconds(now), wall(now as i64)).unwrap();
        }
        now += scheduler.wait(seconds(now)).as_secs();
        let work = reserve(&mut scheduler, &mut state, now);
        let is_full = FULL.contains(&now);
        let outcome = match (is_full, is_poll(&work) == polls_refused) {
            (true, _) => Outcome::Pressure,
            (false, true) => Outcome::ReadUnavailable,
            (false, false) if now >= FULL.end => {
                let gaps = tries.windows(2).map(|pair: &[u64]| pair[1] - pair[0]);
                assert!(gaps.clone().all(|gap| (60..=62).contains(&gap)), "{case}: {:?}", gaps.collect::<Vec<_>>());
                return seconds(now - FULL.end);
            }
            (false, false) => Outcome::Complete,
        };
        if is_full {
            tries.push(now);
        }
        now += 1;
        // An activity poll asks for no load.
        let is_measured = matches!(outcome, Outcome::Complete) && !is_poll(&work);
        let load = if is_measured { measured() } else { LoadCheck::default() };
        settle(&mut scheduler, &mut state, now, outcome, &load);
    }
}

/// The login has rights in its database only, or it can't even read the activity. Without a good poll the other reads
/// end their rest first.
#[test]
fn a_pool_that_was_full_is_asked_once_a_minute_and_is_back_whichever_reads_are_refused() {
    for (databases, other_reads) in [(2, 1), (5, 3)] {
        for (polls_refused, restarts) in [(false, false), (false, true), (true, false), (true, true)] {
            let back = back_after(databases, other_reads, polls_refused, restarts);
            let limit = if polls_refused { MAX_FAILURE_DELAY } else { RESOURCE_GAP } + seconds(2);
            assert!(back <= limit, "{databases} databases were back after {back:?}, polls refused: {polls_refused}");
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
    let turns = |count: usize, other: fn() -> Outcome, scheduler: &mut Scheduler, state: &mut ScheduleState| {
        let turn = |_| {
            let at = now.get() + scheduler.wait(seconds(now.get())).as_secs();
            now.set(at + 1);
            let work = reserve(scheduler, state, at);
            let (reason, source_work) = (FocusRetry::Pressure, SourceWorkState::Quiescent);
            let pressed = Outcome::FocusedRetry { reason, attempt: None, source_work };
            let (turn, outcome) = match &work {
                Work::Focused(_) => ("investigation", pressed),
                work if is_poll(work) => ("poll", Outcome::Complete),
                _ => ("other", other()),
            };
            finish(scheduler, state, at + 1, outcome);
            turn
        };
        (0..count).map(turn).collect::<Vec<_>>()
    };
    assert_eq!(turns(3, || Outcome::Complete, &mut scheduler, &mut state), ["poll", "other", "poll"]);
    enqueue(&mut scheduler, &mut state, job(&fleet, "waits", "page-target"), now.get());
    // From now on the pool rests for 15 minutes after each refusal.
    for _ in 0..10 {
        let pool = scheduler.resources.get_mut("shared").unwrap();
        pool.learn(OutcomeKind::Pressure, &LoadCheck::default(), background("db-0"), seconds(now.get()));
    }
    // Each rest ends once between two polls. A refused question gives way to a read that the pool owes a turn, and only
    // once.
    let full = turns(9, || Outcome::Pressure, &mut scheduler, &mut state);
    let expected =
        ["investigation", "poll", "other", "poll", "investigation", "poll", "other", "poll", "investigation"];
    assert_eq!(full, expected);
}

/// What a pool has no room for. It always has some for the polls.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Refused {
    Questions,
    AllButPolls,
}

/// When each kind of read had its turns in two hours. A question about a request that waits for memory is open all the
/// time, or another one after each poll. The collector can also restart every half hour.
fn beside_refused_questions(databases: usize, refused: Refused, is_new: bool, restarts: bool) -> Turns {
    let mut fleet = pool(databases, 1);
    let history = ScheduledCollection::QueryHistory { lookback_seconds: 86_400, reconcile_seconds: 7_200 };
    for target in &mut fleet.targets {
        target.schedules[0].every_seconds = 60;
        target.schedules[1].every_seconds = 300;
        target.schedules.push(FleetSchedule { collection: history.clone(), ..short("history", 300, None) });
    }
    let (mut scheduler, mut state) = initialize(&fleet);
    let question = |at: u64| FocusedJob {
        live: Some(seen_waiting(at as i64)),
        ..job(&fleet, &format!("waits since {at}"), "page-target")
    };
    let mut open = question(0);
    enqueue(&mut scheduler, &mut state, open.clone(), 0);
    let (mut now, mut turns, mut restarted) = (0, Turns::new(), 0);
    loop {
        now += scheduler.wait(seconds(now)).as_secs_f64().ceil() as u64;
        if now >= 2 * HOUR {
            return turns;
        }
        let work = reserve(&mut scheduler, &mut state, now);
        let (kind, outcome) = match &work {
            Work::Focused(_) => {
                let (reason, source_work) = (FocusRetry::Pressure, SourceWorkState::Quiescent);
                ("question", Outcome::FocusedRetry { reason, attempt: None, source_work })
            }
            work if is_poll(work) => ("poll", Outcome::Complete),
            Work::Scheduled(job) => {
                let kind = if job.schedule.id == "history" { "history" } else { "other" };
                (kind, if refused == Refused::AllButPolls { Outcome::Pressure } else { Outcome::Complete })
            }
        };
        turns.entry(kind).or_default().push(now);
        now += 1;
        // The polls stand for those of deadlocks, whose source looks at the load first.
        let load = if matches!(outcome, Outcome::Complete) { measured() } else { LoadCheck::default() };
        settle(&mut scheduler, &mut state, now, outcome, &load);
        if is_new && kind == "poll" {
            let update = scheduler.cancel_focused(&open.key, seconds(now), wall(now as i64)).unwrap();
            persist(&mut scheduler, &mut state, update);
            open = question(now);
            enqueue(&mut scheduler, &mut state, open.clone(), now);
        }
        if restarts && now >= restarted + HOUR / 2 {
            restarted = now;
            scheduler = Scheduler::new(&fleet, "one").unwrap();
            scheduler.restore(state.clone(), seconds(now), wall(now as i64)).unwrap();
        }
    }
}
type Turns = BTreeMap<&'static str, Vec<u64>>;

/// Twelve minutes, because the pool owes a kind of read a turn after eight of them, and the polls, the refusals and the
/// rests are in between. A read that is refused too takes turns with the others. A restart forgets how long a kind has
/// waited.
#[test]
fn questions_that_are_always_refused_leave_every_kind_of_read_its_turns() {
    for databases in [1, 2] {
        for is_new in [false, true] {
            for (refused, restarts, limit) in [
                (Refused::Questions, false, 720),
                (Refused::Questions, true, 900),
                (Refused::AllButPolls, false, 1_080),
            ] {
                let case = format!("{databases} databases, {refused:?} refused, new: {is_new}, restarts: {restarts}");
                let turns = beside_refused_questions(databases, refused, is_new, restarts);
                for (kind, limit) in [("poll", 75), ("question", 180), ("history", limit), ("other", limit)] {
                    let times = turns.get(kind).unwrap_or_else(|| panic!("{case}: no {kind}"));
                    let gap = first_followups::longest_gap(times, 2 * HOUR);
                    assert!(gap <= limit, "{case}: {gap} s without {kind}");
                }
            }
        }
    }
}

/// The next turns in "west" beside its polls. The other pool is "east", and each has one database. Both owe their other
/// read a turn when it is due, and at that moment "west" gets a new question. Before, the server has refused the last
/// question of a pool, and if `answered` says so it has answered the next try.
fn next_turns(answered: [Option<bool>; 2]) -> Vec<&'static str> {
    // Ten minutes after the first read in "west".
    const DUE: u64 = 604;
    let mut fleet = pool(2, 1);
    for (target, resource) in fleet.targets.iter_mut().zip(["west", "east"]) {
        target.admission_group = resource.into();
        target.schedules[0].every_seconds = 60;
        target.schedules[1].every_seconds = 600;
    }
    let question = |index: usize, seed: &str, at: u64| {
        let mut one = fleet.clone();
        one.targets.swap(0, index);
        FocusedJob { live: Some(seen_waiting(at as i64)), ..job(&one, seed, "page-target") }
    };
    let (mut scheduler, mut state) = initialize(&fleet);
    let mut now = 0;
    // The next turn that isn't a poll's, if it comes before `end`. The server refuses a question or not.
    let mut turn = |scheduler: &mut Scheduler, state: &mut ScheduleState, end: u64, refused: bool| {
        loop {
            now += scheduler.wait(seconds(now)).as_secs_f64().ceil() as u64;
            if now >= end {
                now = end;
                return None;
            }
            let work = reserve(scheduler, state, now);
            now += 1;
            let (turn, outcome) = match &work {
                Work::Focused(_) if refused => {
                    let (reason, source_work) = (FocusRetry::Pressure, SourceWorkState::Quiescent);
                    ("question", Outcome::FocusedRetry { reason, attempt: None, source_work })
                }
                Work::Focused(job) => ("question", Outcome::FocusedComplete { result: result(&job.key) }),
                Work::Scheduled(job) if job.resource == "west" => ("read", Outcome::Complete),
                Work::Scheduled(_) => ("read elsewhere", Outcome::Complete),
            };
            // The source measures its load before it answers a question.
            let answers = matches!(outcome, Outcome::FocusedComplete { .. });
            let passed = if answers { vec![MeasurementScope::Database] } else { vec![] };
            settle(scheduler, state, now, outcome, &LoadCheck { refused_by: None, passed });
            if !is_poll(&work) {
                return Some(turn);
            }
        }
    };
    assert_eq!(turn(&mut scheduler, &mut state, DUE, false), Some("read"));
    assert_eq!(turn(&mut scheduler, &mut state, DUE, false), Some("read elsewhere"));
    for (index, answered) in answered.into_iter().enumerate() {
        let Some(answered) = answered else { continue };
        let earlier = question(index, "earlier", 20);
        enqueue(&mut scheduler, &mut state, earlier.clone(), 20);
        assert_eq!(turn(&mut scheduler, &mut state, DUE, true), Some("question"));
        let update = if answered {
            assert_eq!(turn(&mut scheduler, &mut state, DUE, false), Some("question"));
            scheduler.retire_focused(&earlier.key, seconds(300), wall(300)).unwrap()
        } else {
            scheduler.cancel_focused(&earlier.key, seconds(300), wall(300)).unwrap()
        };
        persist(&mut scheduler, &mut state, update);
    }
    assert_eq!(turn(&mut scheduler, &mut state, DUE, false), None);
    enqueue(&mut scheduler, &mut state, question(0, "new", DUE), DUE);
    // "east" can read while "west" rests.
    let next = [(); 3].map(|()| turn(&mut scheduler, &mut state, u64::MAX, false)).into_iter().flatten();
    next.filter(|turn| *turn != "read elsewhere").collect()
}

#[test]
fn a_new_question_waits_for_one_read_only_in_a_pool_that_refused_the_last_one() {
    // No refusal, one that a good answer followed, and one in the other pool.
    for answered in [[None, None], [Some(true), None], [None, Some(false)]] {
        assert_eq!(next_turns(answered)[0], "question", "{answered:?}");
    }
    assert_eq!(next_turns([Some(false), None]), ["read", "question"]);
}

/// The read takes all of its 15 seconds and the server needs a minute of rest after it, which is the longest.
#[test]
fn a_new_question_waits_no_longer_than_one_read_and_the_rest_after_it() {
    let mut fleet = pool(1, 1);
    fleet.targets[0].schedules.remove(0);
    fleet.targets[0].schedules[0].every_seconds = 300;
    let (mut scheduler, mut state) = initialize(&fleet);
    reserve(&mut scheduler, &mut state, 0);
    finish(&mut scheduler, &mut state, 1, Outcome::Complete);
    scheduler.resources.get_mut("shared").unwrap().refused_question = true;
    let question = FocusedJob { live: Some(seen_waiting(1_000)), ..job(&fleet, "new", "page-target") };
    enqueue(&mut scheduler, &mut state, question, 1_000);
    assert!(matches!(reserve(&mut scheduler, &mut state, 1_000), Work::Scheduled(_)));
    let costly = ReadCost { cpu_ms: Some(10_000), ..Default::default() };
    finish_with_cost(&mut scheduler, &mut state, 1_015, Outcome::Complete, costly);
    assert_eq!(scheduler.wait(seconds(1_015)), seconds(60));
    assert!(matches!(reserve(&mut scheduler, &mut state, 1_075), Work::Focused(_)));
}
