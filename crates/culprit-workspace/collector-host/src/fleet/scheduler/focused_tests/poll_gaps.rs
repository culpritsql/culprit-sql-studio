//! A read that finds no opening between the polls starts where every poll behind it is still in time.
use super::super::tests::pools;
use super::*;

const IN_TIME: Duration = Duration::from_secs(75);
const HOUR: u32 = 3_600;

/// Two, two and one databases share three pools. Each has two polls every minute and one large catalog, and nothing has
/// been read yet.
fn shard() -> FleetInventory {
    let member = |(index, pool)| {
        let mut target = pools::pool_member(index, pool);
        let mut catalog = target.schedules.pop().unwrap();
        (catalog.id, catalog.every_seconds) = ("catalog".into(), HOUR);
        catalog.budget = CollectionBudget { total_timeout_ms: 30_000, ..catalog.budget };
        target.schedules.truncate(2);
        target.schedules.push(catalog);
        target
    };
    FleetInventory { targets: ["west", "west", "north", "north", "east"].into_iter().enumerate().map(member).collect() }
}

/// When each poll and the catalog of each database started.
struct Run {
    polls: BTreeMap<String, Vec<Duration>>,
    catalogs: BTreeMap<String, Vec<Duration>>,
}
impl Run {
    /// The longest time from one start of a poll to its next, as long as nobody knows how long a catalog takes, and
    /// once each has been read.
    fn longest_gaps(&self) -> [Duration; 2] {
        let known = self.catalogs.values().map(|starts| starts[0]).max().unwrap() + IN_TIME * 2;
        let gaps = self.polls.values().flat_map(|starts| starts.windows(2));
        let (before, after) = gaps.partition::<Vec<_>, _>(|pair| pair[1] < known);
        [before, after].map(|gaps| gaps.into_iter().map(|pair| pair[1] - pair[0]).max().unwrap())
    }

    fn catalogs_wait_at_most(&self, too_long: u64) {
        for (database, starts) in &self.catalogs {
            let waits = starts.windows(2).map(|pair| pair[1] - pair[0]).collect::<Vec<_>>();
            assert!(waits.iter().all(|wait| *wait <= seconds(u64::from(HOUR) + too_long)), "{database}: {waits:?}");
        }
        assert_eq!(self.catalogs.len(), 5);
    }
}

fn four_hours(poll_takes: u64, catalog_takes: u64) -> Run {
    let run = four_hours_beside(None, poll_takes, catalog_takes);
    run.catalogs_wait_at_most(300);
    run
}

/// `piece` is how long each piece of other work takes that never ends, such as the analysis of a backlog.
fn four_hours_beside(piece: Option<u64>, poll_takes: u64, catalog_takes: u64) -> Run {
    let mut scheduler = Scheduler::new(&shard(), "one").unwrap();
    let (mut now, mut run) = (Duration::ZERO, Run { polls: BTreeMap::new(), catalogs: BTreeMap::new() });
    while now < seconds(u64::from(4 * HOUR)) {
        if let Some(piece) = piece {
            scheduler.look_ahead(now, |_| true, |_| true);
            if scheduler.has_time_for(now, seconds(piece)) {
                now += seconds(piece);
                continue;
            }
        }
        now += scheduler.wait(now);
        let Some(Work::Scheduled(job)) = scheduler.take(now).unwrap() else { panic!("a wait ends with work") };
        now += if job.schedule.id == "catalog" {
            run.catalogs.entry(job.target).or_default().push(now);
            seconds(catalog_takes)
        } else {
            run.polls.entry(job.key).or_default().push(now);
            seconds(poll_takes)
        };
        scheduler.finish(now, Outcome::Complete).unwrap();
    }
    run
}

#[test]
fn a_large_read_leaves_every_poll_in_time() {
    for poll_takes in [1, 2] {
        for catalog_takes in [4, 12, 20, 29] {
            let [first, later] = four_hours(poll_takes, catalog_takes).longest_gaps();
            let case = format!("polls of {poll_takes} s, reads of {catalog_takes} s");
            assert!(later <= IN_TIME, "{case}: {later:?}");
            // The first one of a run may take all of its 30 seconds, which leaves no place to look for.
            let first_limit = if catalog_takes < 29 { IN_TIME } else { seconds(82) };
            assert!(first <= first_limit, "{case}: {first:?} beside the first reads");
        }
    }
}

/// The analysis of a backlog could use all the time between the polls. Then a large read finds no opening and starts
/// anyway in the end, and every poll behind it waits for the whole read.
#[test]
fn other_work_without_an_end_leaves_a_large_read_its_opening() {
    for (poll_takes, catalog_takes) in [(1, 12), (1, 20), (2, 12), (2, 20)] {
        for piece in [1, 5] {
            let run = four_hours_beside(Some(piece), poll_takes, catalog_takes);
            let [first, later] = run.longest_gaps();
            let case = format!("polls of {poll_takes} s, reads of {catalog_takes} s, pieces of {piece} s");
            println!("{case}: {first:?} beside the first reads, then {later:?}");
            assert!(later <= IN_TIME, "{case}: {later:?}");
            // As long as nobody knows how long a read takes, not every opening is long enough for all of its 30 seconds.
            assert!(first <= seconds(82), "{case}: {first:?} beside the first reads");
            run.catalogs_wait_at_most(300);
        }
    }
}

/// Ten polls of 4 s and the rest of their pools fill a whole minute. The large reads still get their turns.
#[test]
fn a_poll_that_has_to_wait_for_a_large_read_never_waits_for_a_second_one() {
    for (catalog_takes, first_limit, limit) in [(4, 80, 75), (12, 85, 75), (20, 95, 75), (29, 105, 105)] {
        let [first, later] = four_hours(4, catalog_takes).longest_gaps();
        assert!(first <= seconds(first_limit), "reads of {catalog_takes} s: {first:?} beside the first reads");
        assert!(later <= seconds(limit), "reads of {catalog_takes} s: {later:?}");
    }
}

/// Of the databases of a pool one has a catalog that is due, and the other a new wait whose question starts in 20 s.
#[test]
fn a_read_that_would_hold_a_question_up_for_longer_than_a_poll_waits_for_it() {
    for (takes, goes_first) in [(5, true), (25, true), (29, false)] {
        let mut fleet = single_target(HOUR);
        fleet.targets[0].schedules = vec![shard().targets.remove(0).schedules.pop().unwrap()];
        let (mut scheduler, mut state) = initialize(&fleet);
        reserve(&mut scheduler, &mut state, 0);
        finish(&mut scheduler, &mut state, takes, Outcome::Complete);
        // Late enough for the pool to owe the read its turn.
        let due = scheduler.jobs[0].due.as_secs() + 700;
        let mut question = job(&fleet, "new", "page-target");
        question.live = Some(seen_waiting(due as i64));
        let key = question.family.clone();
        enqueue(&mut scheduler, &mut state, question, due);
        let family = scheduler.focused_families.get_mut(&key).unwrap();
        family.first_due = seconds(due + 20);
        let work = scheduler.take(seconds(due)).unwrap();
        assert_eq!(matches!(work, Some(Work::Scheduled(_))), goes_first, "a read of {takes} s");
    }
}

/// Two databases with one poll a minute each. The polls hold the slot for `poll_takes` seconds and a question for
/// `question_takes`. Every 20 minutes there is a new wait to ask about. How long each question waits, and the longest gap
/// between two polls.
fn questions_beside(poll_takes: u64, question_takes: u64, pools: [&str; 2]) -> (Vec<u64>, u64) {
    let mut fleet = FleetInventory {
        targets: pools.into_iter().enumerate().map(|(index, pool)| pools::pool_member(index, pool)).collect(),
    };
    fleet.targets.iter_mut().for_each(|target| target.schedules.truncate(1));
    let (mut scheduler, mut state) = initialize(&fleet);
    let (mut now, mut asked, mut waits) = (0, 0, vec![]);
    let (mut polls, mut gap) = (BTreeMap::<String, u64>::new(), 0);
    let mut since_question = 2;
    while waits.len() < 6 {
        assert!(now < 3 * u64::from(HOUR), "polls of {poll_takes} s: only {waits:?}");
        if now >= asked * 1_200 {
            let mut question = job(&fleet, &format!("wait-{asked}"), "page-target");
            question.live = Some(seen_waiting(now as i64));
            enqueue(&mut scheduler, &mut state, question, now);
            asked += 1;
        }
        let wait = scheduler.wait(seconds(now)).as_secs();
        if wait > 0 {
            now += wait.min(5);
            continue;
        }
        match reserve(&mut scheduler, &mut state, now) {
            Work::Focused(_) => {
                assert!(since_question >= 2, "a poll waited for two questions");
                since_question = 0;
                waits.push(now - (asked - 1) * 1_200);
                now += question_takes;
                finish(&mut scheduler, &mut state, now, Outcome::FocusedComplete { result: result(&now.to_string()) });
            }
            Work::Scheduled(poll) => {
                since_question += 1;
                gap = gap.max(polls.insert(poll.key, now).map_or(0, |last| now - last));
                now += poll_takes;
                finish(&mut scheduler, &mut state, now, Outcome::Complete);
            }
        }
    }
    (waits, gap)
}

/// On a slow disk the polls alone take more than the minute that they have.
#[test]
fn a_question_gets_its_turn_also_beside_polls_that_take_all_the_time() {
    for pools in [["west", "east"], ["west", "west"]] {
        for (poll_takes, question_takes, longest_wait) in [(1, 4, 10), (32, 40, 220), (45, 60, 250), (80, 100, 360)] {
            let (waits, gap) = questions_beside(poll_takes, question_takes, pools);
            assert!(waits.iter().all(|wait| *wait <= longest_wait), "polls of {poll_takes} s: {waits:?}");
            // A poll is due a minute after its last one ended. Then it waits for the other poll and the question at most,
            // and for the next other poll, because that one's pool doesn't have to rest after the question.
            let ends_after = poll_takes + 60 + poll_takes + question_takes + poll_takes;
            assert!(gap <= ends_after + ScheduleClass::poll_gap().as_secs(), "polls of {poll_takes} s: {gap} s");
        }
    }
}

fn one_poll() -> FleetInventory {
    let mut target = pools::pool_member(0, "west");
    target.schedules.truncate(1);
    FleetInventory { targets: vec![target] }
}

/// Only what has looked for an opening for two minutes goes before a due poll, and only if it is short.
#[test]
fn a_question_goes_before_a_due_poll_only_after_two_minutes_and_if_it_is_short() {
    for (waited, is_short, goes_first) in [(119, true, false), (120, true, true), (120, false, false)] {
        let fleet = one_poll();
        let (mut scheduler, mut state) = initialize(&fleet);
        baseline(&mut scheduler, &mut state, 0);
        let mut question = job(&fleet, "new", "page-target");
        question.budget.total_timeout_ms = if is_short { 5_000 } else { 31_000 };
        // The poll is due all the time.
        enqueue(&mut scheduler, &mut state, question, 60);
        let work = scheduler.take(seconds(60 + waited)).unwrap().unwrap();
        assert_eq!(matches!(work, Work::Focused(_)), goes_first, "after {waited} s");
    }
}

/// A refused question stays due since it was new. That doesn't bring it before the poll a second time.
#[test]
fn a_question_that_went_before_a_due_poll_lets_it_pass_also_after_a_refusal() {
    let (reason, source_work) = (FocusRetry::Pressure, SourceWorkState::Quiescent);
    let refused = Outcome::FocusedRetry { reason, attempt: None, source_work };
    let failed = Outcome::FocusedRetry { reason: FocusRetry::LocalFailure, attempt: None, source_work };
    for outcome in [refused, failed] {
        let fleet = one_poll();
        let (mut scheduler, mut state) = initialize(&fleet);
        baseline(&mut scheduler, &mut state, 0);
        // The poll is due all the time.
        enqueue(&mut scheduler, &mut state, job(&fleet, "new", "page-target"), 60);
        assert!(matches!(reserve(&mut scheduler, &mut state, 180), Work::Focused(_)));
        finish(&mut scheduler, &mut state, 181, outcome);
        // By now its pool has rested, and the question has looked for an opening for two minutes again.
        assert!(matches!(reserve(&mut scheduler, &mut state, 500), Work::Scheduled(_)));
    }
}

#[test]
fn other_work_waits_for_a_due_poll_and_leaves_the_next_ones_in_time() {
    let mut scheduler = Scheduler::new(&one_poll(), "one").unwrap();
    assert!(!scheduler.has_time_for(Duration::ZERO, Duration::ZERO), "the poll is due");
    scheduler.take(Duration::ZERO).unwrap().unwrap();
    scheduler.finish(seconds(1), Outcome::Complete).unwrap();
    // The next one is due at 61 s, and it may start 75 s after the last one.
    for (now, takes, has_time) in [(1, 74, true), (1, 75, false), (59, 16, true), (59, 17, false), (61, 0, false)] {
        assert_eq!(scheduler.has_time_for(seconds(now), seconds(takes)), has_time, "{takes} s from {now} s on");
    }
    // A poll takes one second, and so may other work that finds no opening.
    for (now, leaves) in [(1, 74), (61, 14), (74, 1), (75, 1), (90, 1)] {
        assert_eq!(scheduler.leaves(seconds(now)), seconds(leaves), "from {now} s on");
    }
    let mut fleet = single_target(HOUR);
    fleet.targets[0].schedules = vec![shard().targets.remove(0).schedules.pop().unwrap()];
    let scheduler = Scheduler::new(&fleet, "one").unwrap();
    assert!(scheduler.has_time_for(Duration::ZERO, seconds(3_000)), "without polls nothing has to wait");
    assert_eq!(scheduler.leaves(Duration::ZERO), Duration::MAX);
}

#[test]
fn a_question_is_there_once_it_could_start_and_has_room() {
    let fleet = single_target(HOUR);
    let (mut scheduler, mut state) = initialize(&fleet);
    baseline(&mut scheduler, &mut state, 0);
    let has = |scheduler: &Scheduler, at, is_allowed: bool, fits: bool| {
        scheduler.has_question(seconds(at), |_| is_allowed, |due| matches!(due, Due::Focused(_)) && fits)
    };
    assert!(!has(&scheduler, 60, true, true));
    let mut question = job(&fleet, "new", "page-target");
    question.live = Some(seen_waiting(60));
    enqueue(&mut scheduler, &mut state, question, 60);
    assert!(has(&scheduler, 60, true, true));
    assert!(!has(&scheduler, 60, false, true) && !has(&scheduler, 60, true, false));
    reserve(&mut scheduler, &mut state, 60);
    finish(&mut scheduler, &mut state, 62, Outcome::FocusedComplete { result: result("answer") });
    assert!(!has(&scheduler, 200, true, true), "it has its answer");
}
