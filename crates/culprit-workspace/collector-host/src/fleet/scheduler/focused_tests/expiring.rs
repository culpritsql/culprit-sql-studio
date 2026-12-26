//! What a server is about to drop goes before everything but the polls.
use super::super::tests::pools;
use super::*;

const HOUR: u64 = 3_600;
const PERIOD: u32 = 900;

fn samples() -> FleetSchedule {
    FleetSchedule {
        id: "samples".into(),
        collection: ScheduledCollection::ResourceHistory { window_seconds: PERIOD, overlap_seconds: 0 },
        every_seconds: PERIOD,
        ..pools::history()
    }
}

/// One database in each of three pools: one with a poll and its costliest queries, and two with samples.
fn three_pools() -> FleetInventory {
    let poll = FleetSchedule { every_seconds: PERIOD, ..pools::pool_member(0, "").schedules.remove(0) };
    let schedules = [vec![poll, pools::history()], vec![samples()], vec![samples()]];
    let member = |(index, schedules): (usize, _)| FleetTarget {
        schedules,
        ..pools::pool_member(index, &format!("pool-{index}"))
    };
    FleetInventory { targets: schedules.into_iter().enumerate().map(member).collect() }
}

/// From here on everything is due.
const DUE: u64 = 905;

/// Reads everything once, and leaves the costliest queries of the first database for later. The samples of the other two
/// are lost so many seconds after everything is due.
fn everything_is_due(loses_after: [Option<u64>; 2]) -> (FleetInventory, Scheduler, ScheduleState) {
    let fleet = three_pools();
    let (mut scheduler, mut state) = initialize(&fleet);
    for at in [0, 1, 2, 3, 850] {
        let Work::Scheduled(job) = reserve(&mut scheduler, &mut state, at) else { panic!("nothing was enqueued") };
        let is_history = matches!(job.schedule.collection, ScheduledCollection::QueryHistory { .. });
        let more = Outcome::ContinueBatch(NextBatch::TopQueries);
        finish(&mut scheduler, &mut state, at, if is_history { more } else { Outcome::Complete });
    }
    for (target, after) in fleet.targets[1..].iter().zip(loses_after) {
        let [key] = scheduler.keys_of(&target.id).try_into().unwrap();
        scheduler.loses_data_at(&key, after.map(|after| seconds(DUE + after))).unwrap();
    }
    (fleet, scheduler, state)
}

/// The database of each of the next reads, or the question, with so many seconds between two.
fn order(scheduler: &mut Scheduler, state: &mut ScheduleState, step: usize, reads: usize) -> Vec<String> {
    let next = |at| {
        let (name, outcome) = match reserve(scheduler, state, at) {
            Work::Focused(job) => ("question".into(), Outcome::FocusedComplete { result: result(&job.key) }),
            Work::Scheduled(job) => (job.target, Outcome::Complete),
        };
        finish(scheduler, state, at, outcome);
        name
    };
    (DUE..).step_by(step).take(reads).map(next).collect()
}

#[test]
fn what_is_lost_first_goes_first_and_only_a_poll_goes_before_it() {
    for (loses_after, expected) in [
        // Nobody knows how long the servers keep it.
        ([None, None], ["0", "1", "2", "0"]),
        ([Some(1_500), Some(1_200)], ["0", "2", "1", "0"]),
        ([None, Some(1_500)], ["0", "2", "1", "0"]),
        // There is time for more than two tries.
        ([None, Some(2 * u64::from(PERIOD) + 60)], ["0", "1", "2", "0"]),
        // It has just gone, and no hurry brings it back.
        ([None, Some(0)], ["0", "1", "2", "0"]),
    ] {
        let (_, mut scheduler, mut state) = everything_is_due(loses_after);
        assert_eq!(order(&mut scheduler, &mut state, 1, 4), expected, "{loses_after:?}");
    }
}

#[test]
fn one_first_question_goes_before_a_read_that_is_about_to_lose_data_and_no_other_question() {
    let asked = |loses_after, live: &[bool], step| {
        let (fleet, mut scheduler, mut state) = everything_is_due([loses_after, None]);
        for (index, live) in live.iter().enumerate() {
            // Each kind of question has a rest of its own, and an incident has one question at a time.
            let question = job(&fleet, &format!("wait-{index}"), &format!("question-{index}"));
            let live = live.then(|| seen_waiting(DUE as i64 - 1));
            enqueue(&mut scheduler, &mut state, FocusedJob { live, ..question }, DUE - 1);
        }
        order(&mut scheduler, &mut state, step, 3)
    };
    assert_eq!(asked(Some(600), &[true], 5), ["0", "question", "1"]);
    assert_eq!(asked(Some(600), &[true, true], 5), ["0", "question", "1"]);
    // Without anything to lose, the second one goes on.
    assert_eq!(asked(None, &[true, true], 5), ["0", "question", "question"]);
    // One that isn't the first has to rest for a minute, and then it waits for the read too.
    assert_eq!(asked(Some(600), &[false], 62)[..2], ["0", "1"]);
    assert_eq!(asked(None, &[false], 62)[..2], ["0", "question"]);
}

/// Five databases in three pools with everything that is read of them.
fn shard() -> FleetInventory {
    let member = |(index, pool)| {
        let mut target = pools::pool_member(index, pool);
        target.schedules.insert(2, samples());
        target
    };
    FleetInventory { targets: ["west", "west", "north", "north", "east"].into_iter().enumerate().map(member).collect() }
}

struct Runs {
    /// How many reads of samples came after the server had dropped some that nobody had read, and the reads in all.
    lost: usize,
    reads: usize,
    /// The longest time from one start of a poll to its next one in the same run.
    longest_gap: u64,
    /// The longest time from one start of each other schedule to its next one, over all runs. A schedule of a database
    /// that never had a turn counts from the beginning.
    longest_waits: BTreeMap<String, u64>,
}

/// The collector ends every four minutes, for example because its host does, and is back after five seconds.
fn short_runs(runs: u64, is_known: bool) -> Runs {
    const RUN: u64 = 240;
    let fleet = shard();
    let (mut scheduler, mut state) = initialize(&fleet);
    let samples = scheduler.periodic_jobs().filter(|job| job.schedule.id == "samples");
    let mut read_until = samples.map(|job| (job.key.clone(), 0)).collect::<BTreeMap<_, u64>>();
    let mut batches = BTreeMap::<String, u32>::new();
    let mut started = scheduler
        .periodic_jobs()
        .map(|job| (job.key.clone(), (job.schedule.id.clone(), 0)))
        .collect::<BTreeMap<_, _>>();
    let mut seen = Runs { lost: 0, reads: 0, longest_gap: 0, longest_waits: BTreeMap::new() };
    for run in 0..runs {
        let start = run * (RUN + 5);
        if run > 0 {
            scheduler = Scheduler::new(&fleet, "one").unwrap();
            scheduler.restore(state.clone(), seconds(start), wall(start as i64)).unwrap();
            // The host ended the last run in the middle of a read.
            if let Some(update) = scheduler.resumed_admission_checkpoint(seconds(start), wall(start as i64)).unwrap() {
                persist(&mut scheduler, &mut state, update);
            }
        }
        let loses_at = |until: u64| is_known.then(|| seconds(until + HOUR)).filter(|at| seconds(start) < *at);
        for (key, until) in &read_until {
            scheduler.loses_data_at(key, loses_at(*until)).unwrap();
        }
        let mut polls = BTreeMap::new();
        let mut now = start;
        loop {
            now += scheduler.wait(seconds(now)).as_secs_f64().ceil() as u64;
            if now >= start + RUN {
                break;
            }
            let Work::Scheduled(job) = reserve(&mut scheduler, &mut state, now) else { panic!("nobody asked") };
            let (schedule, last) = started.get_mut(&job.key).unwrap();
            let longest = seen.longest_waits.entry(schedule.clone()).or_default();
            *longest = (now - *last).max(*longest);
            *last = now;
            let (takes, outcome) = match job.schedule.collection {
                ScheduledCollection::QueryHistory { .. } => {
                    let batch = batches.entry(job.key.clone()).or_default();
                    *batch += 1;
                    (
                        4,
                        if batch.is_multiple_of(6) {
                            Outcome::More
                        } else {
                            Outcome::ContinueBatch(NextBatch::TopQueries)
                        },
                    )
                }
                ScheduledCollection::Snapshot { .. } => (6, Outcome::Complete),
                ScheduledCollection::ResourceHistory { .. } => (2, Outcome::Complete),
                _ => {
                    let last = polls.insert(job.key.clone(), now).unwrap_or(now);
                    seen.longest_gap = seen.longest_gap.max(now - last);
                    (2, Outcome::Complete)
                }
            };
            if now + takes >= start + RUN {
                break;
            }
            if let Some(until) = read_until.get_mut(&job.key) {
                seen.reads += 1;
                seen.lost += usize::from(*until + HOUR < now);
                *until = now;
            }
            now += takes;
            finish(&mut scheduler, &mut state, now, outcome);
            if let Some(until) = read_until.get(&job.key) {
                scheduler.loses_data_at(&job.key, loses_at(*until)).unwrap();
            }
        }
    }
    let end = runs * (RUN + 5);
    seen.lost += read_until.values().filter(|until| **until + HOUR < end).count();
    for (schedule, last) in started.into_values() {
        let longest = seen.longest_waits.entry(schedule).or_default();
        *longest = (end - last).max(*longest);
    }
    seen
}

#[test]
fn a_collector_that_never_runs_for_long_loses_no_samples_and_reads_no_poll_later() {
    let (before, after) = (short_runs(110, false), short_runs(110, true));
    println!("lost {} of {}, then {} of {}", before.lost, before.reads, after.lost, after.reads);
    println!("longest gaps {} s, then {} s", before.longest_gap, after.longest_gap);
    println!("longest waits {:?}, then {:?}", before.longest_waits, after.longest_waits);
    assert_eq!(after.lost, 0);
    assert!(after.longest_gap <= before.longest_gap.max(75), "{} s", after.longest_gap);
}
