//! A server that is too busy for 18 minutes: who asks whether that is over, how often, and who goes first afterwards.
use super::super::pressure::{Looks, Pressure};
use super::super::tests::pools;
use super::*;
use crate::fleet::admission_state::{Load, RestState};
use culprit_model::LimitedResource::{Cpu, DataReads, LogWrites, MemoryGrants, ServerMemory, Workers};
use culprit_model::MeasurementScope::{self as Scope, Database, Pool, Server};
use culprit_model::error::PressureReading;

const BUSY: std::ops::Range<u64> = 1_200..1_200 + 18 * 60;
const END: u64 = BUSY.end + 1_800;
const LONGEST_GAP: u64 = 75;

fn refused_by(scope: Option<Scope>) -> LoadCheck {
    scope.map_or_else(LoadCheck::default, busy)
}
fn refused_for(scope: Scope, resource: Option<LimitedResource>) -> LoadCheck {
    LoadCheck { refused_by: Some(RefusedBy { scope, resource }), ..LoadCheck::default() }
}

/// One turn of a read.
#[derive(Clone, Debug)]
struct Turn {
    at: u64,
    pool: String,
    target: String,
    schedule: String,
    /// It looked at the load, and that was too high. `refused` says whether it went away then.
    is_busy: bool,
    refused: bool,
    /// Late enough to go whatever the load is.
    goes_anyway: bool,
}

/// Which databases a load concerns, and what the refusal says about it.
#[derive(Clone, Copy)]
struct Busy {
    targets: &'static [&'static str],
    says: Option<Scope>,
}

/// The second in which the next read can start. An opening can end before the next full second.
fn next_start(scheduler: &Scheduler, mut now: u64) -> u64 {
    loop {
        match scheduler.wait(seconds(now)) {
            Duration::ZERO => return now,
            wait => now += wait.as_secs_f64().ceil() as u64,
        }
    }
}

/// Five databases in three pools, "west" with 0 and 1, "north" with 2 and "east" with 3 and 4. Every read but the
/// activity polls asks for the load first. The collector can stop in the middle of a read and start again.
fn replay(busy: Busy, restarts: &[u64]) -> Vec<Turn> {
    let fleet = pools::busy_shard();
    let (mut scheduler, mut state) = initialize(&fleet);
    let (mut now, mut turns, mut restarts) = (0, Vec::new(), restarts.iter().copied().peekable());
    loop {
        now = next_start(&scheduler, now);
        if now >= END {
            return turns;
        }
        let Work::Scheduled(job) = reserve(&mut scheduler, &mut state, now) else { panic!("nothing was enqueued") };
        if restarts.next_if(|at| *at <= now).is_some() {
            now += 20;
            scheduler = Scheduler::new(&fleet, "one").unwrap();
            scheduler.restore(state.clone(), seconds(now), wall(now as i64)).unwrap();
            let resumed = scheduler.resumed_admission_checkpoint(seconds(now), wall(now as i64)).unwrap();
            persist(&mut scheduler, &mut state, resumed.unwrap());
            continue;
        }
        let measures = !matches!(job.schedule.collection, ScheduledCollection::Activity { .. });
        let is_busy = measures && BUSY.contains(&now) && busy.targets.contains(&&*job.target);
        let goes_anyway = scheduler.when_busy() == WhenBusy::GoesAnyway;
        let refused = is_busy && !goes_anyway;
        turns.push(Turn {
            at: now,
            pool: job.resource,
            target: job.target,
            schedule: job.schedule.id,
            is_busy,
            refused,
            goes_anyway,
        });
        let (elapsed, outcome, load) = match refused {
            true => (1, Outcome::Pressure, refused_by(busy.says)),
            false if is_busy => (3, Outcome::Complete, still_too_high(busy.says)),
            false if measures => (3, Outcome::Complete, with_room(&[Database, Server])),
            false => (2, Outcome::Complete, LoadCheck::default()),
        };
        now += elapsed;
        settle(&mut scheduler, &mut state, now, outcome, &load);
    }
}

/// What a read reports that went although this load was too high. If nobody knew the load, it has nothing to report.
fn still_too_high(says: Option<Scope>) -> LoadCheck {
    LoadCheck { high: says.map(|scope| shortage(scope, Cpu, 0)).into_iter().collect(), ..LoadCheck::default() }
}

fn starts(turns: &[Turn], is: impl Fn(&Turn) -> bool) -> Vec<u64> {
    turns.iter().filter(|turn| is(turn)).map(|turn| turn.at).collect()
}
fn gaps(times: &[u64]) -> impl Iterator<Item = u64> {
    times.windows(2).map(|pair| pair[1] - pair[0])
}
fn is_poll(turn: &Turn) -> bool {
    ["live", "deadlocks"].contains(&&*turn.schedule)
}
fn is_a_poll(schedule: &FleetSchedule) -> bool {
    ScheduleClass::for_schedule(schedule) == ScheduleClass::Incident
}

#[test]
fn a_busy_server_is_asked_once_a_minute_and_its_pool_catches_up_as_soon_as_it_has_room() {
    let west = Busy { targets: &["0", "1"], says: Some(Server) };
    // With a restart in the middle, two, and one right before the end.
    for restarts in [vec![], vec![BUSY.start + 400], vec![BUSY.start + 90, BUSY.start + 700], vec![BUSY.end - 30]] {
        let turns = replay(west, &restarts);
        let case = format!("restarts at {restarts:?}");

        // One try a minute in the whole pool, and only by a poll once the first one was refused.
        let refused = turns.iter().filter(|turn| turn.refused).collect::<Vec<_>>();
        let tries = refused.iter().map(|turn| turn.at).collect::<Vec<_>>();
        assert!(tries.len() >= 14, "{case}: {tries:?}");
        assert!(gaps(&tries).all(|gap| gap >= 60), "{case}: {tries:?}");
        assert!(refused[1..].iter().all(|turn| turn.schedule == "deadlocks"), "{case}: {refused:?}");

        // An activity poll keeps its minute, and it's never an extra one.
        for target in ["0", "1", "2", "3", "4"] {
            let activity = starts(&turns, |turn| turn.target == target && turn.schedule == "live");
            assert!(gaps(&activity).all(|gap| gap >= 60), "{case}: {target} {activity:?}");
            let longest = gaps(&activity).max().unwrap();
            // After a restart the pool of the interrupted read waits until that has ended for sure.
            assert!(longest <= if restarts.is_empty() { LONGEST_GAP } else { 200 }, "{case}: {target} {longest}");
        }
        for target in ["2", "3", "4"] {
            let deadlocks = starts(&turns, |turn| turn.target == target && turn.schedule == "deadlocks");
            let longest = gaps(&deadlocks).max().unwrap();
            assert!(longest <= if restarts.is_empty() { LONGEST_GAP } else { 200 }, "{case}: {target} {longest}");
        }

        // Both deadlock polls are back within a minute, one after the other, and before anything else of their pool.
        let after = turns.iter().filter(|turn| turn.pool == "west" && turn.at >= BUSY.end).collect::<Vec<_>>();
        let back = |target| after.iter().find(|turn| turn.schedule == "deadlocks" && turn.target == target).unwrap().at;
        let (first, second) = (back("0").min(back("1")), back("0").max(back("1")));
        // A restart can interrupt a read of this pool. Then it waits until that has ended for sure, and the poll comes first.
        let waited = restarts.last().is_some_and(|at| after[0].at == first && first <= at + 200);
        assert!(first < BUSY.end + 60 + 15 || waited, "{case}: {first}");
        assert!(second <= first + 15, "{case}: {second} after {first}");
        let others = after.iter().filter(|turn| !is_poll(turn)).collect::<Vec<_>>();
        // One that is three periods late doesn't wait until a poll has found room.
        let next = others.iter().find(|turn| !turn.goes_anyway).unwrap();
        // A poll that went past the load itself less than a minute ago isn't due yet.
        let went = |turn: &&Turn| turn.schedule == "deadlocks" && !turn.refused && turn.at < second;
        let later = if back("0") == second { "0" } else { "1" };
        let before = turns.iter().filter(went).rfind(|turn| turn.target == later).unwrap().at;
        assert!(next.at > second || next.at < before + 60, "{case}: {next:?} before {second}, and {before}");
        // No burst: a read of the pool ends, the pool rests, and then comes the next one.
        assert!(after.windows(2).all(|pair| pair[1].at - pair[0].at >= 4), "{case}: {after:?}");
        for target in ["0", "1"] {
            let history = others.iter().find(|turn| turn.schedule == "history" && turn.target == target).unwrap();
            assert!(history.at <= second + 300, "{case}: {history:?}");
            let polls =
                starts(&turns, |turn| turn.target == target && turn.at >= first && turn.schedule == "deadlocks");
            assert!(gaps(&polls).all(|gap| gap <= LONGEST_GAP), "{case}: {polls:?}");
        }
    }
}

#[test]
fn a_busy_database_is_asked_once_a_minute_and_its_neighbour_does_not_wait() {
    let turns = replay(Busy { targets: &["0"], says: Some(Database) }, &[]);
    let refused = starts(&turns, |turn| turn.refused);
    assert!(gaps(&refused).all(|gap| gap >= 60), "{refused:?}");
    // When the poll has waited for three periods itself, it goes on although the load is too high. Then it has looked, too.
    let looked = starts(&turns, |turn| turn.is_busy && (turn.refused || turn.schedule == "deadlocks"));
    assert!(gaps(&looked).all(|gap| gap <= LONGEST_GAP), "{looked:?}");
    // The others go anyway after three periods, and never sooner after the last time.
    let history = starts(&turns, |turn| turn.is_busy && !turn.refused && turn.schedule == "history");
    assert!(history.len() >= 2 && gaps(&history).all(|gap| gap >= 3 * 120), "{history:?}");
    let calm = replay(Busy { targets: &[], says: None }, &[]);
    let neighbours = |turns: &[Turn]| starts(turns, |turn| turn.target == "1" && BUSY.contains(&turn.at)).len();
    // One of its polls less, because the tries of the other one also take their time.
    assert!(neighbours(&turns) + 2 >= neighbours(&calm), "{} instead of {}", neighbours(&turns), neighbours(&calm));
    let polls = starts(&turns, |turn| turn.target == "1" && turn.schedule == "deadlocks");
    assert!(gaps(&polls).all(|gap| gap <= LONGEST_GAP), "{polls:?}");
}

/// The first refusal can concern everybody. A neighbour that can be read shows that it doesn't.
#[test]
fn a_refusal_without_a_measurement_holds_the_whole_pool_only_until_another_database_can_be_read() {
    let turns = replay(Busy { targets: &["0"], says: None }, &[]);
    let refused = starts(&turns, |turn| turn.refused);
    let other = |turn: &Turn| turn.target == "1" && turn.schedule != "live" && turn.at > refused[0];
    let others = starts(&turns, other);
    // Perhaps the same database has the next try as well, and the neighbour has the one after that.
    assert!((60..=2 * LONGEST_GAP).contains(&(others[0] - refused[0])), "{others:?} after {}", refused[0]);
    let calm = starts(&replay(Busy { targets: &[], says: None }, &[]), other);
    let during = |starts: &[u64]| starts.iter().filter(|at| BUSY.contains(at)).count();
    assert!(during(&others) + 5 >= during(&calm), "{others:?} and without a load {calm:?}");
    assert!(gaps(&refused).all(|gap| (60..=LONGEST_GAP).contains(&gap)), "{refused:?}");
}

/// The server is at 90 %. The activity poll is fine, and that says nothing about the load.
#[test]
fn a_good_activity_poll_ends_no_rest_and_a_measured_load_ends_only_its_own() {
    let rests =
        |pressure: &Pressure| pressure.refusals().into_iter().map(|(load, ..)| load.clone()).collect::<Vec<_>>();
    let mut fleet = FleetInventory { targets: (0..2).map(|index| pools::pool_member(index, "west")).collect() };
    fleet.targets.iter_mut().for_each(|target| target.schedules.truncate(3));
    let own = || Load::Database("0".into());
    for (says, measured, left) in [
        (Some(Server), vec![], vec![Load::Server]),
        (Some(Server), vec![Pool], vec![Load::Server]),
        (Some(Server), vec![Database, Server], vec![]),
        (Some(Pool), vec![Database, Server], vec![Load::Pool]),
        (Some(Pool), vec![Pool, Server], vec![]),
        (Some(Database), vec![Pool, Server], vec![own()]),
        (Some(Database), vec![Database, Server], vec![]),
        (None, vec![], vec![Load::Unmeasured("0".into())]),
        (None, vec![Server], vec![]),
        (Some(Scope::Node), vec![Server], vec![]),
    ] {
        let mut resource = ResourceAdmission::default();
        resource.learn(OutcomeKind::Pressure, &refused_by(says), background("0"), seconds(10));
        resource.learn(OutcomeKind::Complete, &with_room(&measured), background("0"), seconds(20));
        assert_eq!(rests(&resource.pressure), left, "{says:?} {measured:?}");
    }
    // What another database measured says nothing about this one, but a refusal without a number is its own then.
    for says in [Some(Database), None] {
        let mut resource = ResourceAdmission::default();
        resource.learn(OutcomeKind::Pressure, &refused_by(says), background("0"), seconds(10));
        resource.learn(OutcomeKind::Complete, &with_room(&[Database, Server]), background("1"), seconds(20));
        assert_eq!(rests(&resource.pressure), [own()], "{says:?}");
        let until = |target| resource.pressure.rests_until(background(target));
        assert_eq!((until("0"), until("1")), (seconds(70), seconds(0)));
        resource.learn(OutcomeKind::Pressure, &refused_by(None), background("0"), seconds(70));
        assert_eq!(resource.pressure.refusals().first(), Some(&(&own(), None, 2)), "{says:?}");
    }

    let (mut scheduler, mut state) = initialize(&fleet);
    let (mut now, mut activity) = (0, 0);
    while now < 1_000 {
        now = next_start(&scheduler, now);
        let Work::Scheduled(job) = reserve(&mut scheduler, &mut state, now) else { panic!("nothing was enqueued") };
        // Nothing has room again. A read can only be three periods late.
        let goes = scheduler.when_busy() == WhenBusy::GoesAnyway;
        assert!(goes || now <= 300 || job.schedule.id != "history", "a background read at {now}");
        now += 1;
        if job.schedule.id == "live" {
            activity += 1;
            settle(&mut scheduler, &mut state, now, Outcome::Complete, &LoadCheck::default());
        } else if goes {
            settle(&mut scheduler, &mut state, now, Outcome::Complete, &still_too_high(Some(Server)));
        } else {
            settle(&mut scheduler, &mut state, now, Outcome::Pressure, &refused_by(Some(Server)));
        }
    }
    assert!(activity >= 30, "{activity}");
}

#[test]
fn a_refused_read_has_not_failed_and_stays_due_since_then() {
    let fleet = FleetInventory { targets: vec![pools::pool_member(0, "west")] };
    let (mut scheduler, mut state) = initialize(&fleet);
    for at in 0..3 {
        let Work::Scheduled(job) = reserve(&mut scheduler, &mut state, at * 100) else { panic!("no question") };
        let index = scheduler.static_index(&job.key).unwrap();
        let before = scheduler.jobs[index].clone();
        settle(&mut scheduler, &mut state, at * 100 + 1, Outcome::Pressure, &refused_by(Some(Server)));
        let after = &scheduler.jobs[index];
        assert_eq!((after.failures, after.due, after.protected_deadline), (0, before.due, before.protected_deadline));
        assert_eq!(after.attempts, before.attempts + 1);
        assert_eq!(state.jobs[&job.key].failures, 0);
    }
}

/// Perhaps the source refuses only one of them.
#[test]
fn a_refused_read_lets_the_others_of_its_pool_go_first() {
    let mut fleet = full_pool::pool(2, 1);
    fleet.targets.iter_mut().for_each(|target| drop(target.schedules.remove(0)));
    let (mut scheduler, mut state) = initialize(&fleet);
    let (mut now, mut turns) = (100, Vec::new());
    // They are first not late yet, then late, and after the long rests their pool owes them a turn.
    for _ in 0..10 {
        now = next_start(&scheduler, now);
        let Work::Scheduled(job) = reserve(&mut scheduler, &mut state, now) else { panic!("nothing was enqueued") };
        turns.push(job.target);
        now += 1;
        settle(&mut scheduler, &mut state, now, Outcome::Pressure, &refused_by(None));
    }
    assert!(turns.windows(2).all(|pair| pair[0] != pair[1]), "{turns:?}");
}

#[test]
fn every_load_rests_longer_after_each_refusal_and_a_failed_try_is_repeated_in_a_minute() {
    let mut resource = ResourceAdmission::default();
    let mut now = 0;
    for rest in [60, 120, 240, 480, 900, 900] {
        resource.learn(OutcomeKind::Pressure, &refused_by(Some(Server)), background("0"), seconds(now));
        assert_eq!(resource.pressure.rests_until(background("1")), seconds(now + rest));
        now += rest;
    }
    let poll = |pool: &ResourceAdmission, has_load_check| {
        let fleet = FleetInventory { targets: vec![pools::pool_member(0, "west")] };
        let mut poll = Scheduler::new(&fleet, "one").unwrap().jobs.remove(1);
        // Not late, so it doesn't go past the load.
        (poll.has_load_check, poll.due) = (has_load_check, seconds(100_000));
        poll.load_allows_at(&pool.pressure)
    };
    // A poll that failed shows nothing. One that asks for no load has nothing to do with it, and neither has a read that
    // never started.
    let until = resource.pressure.rests_until(background("0"));
    let failures = [OutcomeKind::LocalFailure, OutcomeKind::NotReady, OutcomeKind::Stopped];
    for kind in failures {
        now += 100;
        resource.learn(kind, &LoadCheck::default(), AskedRead { is_poll: true, ..background("0") }, seconds(now));
        assert_eq!((poll(&resource, true), poll(&resource, false)), (seconds(now + 60), Duration::ZERO));
        let unchecked = AskedRead { is_poll: true, has_check: false, ..background("0") };
        resource.learn(kind, &LoadCheck::default(), unchecked, seconds(now + 10));
        resource.learn(OutcomeKind::NotStarted, &LoadCheck::default(), background("0"), seconds(now + 10));
        assert_eq!(poll(&resource, true), seconds(now + 60));
        assert_eq!(resource.pressure.rests_until(background("0")), until);
    }
    // After any other read that failed, the next one rests as long as after the last refusal.
    for kind in failures {
        now += 600;
        resource.learn(kind, &LoadCheck::default(), background("0"), seconds(now));
        assert_eq!(resource.pressure.rests_until(background("1")), seconds(now + 900));
        assert_eq!(poll(&resource, true), seconds(now + 60));
        assert_eq!(resource.pressure.refusals(), [(&Load::Server, Some(Cpu), 6)]);
    }
}

/// A pool with activity polls only, or an engine without a check of its load.
#[test]
fn a_refusal_long_after_the_last_rest_counts_as_the_first_one_even_if_nothing_measures_the_load() {
    let poll = AskedRead { is_poll: true, has_check: false, ..background("0") };
    for (quiet, rest) in [(0, 240), (900, 240), (901, 60), (100_000, 60)] {
        for restart in [None, Some(200), Some(180 + quiet)] {
            let mut resource = ResourceAdmission::default();
            for refused in [0, 60] {
                resource.learn(OutcomeKind::Pressure, &refused_by(None), poll, seconds(refused));
            }
            assert_eq!(resource.pressure.rests_until(background("0")), seconds(180));
            let (mut again, mut start) = (180 + quiet, 0);
            if let Some(restart) = restart.filter(|at| *at <= again) {
                let saved = resource.pressure.state(seconds(restart)).unwrap();
                let end = |remaining_ms, maximum| {
                    let remaining = Duration::from_millis(remaining_ms);
                    assert!(remaining <= maximum);
                    Ok(remaining)
                };
                // The clock of the new process starts again.
                resource.pressure = Pressure::restore(&saved, Duration::ZERO, end).unwrap();
                (again, start) = (again - restart, restart);
            }
            resource.learn(OutcomeKind::Pressure, &refused_by(None), poll, seconds(again));
            let until = resource.pressure.rests_until(background("0"));
            assert_eq!(until, seconds(again + rest), "{quiet} s after the last rest, restarted at {start}");
        }
    }
}

/// The pool takes no more reads at all, which is no load that somebody measured.
#[test]
fn a_refused_activity_poll_holds_the_others_too_until_one_is_answered() {
    let poll = |target| AskedRead { is_poll: true, has_check: false, ..background(target) };
    let mut resource = ResourceAdmission::default();
    resource.learn(OutcomeKind::Pressure, &refused_by(None), poll("0"), seconds(10));
    let next = |resource: &ResourceAdmission, target| resource.pressure.next_poll(poll(target));
    assert_eq!((next(&resource, "0"), next(&resource, "1")), (seconds(70), seconds(70)));
    // Another database of the same pool is refused, and that counts as the second time.
    resource.learn(OutcomeKind::Pressure, &refused_by(None), poll("1"), seconds(70));
    assert_eq!((next(&resource, "0"), resource.pressure.rests_until(background("0"))), (seconds(130), seconds(190)));
    // The load of one database is counted by itself.
    resource.learn(OutcomeKind::Pressure, &refused_by(Some(Database)), background("2"), seconds(80));
    let own = Load::Database("2".into());
    assert!(resource.pressure.refusals().contains(&(&own, Some(Cpu), 1)), "{:?}", resource.pressure.refusals());
    resource.learn(OutcomeKind::Complete, &LoadCheck::default(), poll("0"), seconds(130));
    assert_eq!((next(&resource, "0"), next(&resource, "1")), (seconds(0), seconds(0)));
    assert_eq!(resource.pressure.next_poll(background("0")), seconds(140));
    assert_eq!(resource.pressure.rests_until(background("0")), seconds(190), "a good activity poll measured no load");
}

#[test]
fn a_restart_neither_shortens_nor_lengthens_nor_forgets_a_rest() {
    let fleet = FleetInventory { targets: (0..2).map(|index| pools::pool_member(index, "west")).collect() };
    let (mut scheduler, mut state) = initialize(&fleet);
    let mut now = 0;
    for says in [Some(Server), Some(Database), None, Some(Pool), Some(Server)] {
        now += scheduler.wait(seconds(now)).as_secs();
        while matches!(reserve(&mut scheduler, &mut state, now), Work::Scheduled(job) if job.schedule.id == "live") {
            settle(&mut scheduler, &mut state, now + 1, Outcome::Complete, &LoadCheck::default());
            now += 1 + scheduler.wait(seconds(now + 1)).as_secs();
        }
        now += 1;
        settle(&mut scheduler, &mut state, now, Outcome::Pressure, &refused_by(says));
    }
    let rests = |scheduler: &Scheduler, since: u64| {
        let pool = &scheduler.resources["west"].pressure;
        // Without what a read may do because it is late. That needs a refusal by the new process first.
        let of = |job: &ScheduledJob<_>| {
            let read = job.asked();
            let until = if read.is_poll { pool.next_poll(read) } else { pool.rests_until(read) };
            (job.has_load_check, until.saturating_sub(seconds(since)))
        };
        (pool.state(seconds(since)).unwrap(), scheduler.jobs.iter().map(of).collect::<Vec<_>>())
    };
    let before = rests(&scheduler, now + 25);
    let of_server = before.0.iter().find(|rest| rest.load == Load::Server).unwrap();
    assert!(before.0.len() >= 3 && of_server.refusals == 2, "{:?}", before.0);
    // The process was away for 25 seconds, and its own clock starts again.
    let mut resumed = Scheduler::new(&fleet, "one").unwrap();
    resumed.restore(state.clone(), Duration::ZERO, wall(now as i64 + 25)).unwrap();
    assert_eq!(rests(&resumed, 0), before);
    // Nobody expects these reads earlier.
    let mut shown = BTreeMap::new();
    resumed
        .visit_restored_retries(Duration::ZERO, |retry| {
            shown.insert((retry.target.to_owned(), retry.schedule.to_owned()), retry.remaining);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        shown[&("0".to_owned(), "history".to_owned())],
        resumed.resources["west"].pressure.rests_until(background("0"))
    );
    assert!(!shown.contains_key(&("0".to_owned(), "live".to_owned())), "{shown:?}");

    // A read that was interrupted says nothing about the load.
    let at = now + scheduler.wait(seconds(now)).as_secs();
    reserve(&mut scheduler, &mut state, at);
    let before = rests(&scheduler, at);
    let mut resumed = Scheduler::new(&fleet, "one").unwrap();
    resumed.restore(state.clone(), Duration::ZERO, wall(at as i64)).unwrap();
    assert_eq!(rests(&resumed, 0), before);

    // A load twice, no refusal, more refusals than reads, a rest that is longer than any, and one that is forgotten too
    // late or before its end.
    let west = |change: fn(&mut Vec<RestState>)| {
        let mut state = state.clone();
        change(&mut state.resources.get_mut("west").unwrap().rests);
        Scheduler::new(&fleet, "one").unwrap().restore(state, Duration::ZERO, wall(at as i64))
    };
    assert!(west(|_| {}).is_ok());
    // The same load for another resource is another rest.
    assert!(west(|rests| rests.push(RestState { resource: Some(LogWrites), ..rests[0].clone() })).is_ok());
    let invalid: [fn(&mut Vec<RestState>); 7] = [
        |rests| rests.push(rests[0].clone()),
        |rests| rests[0].refusals = 0,
        |rests| rests[0].refusals = 1_000,
        |rests| rests[0].next_try_ms = 60_001,
        |rests| rests[0].until_ms = 900_001,
        |rests| rests[0].remembered_ms = 1_800_001,
        |rests| (rests[0].until_ms, rests[0].remembered_ms) = (2, 1),
    ];
    for change in invalid {
        assert!(west(change).is_err());
    }
}

#[test]
fn a_read_that_may_still_run_stops_even_the_activity_polls_of_a_busy_pool() {
    let fleet = pools::busy_shard();
    let (mut scheduler, mut state) = initialize(&fleet);
    let mut now = 0;
    for _ in 0..12 {
        now = next_start(&scheduler, now);
        let Work::Scheduled(job) = reserve(&mut scheduler, &mut state, now) else { panic!("nothing was enqueued") };
        now += 1;
        let (outcome, load) = match job.resource == "west" && job.schedule.id != "live" {
            true => (Outcome::Pressure, refused_by(Some(Server))),
            false => (Outcome::Complete, LoadCheck::default()),
        };
        settle(&mut scheduler, &mut state, now, outcome, &load);
    }
    scheduler.hold(["west".to_owned()].into());
    let mut others = 0;
    while now < 2_000 {
        now = next_start(&scheduler, now);
        let Work::Scheduled(job) = reserve(&mut scheduler, &mut state, now) else { panic!("nothing was enqueued") };
        assert_ne!(job.resource, "west", "{} at {now}", job.schedule.id);
        others += 1;
        now += 1;
        settle(&mut scheduler, &mut state, now, Outcome::Complete, &with_room(&[Database, Server]));
    }
    assert!(others > 100, "{others}");
}

/// A pool owes its reads a turn after eight minutes, and after ten they go before the polls. A rest alone never makes
/// that much.
#[test]
fn a_rest_alone_brings_no_read_before_the_polls_that_waited_as_well() {
    let mut resource = ResourceAdmission::default();
    let history = pools::history();
    resource.last_reads.record(&history, seconds(100));
    let last = |resource: &ResourceAdmission| resource.last_reads.query_history.plus(Duration::ZERO);
    // The rest of one database doesn't stop the others.
    resource.learn(OutcomeKind::Pressure, &refused_by(Some(Database)), background("0"), seconds(200));
    resource.learn(OutcomeKind::Complete, &with_room(&[Database, Server]), background("0"), seconds(300));
    assert_eq!(last(&resource), seconds(100));
    resource.learn(OutcomeKind::Pressure, &refused_by(Some(Server)), background("0"), seconds(400));
    resource.learn(OutcomeKind::Pressure, &refused_by(Some(Pool)), background("0"), seconds(460));
    resource.learn(OutcomeKind::Complete, &with_room(&[Database, Server]), background("0"), seconds(700));
    assert_eq!(last(&resource), seconds(100), "the pool still rests");
    resource.learn(OutcomeKind::Complete, &with_room(&[Pool]), background("0"), seconds(1_000));
    assert_eq!(last(&resource), seconds(1_000 - 480));
    let mut rest = |last_read, from, until| {
        resource.last_reads.record(&history, seconds(last_read));
        resource.learn(OutcomeKind::Pressure, &refused_by(Some(Server)), background("0"), seconds(from));
        resource.learn(OutcomeKind::Complete, &with_room(&[Server]), background("0"), seconds(until));
        until - last(&resource).as_secs()
    };
    assert_eq!(rest(1_100, 1_110, 1_200), 100, "a short rest changes nothing");
    assert_eq!(rest(1_200, 1_679, 3_000), 480);
    assert_eq!(rest(3_000, 3_500, 4_500), 500, "what it had waited before");
    assert_eq!(rest(5_100, 5_000, 5_200), 100, "a turn during the rest counts");

    // A rest that is forgotten excuses nothing that the reads wait after it.
    for (kind, load, waited) in
        [(OutcomeKind::Pressure, refused_by(Some(Server)), 3_000), (OutcomeKind::Complete, LoadCheck::default(), 3_100)]
    {
        let mut resource = resource.clone();
        resource.last_reads.record(&history, seconds(6_000));
        resource.learn(OutcomeKind::Pressure, &refused_by(Some(Server)), background("0"), seconds(6_010));
        resource.learn(kind, &load, background("0"), seconds(9_000));
        resource.learn(OutcomeKind::Complete, &with_room(&[Server]), background("0"), seconds(9_100));
        assert_eq!(last(&resource), seconds(9_100 - waited));
    }
}

const NOTHING: ReadUse =
    ReadUse { workers: false, data_reads: false, log_writes: false, memory_grants: false, may_run_at_high_cpu: false };
const RESOURCES: [LimitedResource; 6] = [Cpu, ServerMemory, Workers, DataReads, LogWrites, MemoryGrants];

/// What the source of a read measured before that read went on: everything has room, but this.
fn all_but(scope: Scope, full: Option<LimitedResource>) -> LoadCheck {
    let low = RESOURCES.into_iter().filter(|resource| Some(*resource) != full);
    LoadCheck { passed: low.map(|resource| MeasuredLoad { scope, resource }).collect(), ..LoadCheck::default() }
}

/// So the question about a shortage is asked while it lasts, and its answer doesn't let the others make it worse.
#[test]
fn a_pause_holds_only_the_reads_that_add_to_its_resource_and_goes_on_after_the_others() {
    for (scope, full) in [Pool, Server].into_iter().flat_map(|scope| RESOURCES.map(|full| (scope, full))) {
        let mut pool = ResourceAdmission::default();
        pool.learn(OutcomeKind::Pressure, &refused_for(scope, Some(full)), background("0"), seconds(10));
        let frugal = AskedRead { uses: NOTHING, ..background("1") };
        let is_held = NOTHING.adds_to(full);
        let state = |pool: &ResourceAdmission, read| {
            let pressure = &pool.pressure;
            (pressure.rests_until(read), pressure.next_poll(read), pressure.is_high(read))
        };
        assert_eq!(state(&pool, background("1")), (seconds(70), seconds(70), true), "{full:?} of {scope:?}");
        let expected = if is_held { (seconds(70), seconds(70), true) } else { (seconds(0), seconds(0), false) };
        assert_eq!(state(&pool, frugal), expected, "{full:?} of {scope:?}");
        if is_held {
            continue;
        }
        // It goes on, whatever becomes of it, and the others wait as long as before.
        let rest = pool.pressure.state(seconds(30)).unwrap();
        for (kind, load) in [
            (OutcomeKind::Complete, all_but(scope, Some(full))),
            (OutcomeKind::LocalFailure, LoadCheck::default()),
            (OutcomeKind::Stopped, LoadCheck::default()),
        ] {
            pool.learn(kind, &load, frugal, seconds(30));
            assert_eq!(pool.pressure.state(seconds(30)).unwrap(), rest, "{full:?} of {scope:?}");
        }
        // The same load for another resource is another rest, and each ends by itself.
        let other = if full == LogWrites { DataReads } else { LogWrites };
        pool.learn(OutcomeKind::Pressure, &refused_for(scope, Some(other)), background("0"), seconds(80));
        let rests = |pool: &ResourceAdmission| {
            pool.pressure.refusals().into_iter().map(|(_, resource, refusals)| (resource, refusals)).collect::<Vec<_>>()
        };
        let mut both = vec![(Some(full), 1), (Some(other), 1)];
        both.sort();
        assert_eq!(rests(&pool), both, "{full:?} of {scope:?}");
        pool.learn(OutcomeKind::Complete, &all_but(scope, Some(other)), background("0"), seconds(90));
        assert_eq!(rests(&pool), [(Some(other), 1)], "{full:?} of {scope:?}");
        pool.learn(OutcomeKind::Complete, &all_but(scope, None), background("0"), seconds(100));
        assert_eq!(state(&pool, background("0")), (seconds(0), seconds(0), false), "{full:?} of {scope:?}");
    }
}

#[test]
fn a_pause_without_a_known_cause_holds_every_read_until_its_load_is_measured() {
    let frugal = |target| AskedRead { uses: NOTHING, ..background(target) };
    let unknown =
        [LoadCheck::default(), refused_for(Server, None), refused_for(Pool, None), refused_for(Database, None)];
    for unknown in unknown {
        let mut pool = ResourceAdmission::default();
        pool.learn(OutcomeKind::Pressure, &unknown, background("0"), seconds(10));
        assert_eq!(pool.pressure.rests_until(frugal("0")), seconds(70), "{unknown:?}");
        let scope = unknown.refused_by.map_or(Server, |by| by.scope);
        // The next check knows the cause. That is no new shortage, so it counts as the second refusal.
        let mut known = pool.clone();
        known.learn(OutcomeKind::Pressure, &refused_for(scope, Some(Workers)), background("0"), seconds(70));
        assert_eq!(known.pressure.rests_until(frugal("0")), seconds(0), "{unknown:?}");
        assert_eq!(known.pressure.rests_until(background("0")), seconds(190), "{unknown:?}");
        // The other way round, nobody knows any more whether it is still only that. If the server doesn't even say whose
        // load it is, it counts as a new one.
        known.learn(OutcomeKind::Pressure, &unknown, background("0"), seconds(130));
        let rest = if unknown.refused_by.is_some() { 240 } else { 60 };
        assert_eq!(known.pressure.rests_until(frugal("0")), seconds(130 + rest), "{unknown:?}");
        // Or a read of the same database goes on.
        pool.learn(OutcomeKind::Complete, &all_but(scope, Some(Workers)), frugal("0"), seconds(80));
        assert_eq!(pool.pressure.refusals(), [], "{unknown:?}");
    }
    // The number of one database says nothing about why the server refused another one.
    let mut pool = ResourceAdmission::default();
    pool.learn(OutcomeKind::Pressure, &LoadCheck::default(), background("0"), seconds(10));
    pool.learn(OutcomeKind::Pressure, &refused_for(Database, Some(Workers)), background("1"), seconds(20));
    assert_eq!(pool.pressure.rests_until(frugal("1")), seconds(70));
}

/// Otherwise the read would be sent and refused again and again without a rest.
#[test]
fn a_read_that_is_refused_for_what_it_says_it_does_not_add_to_waits_like_for_an_unknown_load() {
    let frugal = AskedRead { uses: NOTHING, ..background("0") };
    let mut pool = ResourceAdmission::default();
    pool.learn(OutcomeKind::Pressure, &refused_for(Server, Some(Workers)), frugal, seconds(10));
    assert_eq!(pool.pressure.refusals(), [(&Load::Server, None, 1)]);
    assert_eq!((pool.pressure.rests_until(frugal), pool.pressure.next_poll(frugal)), (seconds(70), seconds(70)));
}

/// Somebody has to say what keeps the processor busy. That answer isn't worth more load if anything else is short, or
/// if nobody knows what it is.
#[test]
fn the_read_that_explains_a_busy_processor_goes_on_only_while_that_is_the_known_cause() {
    let explains = AskedRead { uses: ReadUse { may_run_at_high_cpu: true, ..ReadUse::EVERYTHING }, ..blind("1") };
    for full in RESOURCES.map(Some).into_iter().chain([None]) {
        let mut pool = ResourceAdmission::default();
        pool.learn(OutcomeKind::Pressure, &refused_for(Server, full), background("0"), seconds(10));
        let rests = pool.pressure.rests_until(explains);
        match full {
            Some(Cpu) => assert_eq!(rests, seconds(0)),
            Some(_) => assert_eq!(rests, seconds(70), "{full:?}"),
            None => assert!(rests > seconds(86_400), "somebody has to measure first"),
        }
        assert_eq!(pool.pressure.rests_until(background("1")), seconds(70), "{full:?}");
    }
    let mut pool = ResourceAdmission::default();
    for full in [Cpu, Workers] {
        pool.learn(OutcomeKind::Pressure, &refused_for(Server, Some(full)), background("0"), seconds(10));
    }
    assert_eq!(pool.pressure.rests_until(explains), seconds(70), "the workers are short as well");
    // Its answer doesn't end the rest of the others, and a refusal of its own makes it wait like them.
    let mut pool = ResourceAdmission::default();
    pool.learn(OutcomeKind::Pressure, &refused_for(Server, Some(Cpu)), background("0"), seconds(10));
    let rest = pool.pressure.state(seconds(30)).unwrap();
    pool.learn(OutcomeKind::Complete, &LoadCheck::default(), explains, seconds(30));
    assert_eq!(pool.pressure.state(seconds(30)).unwrap(), rest);
    let looks = AskedRead { looks: Looks::EVERYWHERE, ..explains };
    pool.learn(OutcomeKind::Pressure, &refused_for(Server, Some(Cpu)), looks, seconds(40));
    assert_eq!(pool.pressure.rests_until(looks), seconds(160), "the second refusal in a row");
}

/// A question whose source looks at nothing before it.
fn blind(target: &str) -> AskedRead<'_> {
    AskedRead { looks: Looks::default(), ..background(target) }
}

/// The rest is over after a minute, but nobody has looked since. Every read uses the processor, and nobody knows what it
/// adds to a load without a number.
#[test]
fn a_question_that_looks_at_nothing_waits_until_another_read_has_found_room() {
    let is_open = |pool: &ResourceAdmission, read| pool.pressure.rests_until(read) > seconds(86_400);
    for scope in [Database, Pool, Server] {
        for full in RESOURCES.map(Some).into_iter().chain([None]) {
            let mut pool = ResourceAdmission::default();
            let refusal = refused_for(scope, full);
            pool.learn(OutcomeKind::Pressure, &refusal, background("0"), seconds(10));
            let waits = full.is_none_or(|full| full == Cpu);
            assert_eq!(is_open(&pool, blind("0")), waits, "{full:?} of {scope:?}");
            assert_eq!(pool.pressure.rests_until(background("0")), seconds(70), "{full:?} of {scope:?}");
            // This one has been refused for the same load by its own source, so it looks again.
            let mut looks = Looks::default();
            looks.learn(&refusal);
            assert_eq!(pool.pressure.rests_until(AskedRead { looks, ..blind("0") }), seconds(70));
            // Also after two hours without a measurement. The next refusal is still about something new.
            pool.learn(OutcomeKind::Complete, &LoadCheck::default(), blind("0"), seconds(7_200));
            assert_eq!(is_open(&pool, blind("0")), waits, "{full:?} of {scope:?}");
            pool.learn(OutcomeKind::Pressure, &refusal, background("0"), seconds(7_300));
            assert_eq!(pool.pressure.rests_until(background("0")), seconds(7_360), "{full:?} of {scope:?}");
            pool.learn(OutcomeKind::Complete, &all_but(scope, None), background("0"), seconds(7_400));
            assert_eq!(pool.pressure.rests_until(blind("0")), seconds(0), "{full:?} of {scope:?}");
        }
    }
    // Where the server itself refused the read, no check can tell when that is over.
    let mut pool = ResourceAdmission::default();
    pool.learn(OutcomeKind::Pressure, &LoadCheck::default(), background("0"), seconds(10));
    assert_eq!(pool.pressure.rests_until(blind("0")), seconds(70));
}

/// What the poll for deadlocks can do for whoever waits.
#[derive(Clone, Copy, Debug, PartialEq)]
enum DeadlockPoll {
    On,
    Off,
    /// It fails before it has looked at any load.
    WithoutItsRight,
    /// As on a SQL Server of its own.
    WithoutACheck,
}

/// No other read has to look at the load for the next hour, and the one that found it is gone with its incident. The
/// result says when somebody looked at that load, and when the question went out.
fn wait_for_room(
    scope: Scope,
    full: Option<LimitedResource>,
    deadlocks: DeadlockPoll,
    somebody_waits: bool,
) -> (Vec<u64>, Option<u64>) {
    // The second one reads the pool itself. The reads of a database look at that database and at its server.
    let mut fleet = FleetInventory { targets: vec![pools::pool_member(0, "west"), pools::pool_member(1, "west")] };
    for target in &mut fleet.targets {
        let is_pool = target.id == "1";
        let is_here = |schedule: &FleetSchedule| match &*schedule.id {
            "live" => !is_pool,
            "deadlocks" => !is_pool && deadlocks != DeadlockPoll::Off,
            id => id == "history",
        };
        target.schedules.retain(is_here);
        target.schedules.iter_mut().filter(|schedule| schedule.id == "history").for_each(|it| it.every_seconds = 3_600);
    }
    let whose = if scope == Pool { "1" } else { "0" };
    let (mut scheduler, mut state) = initialize(&fleet);
    let (mut now, mut is_told, mut looked) = (0, false, vec![]);
    while now < 1_500 {
        now = next_start(&scheduler, now);
        let (outcome, load) = match reserve(&mut scheduler, &mut state, now) {
            Work::Scheduled(read) if read.schedule.id == "live" => (Outcome::Complete, LoadCheck::default()),
            Work::Scheduled(read) if read.schedule.id == "deadlocks" && deadlocks == DeadlockPoll::WithoutItsRight => {
                (Outcome::ReadUnavailable, LoadCheck::default())
            }
            Work::Scheduled(read) if read.schedule.id == "deadlocks" && deadlocks == DeadlockPoll::WithoutACheck => {
                (Outcome::Complete, LoadCheck::default())
            }
            Work::Scheduled(read) if read.target != whose => {
                let measured = if read.target == "1" { all_but(Pool, None) } else { with_room(&[Database, Server]) };
                (Outcome::Complete, measured)
            }
            Work::Scheduled(_) if SHORT.contains(&now) && scheduler.when_busy() == WhenBusy::GoesAnyway => {
                (Outcome::Complete, still_too_high(full.map(|_| scope)))
            }
            Work::Scheduled(_) if SHORT.contains(&now) => {
                looked.push(now);
                (Outcome::Pressure, refused_for(scope, full))
            }
            Work::Scheduled(_) => {
                looked.push(now);
                (Outcome::Complete, all_but(scope, None))
            }
            Work::Focused(_) => return (looked.into_iter().filter(|at| SHORT.start <= *at).collect(), Some(now)),
        };
        now += 1;
        settle(&mut scheduler, &mut state, now, outcome, &load);
        if now >= SHORT.start && !is_told {
            is_told = true;
            let pool = scheduler.resources.get_mut("west").unwrap();
            pool.learn(OutcomeKind::Pressure, &refused_for(scope, full), background(whose), seconds(now));
            if somebody_waits {
                enqueue(&mut scheduler, &mut state, job(&fleet, "workers", "blind"), now);
            }
        }
    }
    (looked.into_iter().filter(|at| SHORT.start <= *at).collect(), None)
}
const SHORT: std::ops::Range<u64> = 300..900;

#[test]
fn while_a_question_waits_for_a_measurement_a_read_that_looks_goes_out_every_minute_also_before_it_is_due() {
    use DeadlockPoll::{Off, On, WithoutACheck, WithoutItsRight};
    for scope in [Database, Server, Pool] {
        for deadlocks in [On, Off, WithoutItsRight, WithoutACheck] {
            for full in [None, Some(Cpu)] {
                let case = format!("{full:?} of {scope:?}, deadlocks {deadlocks:?}");
                let (looked, asked) = wait_for_room(scope, full, deadlocks, true);
                assert!(looked[0] <= SHORT.start + 2 * LONGEST_GAP, "{case}: {looked:?}");
                assert!(gaps(&looked).all(|gap| (59..=2 * LONGEST_GAP).contains(&gap)), "{case}: {looked:?}");
                let (found_room, asked) = (*looked.last().unwrap(), asked.expect(&case));
                assert!(SHORT.end <= found_room && found_room < asked, "{case}: {asked} after {looked:?}");
                assert!(asked <= found_room + 30, "{case}: {asked} after {looked:?}");
            }
        }
    }
    for full in [None, Some(Cpu)] {
        assert_eq!(wait_for_room(Server, full, Off, false), (vec![], None), "nobody needs to know it, {full:?}");
    }
    let (looked, asked) = wait_for_room(Server, Some(Workers), Off, true);
    assert_eq!(looked, [0; 0], "a question goes on after the rest for a load that not every read adds to");
    assert!(asked.unwrap() <= SHORT.start + 90, "{asked:?}");
}

/// The server refused a read without a number, and then another database could be read. So the load is this database's
/// own, also on a server where every read looks only at the server.
#[test]
fn any_measurement_of_a_database_ends_a_wait_whose_cause_nobody_knew() {
    let server = {
        let mut looks = Looks::default();
        looks.learn(&with_room(&[Server]));
        AskedRead { looks, ..blind("0") }
    };
    let mut pool = ResourceAdmission::default();
    let unknown =
        LoadCheck { refused_by: Some(RefusedBy { scope: Scope::Node, resource: None }), ..LoadCheck::default() };
    pool.learn(OutcomeKind::Pressure, &unknown, background("0"), seconds(10));
    for _ in 0..2 {
        assert!(pool.pressure.rests_until(blind("0")) > seconds(86_400));
        assert_eq!(pool.pressure.rests_until(server), seconds(70));
        pool.learn(OutcomeKind::Complete, &with_room(&[Server]), background("1"), seconds(20));
    }
    pool.learn(OutcomeKind::Complete, &with_room(&[Server]), background("0"), seconds(30));
    assert_eq!(pool.pressure.rests_until(blind("0")), seconds(0));
}

/// The incident says it with the words of the read that looked last, and only if one has looked in this run.
#[test]
fn a_question_that_waits_for_a_measurement_says_for_which_load() {
    let mut fleet = FleetInventory { targets: vec![pools::pool_member(0, "west")] };
    fleet.targets[0].schedules.truncate(3);
    let (mut scheduler, mut state) = initialize(&fleet);
    let question = job(&fleet, "workers", "blind");
    enqueue(&mut scheduler, &mut state, question.clone(), 0);
    assert_eq!(scheduler.awaited_load(&question.key), None);
    let known = PressureReading {
        scope: Server,
        resource: Some(Cpu),
        metric: Some("runnable_tasks".into()),
        value: Some(90.0),
        limit: Some(32.0),
        sample_age_seconds: Some(0),
    };
    let unknown = PressureReading::without_sample(Server, None);
    for (full, reading, says) in [
        (Some(Workers), Some(PressureReading { resource: Some(Workers), ..known.clone() }), None),
        (None, None, None),
        (None, Some(unknown.clone()), Some(unknown)),
        (Some(Cpu), None, None),
        (Some(Cpu), Some(known.clone()), Some(known)),
    ] {
        let pool = scheduler.resources.get_mut("west").unwrap();
        pool.pressure = Pressure::default();
        let load = LoadCheck { reading, ..refused_for(Server, full) };
        pool.learn(OutcomeKind::Pressure, &load, background("0"), seconds(1));
        assert_eq!(scheduler.awaited_load(&question.key), says, "{full:?}");
    }
    assert_eq!(scheduler.awaited_load("another"), None);
}

/// Both kinds of work go by what the scheduler was told about them, and without that they wait.
#[test]
fn a_read_and_a_question_that_add_nothing_to_a_shortage_go_on_while_the_others_rest() {
    let mut fleet = FleetInventory { targets: vec![pools::pool_member(0, "west")] };
    fleet.targets[0].schedules.truncate(3);
    let resting = |tell: fn(&mut Scheduler)| {
        let (mut scheduler, mut state) = initialize(&fleet);
        let question = job(&fleet, "shortage", "frugal");
        enqueue(&mut scheduler, &mut state, question.clone(), 0);
        tell(&mut scheduler);
        let pool = scheduler.resources.get_mut("west").unwrap();
        pool.learn(OutcomeKind::Pressure, &refused_for(Server, Some(Workers)), background("0"), seconds(0));
        let read = scheduler.jobs.iter().find(|pending| pending.job.schedule.id == "history").unwrap();
        (scheduler.load_allows_at(read), scheduler.focus_ready_at(&scheduler.focused[&question.key]))
    };
    assert_eq!(resting(|_| {}), (seconds(60), seconds(60)));
    let told = |scheduler: &mut Scheduler| {
        let read = scheduler.periodic_jobs().find(|job| job.schedule.id == "history").unwrap().key.clone();
        scheduler.read_uses(&read, NOTHING).unwrap();
        scheduler.question_uses(BTreeMap::from([("frugal".to_owned(), NOTHING)]));
        assert!(scheduler.read_uses("another", NOTHING).is_err());
    };
    assert_eq!(resting(told), (seconds(0), seconds(0)));
}

fn shortage(scope: Scope, resource: LimitedResource, age: u32) -> PressureReading {
    PressureReading {
        scope,
        resource: Some(resource),
        metric: Some("measured".into()),
        value: Some(95.0),
        limit: Some(80.0),
        sample_age_seconds: Some(age),
    }
}

#[test]
fn an_exempt_read_defers_only_other_reads_that_would_add_to_a_recent_shortage() {
    let mut pool = ResourceAdmission::default();
    let check = LoadCheck {
        high: vec![shortage(Database, DataReads, 4), shortage(Pool, Workers, 18), shortage(Server, LogWrites, 65)],
        ..LoadCheck::default()
    };
    let frugal = AskedRead { uses: NOTHING, ..background("0") };
    pool.learn(OutcomeKind::Complete, &check, frugal, seconds(10));
    assert_eq!(pool.pressure.rests_until(frugal), Duration::ZERO);
    let same = background("0");
    assert_eq!(pool.pressure.rests_until(same), seconds(66));
    assert_eq!(pool.pressure.rests_until(background("1")), seconds(52));
    let only_log = AskedRead { uses: ReadUse { log_writes: true, ..NOTHING }, ..same };
    assert_eq!(pool.pressure.rests_until(only_log), Duration::ZERO);
    assert_eq!(pool.pressure.next_poll(AskedRead { is_poll: true, ..same }), Duration::ZERO);
    assert!(pool.pressure.state(seconds(11)).unwrap().is_empty());
    assert!(pool.pressure.refusals().is_empty());
    pool.learn(OutcomeKind::Complete, &LoadCheck::default(), frugal, seconds(52));
    assert_eq!(pool.pressure.rests_until(background("1")), Duration::ZERO);
    assert_eq!(pool.pressure.rests_until(same), seconds(66));
    pool.learn(OutcomeKind::Complete, &LoadCheck::default(), frugal, seconds(66));
    assert_eq!(pool.pressure.rests_until(same), Duration::ZERO);
}

#[test]
fn secondary_shortages_never_change_a_refusal_or_survive_a_canceled_read() {
    let held = background("0");
    let worker_only = AskedRead { uses: ReadUse { workers: true, ..NOTHING }, ..held };
    let mut pool = ResourceAdmission::default();
    let check = LoadCheck {
        high: vec![shortage(Server, Workers, 0), shortage(Database, DataReads, 10)],
        ..refused_for(Server, Some(Workers))
    };
    pool.learn(OutcomeKind::Stopped, &check, held, seconds(1));
    assert_eq!(pool.pressure.rests_until(held), Duration::ZERO);
    pool.learn(OutcomeKind::Pressure, &check, held, seconds(5));
    let io = AskedRead { uses: ReadUse { data_reads: true, ..NOTHING }, ..held };
    assert_eq!(pool.pressure.rests_until(worker_only), seconds(65));
    assert_eq!(pool.pressure.rests_until(io), seconds(55));
    assert_eq!(pool.pressure.refusals().len(), 1);
    let low = LoadCheck { passed: vec![MeasuredLoad { scope: Database, resource: DataReads }], ..LoadCheck::default() };
    pool.learn(OutcomeKind::Complete, &low, background("1"), seconds(7));
    assert_eq!(pool.pressure.rests_until(io), seconds(55));
    pool.learn(OutcomeKind::Complete, &low, io, seconds(8));
    assert_eq!(pool.pressure.rests_until(io), Duration::ZERO);
    assert_eq!(pool.pressure.rests_until(worker_only), seconds(65));
    assert_eq!(pool.pressure.refusals(), [(&Load::Server, Some(Workers), 1)]);
}

#[test]
fn a_live_question_cannot_reserve_a_reader_until_the_shortage_has_expired() {
    let fleet = single_target(180);
    let (mut scheduler, mut state) = initialize(&fleet);
    baseline(&mut scheduler, &mut state, 0);
    let mut question = job(&fleet, "live-wait", "statement");
    question.live = Some(LiveRequest { before_polls: true, ..seen_waiting(60) });
    enqueue(&mut scheduler, &mut state, question.clone(), 60);
    let check = LoadCheck { high: vec![shortage(Pool, DataReads, 12)], ..LoadCheck::default() };
    let exempt = AskedRead { uses: NOTHING, ..background(&question.target) };
    scheduler.resources.get_mut(&question.resource).unwrap().learn(OutcomeKind::Complete, &check, exempt, seconds(60));

    assert!(scheduler.take(seconds(107)).unwrap().is_none());
    assert_eq!(scheduler.wait(seconds(107)), seconds(1));
    let Work::Focused(asked) = reserve(&mut scheduler, &mut state, 108) else { panic!("waiting request") };
    assert_eq!(asked.key, question.key);
    // Expiry only allows a fresh check. A refusal from that source still backs the question off.
    let after_check =
        Outcome::FocusedRetry { reason: FocusRetry::Pressure, attempt: None, source_work: SourceWorkState::Quiescent };
    settle(&mut scheduler, &mut state, 109, after_check, &refused_for(Pool, Some(DataReads)));
    assert_eq!(refusals(&state, &question.resource), [1]);
}

/// Every read of the pool "west", whose server never has room again.
#[test]
fn a_server_that_is_always_busy_still_gets_each_scheduled_read_once_that_is_three_periods_late() {
    // With what the check says each time, and a collector that starts again in between.
    for (says, restarts_at) in [(refused_for(Server, Some(Cpu)), None), (refused_for(Server, None), Some(3_000))] {
        let fleet = pools::busy_shard();
        let (mut scheduler, mut state) = initialize(&fleet);
        let (mut now, mut sent, mut restarts_at) = (0, BTreeMap::<_, Vec<u64>>::new(), restarts_at);
        while now < 4 * 3_600 {
            now = next_start(&scheduler, now);
            if restarts_at.take_if(|at| *at <= now).is_some() {
                scheduler = Scheduler::new(&fleet, "one").unwrap();
                scheduler.restore(state.clone(), seconds(now), wall(now as i64)).unwrap();
                now = next_start(&scheduler, now);
            }
            let Work::Scheduled(job) = reserve(&mut scheduler, &mut state, now) else { panic!("nothing was enqueued") };
            let index = scheduler.static_index(&job.key).unwrap();
            let read = &scheduler.jobs[index];
            let late = Moment::ago(read.late_by, read.due).age(seconds(now));
            let period = u64::from(job.schedule.every_seconds);
            let measures = !matches!(job.schedule.collection, ScheduledCollection::Activity { .. });
            let goes = scheduler.when_busy() == WhenBusy::GoesAnyway;
            now += 1;
            let (outcome, load) = match (measures && job.resource == "west", goes) {
                (true, false) => (Outcome::Pressure, says.clone()),
                (true, true) => {
                    assert!(late >= seconds(3 * period), "{} went after {late:?}", job.key);
                    sent.entry((job.target, job.schedule.id, period)).or_default().push(now);
                    // The check of the second case had no number, so the read has nothing to report.
                    let scope = says.refused_by.unwrap();
                    (Outcome::Complete, still_too_high(scope.resource.map(|_| scope.scope)))
                }
                (false, _) if measures => (Outcome::Complete, with_room(&[Database, Server])),
                (false, _) => (Outcome::Complete, LoadCheck::default()),
            };
            settle(&mut scheduler, &mut state, now, outcome, &load);
            assert_eq!(scheduler.jobs[index].has_load_check, measures, "a read that went anyway still has its check");
        }
        for target in &fleet.targets[..2] {
            for schedule in target.schedules.iter().filter(|schedule| {
                !matches!(schedule.collection, ScheduledCollection::Activity { .. }) && schedule.every_seconds <= 480
            }) {
                let period = u64::from(schedule.every_seconds);
                let Some(went) = sent.get(&(target.id.clone(), schedule.id.clone(), period)) else {
                    panic!("{} of {} never went. Only these did: {:?}", schedule.id, target.id, sent.keys())
                };
                let longest = gaps(went).max().unwrap();
                assert!(went[0] <= 4 * period + 900 && longest <= 5 * period + 900, "{} {went:?}", schedule.id);
            }
        }
    }
}

/// One server with one database, and elastic pools with several. Each is busy for hours, so in the end every read is late
/// enough to go anyway.
#[test]
fn after_an_hour_of_load_one_read_at_a_time_goes_past_it_the_latest_first_and_the_server_rests_after_each() {
    for (members, scope) in [(1, Server), (3, Pool), (20, Pool)] {
        let busy_from = 600..600 + 2 * 3_600;
        let mut fleet =
            FleetInventory { targets: (0..members).map(|index| pools::pool_member(index, "busy")).collect() };
        // One collector follows the incidents of so many databases if it polls each of them every five minutes.
        if members == 20 {
            let schedules = fleet.targets.iter_mut().flat_map(|target| &mut target.schedules);
            schedules.filter(|poll| poll.every_seconds == 60).for_each(|poll| poll.every_seconds = 300);
        }
        let (mut scheduler, mut state) = initialize(&fleet);
        let (mut now, mut rested, mut went) = (0, 0, BTreeMap::<_, Vec<u64>>::new());
        let (mut together, mut longest) = (0, BTreeMap::<_, f64>::new());
        loop {
            now = next_start(&scheduler, now);
            if now >= busy_from.end {
                break;
            }
            // How many of its periods each read is late that waits to go past the load, and which of them could start now.
            let (mut late, mut starts) = (BTreeMap::new(), Vec::new());
            let deadlines = scheduler.deadlines(seconds(now), &|_: &FocusedJob| true);
            for read in &scheduler.jobs {
                let pool = &scheduler.resources[&read.job.resource].pressure;
                if read.goes_anyway_at(pool).is_some_and(|at| at <= seconds(now)) {
                    let period = read.job.schedule.every_seconds;
                    let periods = (now - read.due.as_secs()) as f64 / f64::from(period);
                    late.insert(read.job.key.clone(), periods);
                    let longest = longest.entry(period).or_default();
                    *longest = periods.max(*longest);
                }
                let goes = scheduler.when_busy_at(read, seconds(now), &deadlines.past_load) == WhenBusy::GoesAnyway;
                if goes && scheduler.periodic_admission_at(read, seconds(now), &deadlines) == Some(seconds(now)) {
                    starts.push(read.job.key.clone());
                }
            }
            // The questions and the late reads of every pool wait for a poll that is due. One that leaves another read its
            // turn could not start itself, so it holds nobody up.
            let holds_up = scheduler.next_poll_without_turn(&deadlines.past_load).is_some_and(|at| at <= seconds(now));
            let mut polls = scheduler.jobs.iter().filter(|read| is_a_poll(&read.job.schedule));
            assert!(
                !holds_up || polls.any(|poll| scheduler.ready_in_turn_at(poll, &deadlines.past_load) <= seconds(now)),
                "at {now} a poll holds up the others and can't start"
            );
            let Work::Scheduled(job) = reserve(&mut scheduler, &mut state, now) else { panic!("nothing was enqueued") };
            let measures = !matches!(job.schedule.collection, ScheduledCollection::Activity { .. });
            let goes_past = scheduler.when_busy() == WhenBusy::GoesAnyway;
            let (elapsed, cpu_ms, outcome, load) = match (measures && busy_from.contains(&now), goes_past) {
                (true, true) => {
                    assert!(rested <= now, "{} went at {now}, and the last one needs a rest until {rested}", job.key);
                    let latest = starts.iter().map(|key| late[key]).fold(0.0, f64::max);
                    assert!(late[&job.key] >= latest, "{} went at {now} before a later one: {late:?}", job.key);
                    together = together.max(late.len());
                    went.entry((job.target, job.schedule.id)).or_default().push(now);
                    // Ends after a second, and then fifty times its processor time.
                    rested = now + 1 + 5;
                    (1, 100, Outcome::Complete, still_too_high(Some(scope)))
                }
                (true, false) => (1, 5, Outcome::Pressure, busy(scope)),
                (false, _) if measures => (1, 100, Outcome::Complete, with_room(&[Database, Pool, Server])),
                (false, _) => (1, 5, Outcome::Complete, LoadCheck::default()),
            };
            now += elapsed;
            let cost = ReadCost { cpu_ms: Some(cpu_ms), ..ReadCost::default() };
            scheduler.settle(seconds(now), outcome, cost, &load).unwrap();
            save(&mut scheduler, &mut state, now);
        }
        assert!(members == 1 || together > 2, "several reads must have waited for the same turn, not {together}");
        // It goes after three periods, and the others that wait for the same turn cost it less than three more.
        assert!(longest.values().all(|periods| *periods <= 6.0), "{members}: {longest:.1?}");
        for target in &fleet.targets {
            for schedule in target.schedules.iter().filter(|schedule| {
                !matches!(schedule.collection, ScheduledCollection::Activity { .. }) && schedule.every_seconds <= 900
            }) {
                assert!(went.contains_key(&(target.id.clone(), schedule.id.clone())), "{} never went", schedule.id);
            }
        }
    }
}

/// When each read of "west" went past the load, in a run in which its server refuses every read but the activity polls.
/// The first rest after such a refusal ends so many seconds later than it would.
fn refused_past_the_load(fleet: &FleetInventory, until: u64, mut shift: u64) -> BTreeMap<(String, String), Vec<u64>> {
    let (mut scheduler, mut state) = initialize(fleet);
    let (mut now, mut went) = (0, BTreeMap::<_, Vec<u64>>::new());
    loop {
        now = next_start(&scheduler, now);
        if now >= until {
            return went;
        }
        let Work::Scheduled(job) = reserve(&mut scheduler, &mut state, now) else { panic!("nothing was enqueued") };
        let measures = !matches!(job.schedule.collection, ScheduledCollection::Activity { .. });
        let is_refused = measures && job.resource == "west";
        let goes_past = is_refused && scheduler.when_busy() == WhenBusy::GoesAnyway;
        if goes_past {
            went.entry((job.target, job.schedule.id)).or_default().push(now);
        }
        now += 1;
        let (outcome, load) = match (is_refused, measures) {
            (true, _) => (Outcome::Pressure, refused_for(Server, Some(Cpu))),
            (false, true) => (Outcome::Complete, with_room(&[Database, Server])),
            (false, false) => (Outcome::Complete, LoadCheck::default()),
        };
        settle(&mut scheduler, &mut state, now, outcome, &load);
        if goes_past && shift > 0 {
            let rested = seconds(now + 60 + std::mem::take(&mut shift));
            scheduler.resources.get_mut("west").unwrap().pressure.went_past(rested);
        }
    }
}

/// A limit of the server can refuse a read that doesn't ask for the load. The next one would find the same.
#[test]
fn a_server_that_refuses_even_the_reads_that_go_past_its_load_gets_one_a_minute_and_each_has_its_turn() {
    let fleet = pools::busy_shard();
    let went = refused_past_the_load(&fleet, 2 * 3_600, 0);
    let mut all = went.values().flatten().copied().collect::<Vec<_>>();
    all.sort_unstable();
    assert!(all.len() > 60 && gaps(&all).all(|gap| gap >= 60), "{all:?}");
    for target in &fleet.targets[..2] {
        for schedule in target.schedules.iter().filter(|schedule| {
            !matches!(schedule.collection, ScheduledCollection::Activity { .. }) && schedule.every_seconds <= 480
        }) {
            assert!(went.contains_key(&(target.id.clone(), schedule.id.clone())), "{} never had a turn", schedule.id);
        }
    }
}

/// The rest of a pool can end at any moment between two polls, and after each refusal at the same one again. A query
/// history needs a place of 15 seconds, and it has its turn all the same.
#[test]
fn a_long_read_has_its_turn_wherever_the_rest_of_its_pool_ends_between_two_polls() {
    let fleet = pools::busy_shard();
    let [mut history, mut deadlocks] = [0; 2];
    for shift in 0..60 {
        let went = refused_past_the_load(&fleet, 3_600, shift);
        let longest = |schedule: &str| {
            let waits = fleet.targets[..2].iter().map(|target| {
                let turns = went.get(&(target.id.clone(), schedule.to_owned())).cloned().unwrap_or_default();
                gaps(&[&[0], &*turns, &[3_600]].concat()).max().unwrap()
            });
            waits.max().unwrap()
        };
        (history, deadlocks) = (history.max(longest("history")), deadlocks.max(longest("deadlocks")));
    }
    // Two databases have 22 reads in this line, and one goes a minute.
    assert!(history <= 1_000, "a query history waited {history} seconds");
    // This poll runs every minute, and here it waited 509 seconds at most. The server overwrites what it reads in the end.
    assert!(deadlocks <= 600, "a deadlock poll waited {deadlocks} seconds");
}

/// Otherwise it would have the next turn as well, and all others would wait for a minute each time. No poll asks for the load
/// here, so all others rest up to 15 minutes without a new refusal. That doesn't hold them up any longer either.
#[test]
fn a_read_that_found_no_place_in_its_turn_lets_the_others_go_first() {
    let of_pool = |(index, pool)| pools::pool_member(index, pool);
    let mut fleet =
        FleetInventory { targets: [(0, "west"), (1, "west"), (2, "north"), (3, "north")].map(of_pool).into() };
    // Only the polls that wait for no load. The load puts off any other one, and then the time between them changes.
    for target in &mut fleet.targets {
        let is_busy = target.admission_group == "west";
        let is_poll = |read: &FleetSchedule| matches!(read.collection, ScheduledCollection::Activity { .. });
        target.schedules.retain(|read| is_poll(read) || is_busy && read.id != "deadlocks");
        for snapshot in target.schedules.iter_mut().filter(|read| read.id.starts_with("snapshot")) {
            snapshot.every_seconds = 300;
        }
    }
    // These polls leave half a minute twice, and this one needs more than that at once.
    let long = fleet.targets[0].schedules.iter_mut().find(|read| read.id.starts_with("snapshot")).unwrap();
    long.budget.total_timeout_ms = 31_000;
    let long = long.id.clone();
    let (mut scheduler, mut state) = initialize(&fleet);
    for poll in scheduler.jobs.iter_mut().filter(|read| read.job.resource == "north") {
        poll.due += seconds(30);
    }
    let mut now = 0;
    while now < 2 * 3_600 {
        now = next_start(&scheduler, now);
        let Work::Scheduled(job) = reserve(&mut scheduler, &mut state, now) else { panic!("nothing was enqueued") };
        assert!((&*job.target, &job.schedule.id) != ("0", &long), "it found a place at {now}, so this shows nothing");
        let read = &scheduler.jobs[scheduler.static_index(&job.key).unwrap()];
        let late = Moment::ago(read.late_by, read.due).age(seconds(now));
        let late = late.as_secs_f64() / f64::from(job.schedule.every_seconds);
        // After three periods it waits for its turn: at most a round of 60 seconds for the long read, and 3 seconds for each
        // of the 23 others and of the 12 polls in between. That is 1.4 periods of a query history, which has the shortest.
        assert!(late <= 4.4, "{} was {late:.1} of its periods late at {now}", job.schedule.id);
        now += 1;
        let (outcome, load) = match (&job.schedule.collection, scheduler.when_busy()) {
            (ScheduledCollection::Activity { .. }, _) => (Outcome::Complete, LoadCheck::default()),
            (_, WhenBusy::GoesAnyway) => (Outcome::Complete, still_too_high(Some(Pool))),
            (_, WhenBusy::WaitsForRoom) => (Outcome::Pressure, busy(Pool)),
        };
        settle(&mut scheduler, &mut state, now, outcome, &load);
    }
}

#[test]
fn a_read_goes_past_a_busy_server_only_if_a_load_put_it_off_and_never_past_a_refusal_of_the_server_itself() {
    let fleet = FleetInventory { targets: vec![pools::pool_member(0, "west")] };
    let mut read = Scheduler::new(&fleet, "one").unwrap().jobs.remove(0);
    (read.job.schedule, read.has_load_check) = (pools::history(), true);
    let mut pool = ResourceAdmission::default();
    pool.learn(OutcomeKind::Pressure, &busy(Server), background("1"), seconds(1_000));
    let rest = pool.pressure.rests_until(background("0"));
    // It was late for a day when the collector stopped, and the new one began at 1,000. Perhaps there is room by now, so
    // the check comes first. If nobody makes it, the read has its three periods from now on, and the day doesn't count.
    (read.due, read.late_by) = (seconds(1_000), seconds(86_400));
    let after_three = Some(seconds(1_000 + 3 * 120));
    assert_eq!((read.goes_anyway_at(&pool.pressure), read.load_allows_at(&pool.pressure)), (after_three, rest));
    // The last run of the collector was refused, and nobody was in this one.
    let saved = pool.pressure.state(seconds(1_000)).unwrap();
    let before =
        Pressure::restore(&saved, seconds(1_000), |ms, _| Ok(seconds(1_000) + Duration::from_millis(ms))).unwrap();
    assert_eq!((read.goes_anyway_at(&before), read.load_allows_at(&before)), (None, rest));
    // Another read of the same server was refused since then. This one had no try, because the polls keep the rest going.
    pool.learn(OutcomeKind::Pressure, &busy(Server), background("1"), seconds(1_010));
    assert!(read.goes_anyway_at(&pool.pressure).unwrap() <= seconds(1_010));
    // Refused itself, so it has asked, and it may be the one that goes.
    read.refused_at = seconds(1_020);
    assert!(read.load_allows_at(&pool.pressure) <= seconds(1_020));
    // It was late for one period, or not at all.
    read.late_by = seconds(120);
    assert_eq!(read.goes_anyway_at(&pool.pressure), Some(seconds(1_000 + 2 * 120)));
    read.late_by = Duration::ZERO;
    assert_eq!(read.goes_anyway_at(&pool.pressure), Some(seconds(1_000 + 3 * 120)));
    // Nobody was refused since this one was due, because all of them still rest.
    (read.due, read.late_by, read.refused_at) = (seconds(1_100), seconds(86_400), Duration::ZERO);
    assert!(pool.pressure.rests_until(background("0")) > read.due);
    assert_eq!(read.goes_anyway_at(&pool.pressure), Some(seconds(1_100 + 3 * 120)));
    // The rest is over. This one can't look at the load itself, and perhaps no other one does.
    read.due = pool.pressure.rests_until(background("0"));
    assert_eq!(read.goes_anyway_at(&pool.pressure), None);
    read.has_load_check = false;
    assert_eq!(read.goes_anyway_at(&pool.pressure), Some(read.due + seconds(3 * 120)));
    (read.due, read.late_by) = (seconds(1_000), Duration::ZERO);
    (read.refused_at, read.has_load_check) = (seconds(1_010), true);
    // A read that adds nothing to the load that is known doesn't wait for it at all.
    read.uses = ReadUse { may_run_at_high_cpu: true, ..ReadUse::EVERYTHING };
    assert_eq!(read.load_allows_at(&pool.pressure), Duration::ZERO);
    read.uses = ReadUse::EVERYTHING;
    // Nobody has to try again sooner what the server itself refuses.
    pool.learn(OutcomeKind::Pressure, &refused_by(None), background("0"), seconds(1_400));
    let rest = pool.pressure.rests_until(background("0"));
    assert_eq!(rest, seconds(1_460));
    assert_eq!(read.goes_anyway_at(&pool.pressure), Some(rest));
    // Another one went past the load, so the pool rests first.
    pool.pressure.went_past(seconds(1_505));
    assert_eq!(read.goes_anyway_at(&pool.pressure), Some(seconds(1_505)));
    // Without a check that found a load too high there is nothing to go past.
    let mut full = ResourceAdmission::default();
    full.learn(OutcomeKind::Pressure, &refused_by(None), background("1"), seconds(1_010));
    assert_eq!(read.goes_anyway_at(&full.pressure), None);
}
