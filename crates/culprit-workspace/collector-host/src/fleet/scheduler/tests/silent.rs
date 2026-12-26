use super::pools::pool_member;
use super::*;

type Starts = BTreeMap<String, Vec<Duration>>;

fn is_poll(job: &Job) -> bool {
    ScheduleClass::for_schedule(&job.schedule) == ScheduleClass::Incident
}

fn pool_of(databases: usize) -> FleetInventory {
    FleetInventory { targets: (0..databases).map(|index| pool_member(index, "shared")).collect() }
}

/// So long an attempt takes that runs into its limit and then waits for the server to confirm its end.
const ATTEMPT: Duration = Duration::from_secs(22);

fn timed_out() -> Outcome {
    Outcome::after_stop(CollectionStop::TimedOut, Some(ErrorCode::Timeout), Some(SourceWorkState::Quiescent))
}

/// Every start by database, and every start of a poll by its name. `silent` says which reads get no answer, and how long
/// such a read takes.
fn run(
    scheduler: &mut Scheduler,
    until: Duration,
    mut silent: impl FnMut(&Job, Duration) -> Option<(Duration, Outcome)>,
) -> (Starts, Starts) {
    let (mut now, mut all, mut polls) = (Duration::ZERO, Starts::new(), Starts::new());
    while now < until {
        now += scheduler.wait(now);
        let job = scheduled(scheduler.take(now).unwrap().expect("wait must identify runnable work"));
        all.entry(job.target.clone()).or_default().push(now);
        if is_poll(&job) {
            polls.entry(format!("{} {}", job.target, job.schedule.id)).or_default().push(now);
        }
        let (took, outcome) = silent(&job, now).unwrap_or((seconds(2), Outcome::Complete));
        now += took;
        scheduler.finish(now, outcome).unwrap();
    }
    (all, polls)
}

fn longest_gap(starts: &[Duration]) -> Duration {
    starts.windows(2).map(|pair| pair[1] - pair[0]).max().unwrap()
}

/// Once it gives no answer at all, and once its server says that it isn't available now.
#[test]
fn a_database_that_never_answers_rests_alone_and_the_polls_of_its_pool_keep_their_pace() {
    let refused = || {
        let ended = Some(SourceWorkState::Quiescent);
        Outcome::after_stop(CollectionStop::DatabaseUnavailable, Some(ErrorCode::ConnectionFailed), ended)
    };
    let hours = seconds(3 * 3_600);
    for (case, takes, outcome) in
        [("no answer", ATTEMPT, timed_out as fn() -> Outcome), ("not available", seconds(1), refused)]
    {
        let mut scheduler = Scheduler::new(&pool_of(5), "one").unwrap();
        let (all, polls) = run(&mut scheduler, hours + seconds(1_200), |job, now| {
            (job.target == "0" && now < hours).then(|| (takes, outcome()))
        });
        for (poll, starts) in polls.iter().filter(|(poll, _)| !poll.starts_with('0')) {
            assert!(longest_gap(starts) <= seconds(90), "{case}, {poll}: {:?}", longest_gap(starts));
        }
        // Six tries until the rest is as long as it gets, and then four an hour. Without it there would be hundreds.
        let tries = all["0"].iter().filter(|start| **start < hours).count();
        assert!((12..=20).contains(&tries), "{case}: {tries}");
        // The first answer ends its rest, so all its other reads follow at their usual pace.
        let after = all["0"].iter().filter(|start| **start >= hours).collect::<Vec<_>>();
        assert!(*after[0] <= hours + seconds(900 + 75) && after.len() >= 5, "{case}: {after:?}");
    }
}

/// While its polls are answered, a database has only slow reads. They rest one by one.
#[test]
fn slow_reads_never_silence_a_database_whose_polls_are_answered() {
    let mut scheduler = Scheduler::new(&pool_of(2), "one").unwrap();
    let (_, polls) = run(&mut scheduler, seconds(2 * 3_600), |job, _| {
        (job.target == "0" && !is_poll(job)).then(|| (seconds(15), timed_out()))
    });
    for (poll, starts) in polls {
        assert!(longest_gap(&starts) <= seconds(90), "{poll}: {:?}", longest_gap(&starts));
    }
    assert_eq!(scheduler.silent.rests_until("0"), Duration::ZERO);
}

/// After the second database that is silent too, it is probably their server. A pool with one database can't tell.
#[test]
fn a_pool_rests_as_soon_as_a_second_database_of_it_is_silent() {
    for (databases, waits) in [(1, vec![60]), (3, vec![2, 60, 60])] {
        let mut fleet = pool_of(databases);
        for target in &mut fleet.targets {
            target.schedules.truncate(1);
        }
        let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
        let (mut now, mut asked) = (Duration::ZERO, BTreeSet::new());
        for wait in waits {
            asked.insert(scheduled(scheduler.take(now).unwrap().unwrap()).target);
            now += ATTEMPT;
            scheduler.finish(now, timed_out()).unwrap();
            assert_eq!(scheduler.wait(now), seconds(wait), "{databases} databases, {asked:?} asked");
            now += seconds(wait);
        }
        assert_eq!(asked.len(), databases);
        // One of them answers, so the server is there. The next one that is silent stands alone again.
        scheduler.take(now).unwrap().unwrap();
        scheduler.finish(now, Outcome::Complete).unwrap();
        now += scheduler.wait(now);
        scheduler.take(now).unwrap().unwrap();
        scheduler.finish(now, timed_out()).unwrap();
        let goes_on = scheduler.resources["shared"].poll_due == now + seconds(2);
        assert_eq!(goes_on, databases > 1);
    }
}

#[test]
fn a_refusal_is_an_answer_and_ends_the_rest() {
    let mut fleet = pool_of(1);
    fleet.targets[0].schedules.truncate(2);
    let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
    let mut now = Duration::ZERO;
    for rest in [0, 60, 120, 240, 480, 900, 900] {
        now += scheduler.wait(now);
        scheduler.take(now).unwrap().unwrap();
        scheduler.finish(now, timed_out()).unwrap();
        let expected = if rest == 0 { Duration::ZERO } else { now + seconds(rest) };
        assert_eq!(scheduler.silent.rests_until("0"), expected);
        assert!(scheduler.wait(now) >= seconds(rest));
    }
    now += scheduler.wait(now);
    scheduler.take(now).unwrap().unwrap();
    scheduler.finish(now, Outcome::ReadUnavailable).unwrap();
    assert_eq!(scheduler.silent.rests_until("0"), Duration::ZERO);
}
