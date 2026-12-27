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

/// The longest limit of a login.
const LOGIN: Duration = Duration::from_secs(15);

fn no_connection() -> Outcome {
    let ended = Some(SourceWorkState::Quiescent);
    Outcome::after_stop(CollectionStop::NoConnection, Some(ErrorCode::ConnectionFailed), ended)
}

fn unavailable() -> Outcome {
    let ended = Some(SourceWorkState::Quiescent);
    Outcome::after_stop(CollectionStop::DatabaseUnavailable, Some(ErrorCode::ConnectionFailed), ended)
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
    let hours = seconds(3 * 3_600);
    for (case, takes, outcome) in [
        ("no answer", ATTEMPT, timed_out as fn() -> Outcome),
        ("not available", seconds(1), unavailable as fn() -> Outcome),
    ] {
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

/// A server can hang in what it runs for every sign-in, and then keeps each login that somebody has tried. One attempt at
/// a time and rests of up to two minutes leave it a handful, however many databases it has. And once the server is back,
/// nobody waits for the first look: what happened explains itself best then.
#[test]
fn a_server_that_accepts_no_connection_gets_a_handful_of_logins_in_ten_minutes() {
    for databases in [1, 5, 40] {
        let mut scheduler = Scheduler::new(&pool_of(databases), "one").unwrap();
        let hours = seconds(3 * 3_600);
        let (all, _) =
            run(&mut scheduler, hours + seconds(1_200), |_, now| (now < hours).then(|| (LOGIN, no_connection())));
        let mut logins = all.into_values().flatten().collect::<Vec<_>>();
        logins.sort();
        let in_ten_minutes = logins.iter().filter(|login| **login < seconds(600)).count();
        assert_eq!(in_ten_minutes, 6, "{databases}: {:?}", &logins[..in_ten_minutes]);
        let tried = logins.iter().filter(|login| **login < hours).collect::<Vec<_>>();
        let gaps = tried.windows(2).map(|pair| *pair[1] - *pair[0]).collect::<Vec<_>>();
        assert!(gaps.is_sorted(), "{databases}: each rest is at least as long as the one before: {gaps:?}");
        let longest = LOGIN + seconds(120);
        assert!(*gaps.last().unwrap() >= longest && gaps.iter().all(|gap| *gap < longest + seconds(5)), "{gaps:?}");
        let back = logins.iter().find(|login| **login >= hours).unwrap();
        assert!(*back <= hours + longest + seconds(5), "{databases}: {back:?}");
    }
}

/// The server lets everybody in again but is still too slow. That is a silence of its own, and its long rests begin anew.
#[test]
fn logins_that_were_not_accepted_dont_lengthen_the_rest_of_a_database_that_accepts_them_again() {
    let mut fleet = pool_of(1);
    fleet.targets[0].schedules.truncate(1);
    let mut scheduler = Scheduler::new(&fleet, "one").unwrap();
    let mut now = Duration::ZERO;
    let rests =
        [(no_connection as fn() -> Outcome, 0), (no_connection, 60), (no_connection, 120), (no_connection, 120)];
    let slow = [(timed_out as fn() -> Outcome, 0), (timed_out, 60), (timed_out, 120), (timed_out, 240)];
    let full_again = [(no_connection as fn() -> Outcome, 120), (timed_out, 480)];
    for (outcome, rest) in rests.into_iter().chain(slow).chain(full_again) {
        now += scheduler.wait(now);
        scheduler.take(now).unwrap().unwrap();
        now += ATTEMPT;
        scheduler.finish(now, outcome()).unwrap();
        if rest > 0 {
            assert_eq!(scheduler.silent.rests_until("shared", "0"), now + seconds(rest));
        }
        assert!(scheduler.wait(now) >= seconds(rest.max(60)));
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
    assert_eq!(scheduler.silent.rests_until("shared", "0"), Duration::ZERO);
}

/// A pool with only the activity polls of its databases, and the time.
struct Polled {
    scheduler: Scheduler,
    now: Duration,
}

impl Polled {
    fn new(fleet: FleetInventory) -> Self {
        let mut fleet = fleet;
        fleet.targets.iter_mut().for_each(|target| target.schedules.truncate(1));
        Self { scheduler: Scheduler::new(&fleet, "one").unwrap(), now: Duration::ZERO }
    }

    /// The database that the next poll asks. How the poll ends is up to `answers`.
    fn poll(&mut self, answers: impl Fn(&str) -> bool) -> String {
        self.now += self.scheduler.wait(self.now);
        let asked = scheduled(self.scheduler.take(self.now).unwrap().unwrap()).connection;
        let (took, outcome) = if answers(&asked) { (seconds(2), Outcome::Complete) } else { (ATTEMPT, timed_out()) };
        self.now += took;
        self.scheduler.finish(self.now, outcome).unwrap();
        asked
    }

    fn rests_because_of(&self) -> Option<&PoolSilence> {
        let mut pools = self.scheduler.resting_pools();
        let (pool, silence) = pools.next()?;
        assert_eq!((pool, pools.next()), ("shared", None));
        Some(silence)
    }

    fn until_next(&self) -> Duration {
        self.scheduler.wait(self.now)
    }
}

/// Whoever answered in between: the first silent database still hasn't.
#[test]
fn a_pool_rests_when_a_second_database_is_silent_before_the_first_one_answers() {
    let mut pool = Polled::new(pool_of(3));
    let first = pool.poll(|_| false);
    assert_eq!((pool.until_next(), pool.rests_because_of()), (seconds(2), None));
    let healthy = pool.poll(|_| true);
    let second = pool.poll(|_| false);
    assert_eq!(BTreeSet::from([&first, &healthy, &second]).len(), 3);
    assert_eq!(pool.until_next(), seconds(60));
    let expected = PoolSilence { since: pool.now, databases: [first, second] };
    assert_eq!(pool.rests_because_of(), Some(&expected));

    let mut pool = Polled::new(pool_of(3));
    let first = pool.poll(|_| false);
    while pool.poll(|_| true) != first {}
    pool.poll(|_| false);
    assert!(pool.until_next() < seconds(60));
    assert_eq!(pool.rests_because_of(), None);
}

/// It begins with one that hasn't been silent. Each try without an answer costs the pool another minute.
#[test]
fn after_its_rest_a_pool_goes_on_only_when_the_one_database_that_it_asks_answers() {
    let mut pool = Polled::new(pool_of(4));
    let silent = BTreeSet::from([pool.poll(|_| false), pool.poll(|_| false)]);
    let because = pool.rests_because_of().cloned();
    assert!(because.is_some());
    let mut asked = silent.clone();
    for _ in 0..2 {
        assert_eq!(pool.until_next(), seconds(60));
        assert!(asked.insert(pool.poll(|_| false)), "a silent database was asked before the others");
        assert_eq!(pool.rests_because_of().cloned(), because);
    }
    // All of them are silent, so any of them may show that the server is back.
    assert_eq!(pool.until_next(), seconds(60));
    let back = pool.poll(|_| true);
    assert_eq!(pool.rests_because_of(), None);
    let next = pool.poll(|_| true);
    assert_ne!(next, back);
    assert!(pool.until_next() < seconds(60));
}

/// It can't tell its database from its server, so it waits for a minute after each poll, as it always did.
#[test]
fn a_pool_with_one_database_names_nobody_else() {
    let mut fleet = pool_of(1);
    // The pool as a whole is read through the same database.
    let mut whole = pool_member(1, "shared");
    whole.connection.clone_from(&fleet.targets[0].connection);
    whole.subject = whole_pool();
    fleet.targets.push(whole);
    let mut pool = Polled::new(fleet);
    for _ in 0..2 {
        pool.poll(|_| false);
        assert!(pool.until_next() >= seconds(60));
        assert_eq!(pool.rests_because_of(), None);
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
        now += ATTEMPT;
        scheduler.finish(now, timed_out()).unwrap();
        let expected = if rest == 0 { Duration::ZERO } else { now + seconds(rest) };
        assert_eq!(scheduler.silent.rests_until("shared", "0"), expected);
        assert!(scheduler.wait(now) >= seconds(rest));
    }
    now += scheduler.wait(now);
    scheduler.take(now).unwrap().unwrap();
    scheduler.finish(now, Outcome::ReadUnavailable).unwrap();
    assert_eq!(scheduler.silent.rests_until("shared", "0"), Duration::ZERO);
}
