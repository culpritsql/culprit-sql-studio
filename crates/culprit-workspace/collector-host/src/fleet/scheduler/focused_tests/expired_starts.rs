//! A collector that isn't ready in time to start a read sends nothing. The read comes back at once, and one that never
//! starts in time takes nothing away from the others.
use super::super::tests::pools;
use super::*;

const HOUR: u64 = 3_600;

fn expired() -> Outcome {
    let not_started = Some(SourceWorkState::NotStarted);
    Outcome::after_stop(CollectionStop::AdmissionExpired, Some(ErrorCode::QueryFailed), not_started)
}
fn expired_question() -> Outcome {
    let source_work = SourceWorkState::NotStarted;
    Outcome::FocusedRetry { reason: FocusRetry::AdmissionExpired, attempt: None, source_work }
}
fn target_of(work: &Work) -> &str {
    match work {
        Work::Scheduled(job) => &job.target,
        Work::Focused(job) => &job.target,
    }
}

#[test]
fn only_a_read_that_has_ended_can_have_expired() {
    for ended in [SourceWorkState::NotStarted, SourceWorkState::Quiescent] {
        assert!(matches!(
            Outcome::after_stop(CollectionStop::AdmissionExpired, None, Some(ended)),
            Outcome::AdmissionExpired
        ));
    }
    for running in [None, Some(SourceWorkState::Active), Some(SourceWorkState::Unconfirmed)] {
        assert!(matches!(Outcome::after_stop(CollectionStop::AdmissionExpired, None, running), Outcome::Failed));
    }
}

#[test]
fn a_read_that_could_not_start_comes_back_at_once_and_then_later_each_time_within_its_period() {
    const CATALOG: u32 = 6 * HOUR as u32;
    for (period, waits) in [(60, [0, 60, 60, 60, 60, 60, 60]), (CATALOG, [0, 60, 120, 240, 480, 900, 900])] {
        let fleet = single_target(period);
        let (mut scheduler, mut state) = initialize(&fleet);
        let mut now = 0;
        for round in 0..2 {
            for wait in waits {
                reserve(&mut scheduler, &mut state, now);
                now += 6;
                finish(&mut scheduler, &mut state, now, expired());
                assert_eq!(scheduler.wait(seconds(now)), seconds(wait), "round {round}, every {period} s");
                // Nothing failed on the server, so neither the read nor its pool backs off.
                let pool = state.resources.values().next().unwrap();
                assert_eq!((scheduler.jobs[0].failures, pool.pressure_failures), (0, 0));
                now += wait;
            }
            reserve(&mut scheduler, &mut state, now);
            finish(&mut scheduler, &mut state, now, Outcome::Complete);
            assert_eq!(scheduler.wait(seconds(now)), seconds(period.into()), "a complete read has its period again");
            now += u64::from(period);
        }
    }
}

#[test]
fn the_other_reads_that_are_due_go_before_the_one_that_expired_and_its_pool_does_not_rest() {
    let fleet = FleetInventory { targets: (0..2).map(|index| pools::pool_member(index, "north")).collect() };
    let (mut scheduler, mut state) = initialize(&fleet);
    let is_poll = |work: &Work| matches!(work, Work::Scheduled(job) if ScheduleClass::for_schedule(&job.schedule) == ScheduleClass::Incident);
    let first = reserve(&mut scheduler, &mut state, 0);
    finish(&mut scheduler, &mut state, 6, expired());
    let mut now = 6;
    for _ in 0..3 {
        let other = reserve(&mut scheduler, &mut state, now);
        assert!(is_poll(&other) && other.key() != first.key(), "{now}");
        now += 1;
        finish(&mut scheduler, &mut state, now, Outcome::Complete);
        now += scheduler.wait(seconds(now)).as_secs();
    }
    assert_eq!(reserve(&mut scheduler, &mut state, now).key(), first.key());
}

#[test]
fn a_question_that_could_not_start_stays_the_first_one_and_comes_back_at_once() {
    let fleet = single_target(HOUR as u32);
    let (mut scheduler, mut state) = initialize(&fleet);
    baseline(&mut scheduler, &mut state, 0);
    let mut live = job(&fleet, "live", "page-target");
    live.first_seen_at = Some(wall(0));
    enqueue(&mut scheduler, &mut state, live.clone(), 60);
    reserve(&mut scheduler, &mut state, 60);
    finish(&mut scheduler, &mut state, 66, expired_question());
    assert!(scheduler.first_question_since(&live.key).is_some());
    assert_eq!(scheduler.wait(seconds(66)), Duration::ZERO);
    reserve(&mut scheduler, &mut state, 66);
    finish(&mut scheduler, &mut state, 72, expired_question());
    assert_eq!(scheduler.wait(seconds(72)), seconds(u64::from(live.cooldown_seconds)));
    assert!(scheduler.first_question_since(&live.key).is_some(), "nobody has asked it yet");
}

/// One database never starts in time, for example because its sign-in takes too long. Each try holds the slot for more
/// than five seconds.
#[test]
fn a_database_that_never_starts_in_time_takes_no_turn_from_the_others() {
    let pools = ["slow", "north", "north", "east"];
    let targets = pools.into_iter().enumerate().map(|(index, pool)| pools::pool_member(index, pool)).collect();
    let fleet = FleetInventory { targets };
    let slow = fleet.targets[0].id.clone();
    let (mut scheduler, mut state) = initialize(&fleet);
    let (mut now, mut polls) = (0, BTreeMap::<String, Vec<u64>>::new());
    let (mut others, mut asked, mut tries) = (BTreeSet::new(), vec![], 0);
    let is_poll = |job: &Job<_>| ScheduleClass::for_schedule(&job.schedule) == ScheduleClass::Incident;
    let mut incidents = 0;
    while now < 2 * HOUR {
        if now / 600 > incidents {
            incidents = now / 600;
            let of = &FleetInventory { targets: vec![fleet.targets[3].clone()] };
            let mut incident = job(of, &format!("incident-{incidents}"), "page-target");
            incident.first_seen_at = Some(wall(now as i64));
            enqueue(&mut scheduler, &mut state, incident, now);
        }
        now += scheduler.wait(seconds(now)).as_secs().min(30);
        if scheduler.wait(seconds(now)) > Duration::ZERO {
            continue;
        }
        let work = reserve(&mut scheduler, &mut state, now);
        let (takes, outcome) = match &work {
            work if target_of(work) == slow => {
                tries += 1;
                (6, expired())
            }
            Work::Focused(_) => {
                asked.push(now - incidents * 600);
                (2, Outcome::FocusedComplete { result: result(&format!("answer-{now}")) })
            }
            Work::Scheduled(job) if is_poll(job) => {
                polls.entry(job.key.clone()).or_default().push(now);
                (1, Outcome::Complete)
            }
            Work::Scheduled(job) => {
                others.insert(job.key.clone());
                (3, Outcome::Complete)
            }
        };
        now += takes;
        finish(&mut scheduler, &mut state, now, outcome);
    }
    // Ten minutes after the start, the reads that nobody has a time for begin anyway.
    let longest = |within: std::ops::Range<u64>| {
        let gaps = polls.values().flat_map(|starts| starts.windows(2)).filter(|pair| within.contains(&pair[1]));
        gaps.map(|pair| pair[1] - pair[0]).max().unwrap()
    };
    let (first, later) = (longest(0..900), longest(900..now));
    println!("{tries} expired; longest gap {first} s, then {later} s; questions after {asked:?} s");
    assert!(first <= 82 && later <= 75, "a poll came {first} s or {later} s after its last one");
    assert!(asked.len() as u64 >= incidents - 1 && asked.iter().all(|after| *after <= 60), "{asked:?}");
    let due = fleet.targets[1..].iter().flat_map(|target| &target.schedules).count();
    assert_eq!(others.len() + polls.len(), due, "every other read had a turn");
}
