//! What a read or its pool had waited for before the collector ended counts for the next run.
use super::super::tests::pools;
use super::*;

/// How long nobody runs.
const DOWN: u64 = 30;

fn snapshot(dataset: SnapshotDataset, every_seconds: u32) -> FleetSchedule {
    FleetSchedule {
        id: "snapshot".into(),
        collection: ScheduledCollection::Snapshot { dataset },
        every_seconds,
        ..pools::history()
    }
}

/// Databases that share a pool with one that has a poll each minute.
fn pool(reads: Vec<(&str, FleetSchedule)>) -> FleetInventory {
    let database = |name: &str, schedules| FleetTarget {
        id: name.into(),
        connection: name.into(),
        schedules,
        ..pools::pool_member(0, "shop")
    };
    let polled = database("polled", pools::pool_member(0, "shop").schedules[..1].to_vec());
    let others = reads.into_iter().map(|(name, read)| database(name, vec![read]));
    FleetInventory { targets: [polled].into_iter().chain(others).collect() }
}

/// Every read takes a second. The order of all that aren't polls.
fn run(scheduler: &mut Scheduler, state: &mut ScheduleState, from: u64, until: u64) -> Vec<String> {
    let mut order = vec![];
    let mut now = from;
    loop {
        now += scheduler.wait(seconds(now)).as_secs_f64().ceil() as u64;
        if now >= until {
            return order;
        }
        let Work::Scheduled(job) = reserve(scheduler, state, now) else { panic!("nobody asked") };
        let outcome = match job.schedule.collection {
            ScheduledCollection::QueryHistory { .. } => Outcome::ContinueBatch(NextBatch::TopQueries),
            _ => Outcome::Complete,
        };
        if ScheduleClass::for_schedule(&job.schedule) != ScheduleClass::Incident {
            order.push(job.target);
        }
        now += 1;
        finish(scheduler, state, now, outcome);
    }
}

/// The next run begins its own clock at zero.
fn next_run(fleet: &FleetInventory, state: &ScheduleState, ended: u64) -> Scheduler {
    let mut scheduler = Scheduler::new(fleet, "one").unwrap();
    scheduler.restore(state.clone(), Duration::ZERO, wall((ended + DOWN) as i64)).unwrap();
    scheduler
}

/// The wall goes on, and the clock of the run doesn't.
fn first_read(fleet: &FleetInventory, state: &ScheduleState, ended: u64) -> String {
    let mut scheduler = next_run(fleet, state, ended);
    let mut now = Duration::ZERO;
    loop {
        now += scheduler.wait(now);
        let wall = |now: Duration| wall((ended + DOWN) as i64) + TimeDelta::from_std(now).unwrap();
        let Some(Work::Scheduled(job)) = scheduler.take(now).unwrap() else { panic!("nothing is due") };
        let update = scheduler.admission_checkpoint(now, wall(now)).unwrap();
        scheduler.persisted(update.clock).unwrap();
        if ScheduleClass::for_schedule(&job.schedule) != ScheduleClass::Incident {
            return job.target;
        }
        now += seconds(1);
        scheduler.settle(now, Outcome::Complete, ReadCost::default(), &LoadCheck::default()).unwrap();
        let update = scheduler.completion_checkpoint(now, wall(now)).unwrap();
        scheduler.persisted(update.clock).unwrap();
    }
}

#[test]
fn a_restart_keeps_how_late_each_read_is() {
    let reads = [("rarely", 3_600), ("often", 1_200)];
    let fleet = pool(reads.map(|(name, period)| (name, snapshot(SnapshotDataset::Settings, period))).to_vec());
    // In the first case only one of them is late, and in the second one both are.
    for ends in [3_700, 4_300] {
        let (mut scheduler, mut state) = initialize(&fleet);
        // The one that is read rarely had its turn first, so it would go first if both were due since the start.
        assert_eq!(run(&mut scheduler, &mut state, 0, 1_000), ["rarely", "often"]);
        // From here on only the polls go on, and each of them saves the schedule.
        scheduler.hold_targets(["rarely", "often"].map(str::to_owned).into());
        assert_eq!(run(&mut scheduler, &mut state, 1_000, ends), [""; 0]);
        assert_eq!(first_read(&fleet, &state, ends), "often", "it is late by more of its periods, {ends}");
    }
}

/// Two, two and one databases share three pools. A poll takes 4 seconds, and one database has a read of 17 seconds. The
/// collector restarts once. Returns the longest gap between two polls after that, and when the large read started.
fn polls_beside_a_large_read(ends: u64) -> (u64, Vec<u64>) {
    const LATER: u64 = 600;
    let member = |(index, pool)| {
        let mut target = pools::pool_member(index, pool);
        target.schedules.truncate(2);
        target
    };
    let pools = ["west", "west", "north", "north", "east"];
    let mut fleet = FleetInventory { targets: pools.into_iter().enumerate().map(member).collect() };
    let mut large = snapshot(SnapshotDataset::Columns, 300);
    large.budget.total_timeout_ms = 30_000;
    fleet.targets[0].schedules.push(large);
    let (mut scheduler, mut state) = initialize(&fleet);
    let (mut last, mut gap, mut large_reads) = (BTreeMap::<String, u64>::new(), 0, vec![]);
    let mut now = 0;
    for until in [ends, ends + LATER] {
        if until > ends {
            scheduler = Scheduler::new(&fleet, "one").unwrap();
            scheduler.restore(state.clone(), seconds(ends), wall(ends as i64)).unwrap();
            (last, gap, large_reads, now) = (BTreeMap::new(), 0, vec![], ends);
        }
        loop {
            now += scheduler.wait(seconds(now)).as_secs_f64().ceil() as u64;
            if now >= until {
                break;
            }
            let Work::Scheduled(job) = reserve(&mut scheduler, &mut state, now) else { panic!("nobody asked") };
            let is_poll = ScheduleClass::for_schedule(&job.schedule) == ScheduleClass::Incident;
            if is_poll {
                gap = gap.max(now - last.insert(job.key, now).unwrap_or(now));
            } else {
                large_reads.push(now);
            }
            now += if is_poll { 4 } else { 17 };
            finish(&mut scheduler, &mut state, now, Outcome::Complete);
        }
    }
    (gap, large_reads.into_iter().map(|at| at - ends).collect())
}

/// The large read is owed a turn in the middle of a row of polls. It has to find a place between two rows instead.
#[test]
fn a_large_read_after_a_restart_knows_how_long_it_takes_and_leaves_every_poll_in_time() {
    let mut reads = 0;
    for ends in (1_200..=1_800).step_by(30) {
        let (gap, large) = polls_beside_a_large_read(ends);
        println!("restarted after {ends} s: longest gap {gap} s, large reads after {large:?} s");
        assert!(gap <= 75, "restarted after {ends} s: {gap} s without a poll");
        reads += large.len();
    }
    assert!(reads > 0, "no large read came after a restart");
}

#[test]
fn a_restart_keeps_what_a_pool_owes() {
    let next = |period: u32, ends: u64| {
        let reads = vec![("queries", pools::history()), ("statistics", snapshot(SnapshotDataset::Statistics, period))];
        let fleet = pool(reads);
        let (mut scheduler, mut state) = initialize(&fleet);
        run(&mut scheduler, &mut state, 0, ends);
        first_read(&fleet, &state, ends)
    };
    // The costliest queries go before a read that is only due, but not before one that has waited for eight minutes.
    assert_eq!(next(900, 895), "statistics");
    assert_eq!(next(300, 895), "queries");
}
