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
}

fn four_hours(poll_takes: u64, catalog_takes: u64) -> Run {
    let mut scheduler = Scheduler::new(&shard(), "one").unwrap();
    let (mut now, mut run) = (Duration::ZERO, Run { polls: BTreeMap::new(), catalogs: BTreeMap::new() });
    while now < seconds(u64::from(4 * HOUR)) {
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
    for (database, starts) in &run.catalogs {
        let waits = starts.windows(2).map(|pair| pair[1] - pair[0]).collect::<Vec<_>>();
        assert!(waits.iter().all(|wait| *wait <= seconds(u64::from(HOUR) + 300)), "{database}: {waits:?}");
    }
    assert_eq!(run.catalogs.len(), 5);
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
        question.first_seen_at = Some(wall(due as i64));
        let key = question.family.clone();
        enqueue(&mut scheduler, &mut state, question, due);
        let family = scheduler.focused_families.get_mut(&key).unwrap();
        family.first_due = seconds(due + 20);
        let work = scheduler.take(seconds(due)).unwrap();
        assert_eq!(matches!(work, Some(Work::Scheduled(_))), goes_first, "a read of {takes} s");
    }
}
