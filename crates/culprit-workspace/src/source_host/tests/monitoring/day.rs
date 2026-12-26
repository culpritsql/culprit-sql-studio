//! Hours of standard monitoring by the real scheduler, with the real schedules of several databases. Nothing is read: a
//! table says how long each read takes.
use super::*;
use culprit_collector_host::fleet::admission_state::NextBatch;
use culprit_collector_host::fleet::scheduler::{LoadCheck, Outcome, Scheduler, Work};
use culprit_protocol::read_metrics::ReadCost;
use std::{collections::BTreeMap, time::Duration};

const HOUR: u64 = 3_600;
const POLLS: [&str; 2] = ["mssql.activity", "mssql.deadlock-history"];
const QUERY_HISTORY: &str = "mssql.query-history";

/// What one read costs.
#[derive(Clone, Copy)]
struct Cost {
    ms: u64,
    cpu_ms: u64,
}

#[derive(Clone, Copy)]
enum Origin {
    /// On an Azure SQL database in an elastic pool, with the time for the connection.
    Measured(Cost),
    /// As much as the measured reads of its kind, or its whole limit.
    Unknown,
}
use Origin::{Measured, Unknown};

/// Every read of standard monitoring and the two that a configuration adds. A new read has to be added here.
const READS: [(&str, Origin); 22] = [
    ("mssql.activity", Measured(Cost { ms: 2_700, cpu_ms: 28 })),
    ("mssql.deadlock-history", Measured(Cost { ms: 1_000, cpu_ms: 28 })),
    ("mssql.resource-history", Measured(Cost { ms: 1_000, cpu_ms: 28 })),
    ("mssql.wait-counters", Measured(Cost { ms: 1_000, cpu_ms: 28 })),
    ("mssql.plan-cache-summary", Measured(Cost { ms: 1_000, cpu_ms: 28 })),
    ("mssql.index-operations", Measured(Cost { ms: 4_600, cpu_ms: 28 })),
    ("mssql.settings", Unknown),
    ("mssql.missing-indexes", Unknown),
    ("mssql.cleanup", Unknown),
    ("mssql.operational", Unknown),
    ("mssql.replication", Unknown),
    ("mssql.statistics", Unknown),
    ("mssql.tables", Unknown),
    ("mssql.foreign-keys", Unknown),
    ("mssql.columns", Unknown),
    ("mssql.indexes", Unknown),
    ("mssql.check-constraints", Unknown),
    ("mssql.objects", Unknown),
    ("mssql.triggers", Unknown),
    ("mssql.partitions", Unknown),
    ("log", Unknown),
    ("tuning", Unknown),
];
/// The first hour of a database took 22 turns: one that finds the hour, its counters, the SQL and plans of the costliest
/// queries, all others, and after each of the two a capture that checks them.
const TURNS: u32 = 22;

/// One turn of query history. All of them were measured.
fn turn_of_hour(turn: u32) -> (Cost, Outcome) {
    let continues = |next| Outcome::ContinueBatch(next);
    match turn {
        1 => (Cost { ms: 1_000, cpu_ms: 15 }, Outcome::More),
        2 => (Cost { ms: 10_600, cpu_ms: 954 }, continues(NextBatch::TopQueries)),
        3..=6 => (Cost { ms: 3_000, cpu_ms: 100 }, continues(NextBatch::TopQueries)),
        7 => (Cost { ms: 10_600, cpu_ms: 937 }, continues(NextBatch::Rest)),
        TURNS => (Cost { ms: 10_600, cpu_ms: 1_092 }, Outcome::Complete),
        turn if turn < TURNS => (Cost { ms: 3_000, cpu_ms: 100 }, continues(NextBatch::Rest)),
        // Nothing is left of this hour.
        _ => (Cost { ms: 1_000, cpu_ms: 15 }, Outcome::Complete),
    }
}

struct Load {
    /// The pool of each database.
    pools: &'static [&'static str],
    hours: u64,
    poll_cpu_ms: Option<u64>,
    /// Every read that nobody has measured takes as long as it may.
    unknown_at_limit: bool,
}

/// What a load still gets on time.
#[derive(Debug, Default)]
struct OnTime {
    /// Longest time between the starts of two activity or deadlock polls of a database.
    polls: Duration,
    /// Longest time between two starts of any other read, in periods of that read.
    others: (f64, String),
    /// How long after the hour its counters were there.
    counters: Duration,
    /// Of the database with the fewest: hours with their counters, and with all SQL and plans as well.
    hours: [usize; 2],
}

impl Load {
    fn cost(&self, schedule: &FleetSchedule) -> Cost {
        let origin = READS.iter().find(|(id, _)| *id == schedule.id).map(|(_, origin)| *origin);
        match origin.unwrap_or_else(|| panic!("how long does {} take?", schedule.id)) {
            Measured(cost) if POLLS.contains(&schedule.id.as_str()) => {
                Cost { cpu_ms: self.poll_cpu_ms.unwrap_or(cost.cpu_ms), ..cost }
            }
            Measured(cost) => cost,
            Unknown if self.unknown_at_limit => Cost { ms: schedule.budget.total_timeout_ms.into(), cpu_ms: 40 },
            Unknown => Cost { ms: 1_000, cpu_ms: 40 },
        }
    }

    fn run(&self) -> OnTime {
        let root = tempfile::tempdir().unwrap();
        let (config, workspace, _) = five_databases(root.path(), self.pools);
        let inventory = Enrollment::resolve(&workspace, &config).unwrap().inventory.unwrap();
        let mut scheduler = Scheduler::new(&inventory, "alpha").unwrap();
        let mut starts = BTreeMap::<(String, String), Vec<Duration>>::new();
        // The hour that a database reads, and how many turns it has had.
        let mut turns = BTreeMap::<String, (u64, u32)>::new();
        let mut finished = BTreeMap::<String, [usize; 2]>::new();
        let mut result = OnTime::default();
        let (mut now, end) = (Duration::ZERO, Duration::from_secs(self.hours * HOUR));
        while now < end {
            let Some(work) = scheduler.take(now).unwrap() else {
                now += scheduler.wait(now).max(Duration::from_millis(1));
                continue;
            };
            let Work::Scheduled(job) = work else { panic!("nobody asked a question") };
            starts.entry((job.target.clone(), job.schedule.id.clone())).or_default().push(now);
            let (cost, outcome) = if job.schedule.id == QUERY_HISTORY {
                let hour = now.as_secs() / HOUR;
                let (reads, turn) = turns.entry(job.target.clone()).or_default();
                *turn = if *reads == hour { *turn + 1 } else { 1 };
                *reads = hour;
                let finished = finished.entry(job.target.clone()).or_default();
                finished[0] += usize::from(*turn == 2);
                finished[1] += usize::from(*turn == TURNS);
                if *turn == 2 {
                    result.counters = result.counters.max(now - Duration::from_secs(hour * HOUR));
                }
                turn_of_hour(*turn)
            } else {
                (self.cost(&job.schedule), Outcome::Complete)
            };
            now += Duration::from_millis(cost.ms);
            let cost = ReadCost { cpu_ms: Some(cost.cpu_ms), ..ReadCost::default() };
            scheduler.settle(now, outcome, cost, &LoadCheck::default()).unwrap();
        }
        for target in &inventory.targets {
            for schedule in &target.schedules {
                let read = starts.get(&(target.id.clone(), schedule.id.clone())).cloned().unwrap_or_default();
                let times = [Duration::ZERO].into_iter().chain(read).chain([end]).collect::<Vec<_>>();
                let gap = times.windows(2).map(|pair| pair[1] - pair[0]).max().unwrap();
                if POLLS.contains(&schedule.id.as_str()) {
                    result.polls = result.polls.max(gap);
                } else if gap.as_secs_f64() / f64::from(schedule.every_seconds) > result.others.0 {
                    let periods = gap.as_secs_f64() / f64::from(schedule.every_seconds);
                    result.others =
                        (periods, format!("{} of {} in {}", schedule.id, target.id, target.admission_group));
                }
            }
        }
        let fewest = |what: usize| finished.values().map(|hours| hours[what]).min().unwrap();
        result.hours = [fewest(0), fewest(1)];
        result
    }
}

/// The polls of one database are due every minute. One late read can come between, and the polls of the other databases.
const LONGEST_BETWEEN_POLLS: Duration = Duration::from_secs(90);
const THREE_POOLS: &[&str] = &["west", "west", "north", "east", "east"];
const ONE_POOL: &[&str] = &["west", "west", "west"];

/// A read with a long limit once waited behind the shorter ones all day.
#[test]
fn five_databases_in_three_pools_get_every_read_of_standard_monitoring_on_time_all_day() {
    let day = Load { pools: THREE_POOLS, hours: 24, poll_cpu_ms: None, unknown_at_limit: false }.run();
    println!("{day:?}");
    assert!(day.polls <= LONGEST_BETWEEN_POLLS, "{day:?}");
    assert!(day.others.0 <= 2.5, "{day:?}");
    assert!(day.counters <= Duration::from_secs(600), "{day:?}");
    assert_eq!(day.hours, [24; 2], "{day:?}");
}

/// The collector has more to do than it was planned for, so the other reads come later, but none waits for good.
#[test]
fn costly_polls_a_large_pool_and_slow_reads_cost_no_poll_and_no_hour_of_query_history() {
    let load = |pools, poll_cpu_ms, unknown_at_limit| Load { pools, hours: 6, poll_cpu_ms, unknown_at_limit };
    for (name, load) in [
        ("costly polls", load(THREE_POOLS, Some(200), false)),
        ("three databases in one pool", load(ONE_POOL, None, false)),
        ("costly polls in that pool", load(ONE_POOL, Some(200), false)),
        ("reads at their limit", load(THREE_POOLS, None, true)),
    ] {
        let day = load.run();
        println!("{name}: {day:?}");
        assert!(day.polls <= LONGEST_BETWEEN_POLLS, "{name}: {day:?}");
        assert!(day.others.0 <= 3.2, "{name}: {day:?}");
        assert_eq!(day.hours, [6; 2], "{name}: {day:?}");
    }
}
