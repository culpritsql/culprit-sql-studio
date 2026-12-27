//! The collector on a clock of its own. A day of scheduled reads takes seconds, and an engine's own tests use it too.
use super::{
    scheduler::{LoadCheck, Outcome},
    *,
};
use crate::collector::capture::test_capture_admission;
use chrono::{DateTime, TimeDelta, Utc};
use culprit_protocol::{FleetWork, collector_fleet::ActivityPolicy, read_metrics::ReadCost};
use std::path::Path;

pub fn at(time: &str) -> DateTime<Utc> {
    work::parse_time(&format!("2026-12-01T{time}Z")).unwrap()
}

/// Every database is polled each minute. `pools` names the pool of each one.
pub fn fleet(pools: &[&str], (lookback_seconds, reconcile_seconds): (u32, u32)) -> FleetInventory {
    let mut fleet = inventory(ScheduledCollection::QueryHistory { lookback_seconds, reconcile_seconds });
    let mut target = fleet.targets.remove(0);
    let history = &mut target.schedules[0];
    history.every_seconds = 120;
    history.budget = CollectionBudget { total_timeout_ms: 15_000, statement_timeout_ms: 1_500, ..Default::default() };
    let mut poll = history.clone();
    (poll.id, poll.every_seconds) = ("poll".into(), 60);
    poll.collection = ScheduledCollection::Activity { policy: ActivityPolicy::default() };
    poll.budget.statement_timeout_ms = 1_000;
    poll.budget.max_queries = 12;
    target.schedules.push(poll);
    for (index, pool) in pools.iter().enumerate() {
        let name = format!("db{index}");
        let admission_group = (*pool).to_owned();
        fleet.targets.push(FleetTarget { id: name.clone(), connection: name, admission_group, ..target.clone() });
    }
    fleet
}

/// What a simulated fleet reads. Its clock follows the scheduler.
pub trait Simulated: FleetBackend<BuiltinCaptureFiles> {
    fn set_clock(&self, now: DateTime<Utc>);
    fn polled(&self, _connection: &str, _at: DateTime<Utc>) {}
    /// The pools in which an earlier read may still run.
    fn held(&self, _now: DateTime<Utc>) -> BTreeSet<String> {
        BTreeSet::new()
    }
}

/// Run the fleet from `start` to `end`, as fast as this machine can. The reads take as long as measured ones.
/// Another run with the same `root` is the collector after a restart.
pub async fn simulate(
    root: &Path,
    fleet: &FleetInventory,
    backend: &impl Simulated,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) {
    let journal = FleetJournal::open(&root.join("state"), fleet, "one").await.unwrap();
    let queue = root.join("outbox");
    let mut outbox = if queue.exists() {
        let mut outbox = Outbox::open(test_capture_admission(), &queue).unwrap();
        outbox.recover().await.unwrap();
        outbox
    } else {
        outbox(&queue).await
    };
    let mut storage = CaptureStorage::local(&mut outbox);
    let mut scheduler = Scheduler::new(fleet, "one").unwrap();
    let mut now = Duration::ZERO;
    let clock = |now: Duration| start + TimeDelta::from_std(now).unwrap();
    loop {
        scheduler.hold(backend.held(clock(now)));
        now += scheduler.wait(now);
        if clock(now) >= end {
            return;
        }
        let Work::Scheduled(job) = scheduler.take(now).unwrap().expect("a read is due") else {
            panic!("nothing was enqueued")
        };
        if !matches!(job.schedule.collection, ScheduledCollection::QueryHistory { .. }) {
            backend.polled(&job.connection, clock(now));
            now += Duration::from_secs(2);
            scheduler.finish(now, Outcome::Complete).unwrap();
            continue;
        }
        backend.set_clock(clock(now));
        let cancellation = CancellationToken::new();
        let result =
            work::execute(&admitted(backend), &journal, &mut storage, &job, &cancellation, clock(now)).await.unwrap();
        let (seconds, cost) = match result.event.work {
            FleetWork::Capture => (10, ReadCost { statements: 12, cpu_ms: Some(1_900), ..Default::default() }),
            FleetWork::ReadDefinitions => (3, result.cost),
            _ => (1, result.cost),
        };
        now += Duration::from_secs(seconds);
        scheduler.settle(now, result.outcome, cost, &LoadCheck::default()).unwrap();
    }
}
