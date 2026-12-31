//! What the logs of a node have for each of its last minutes.
use super::node::{Look, NODE, Wrong};
use culprit_read::scripted_trouble::{Moment, ServerTime, Stage};
use serde_json::{Value, json};

/// What the whole node is short of.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Shortage {
    Cpu,
    Memory,
    Merges,
    Workers,
}

const MEMORY: f64 = 17_179_869_184.0;
/// Merges that wait when the trouble begins.
const WAIT_BY_THEN: f64 = 200.0;

/// <https://clickhouse.com/docs/operations/system-tables/asynchronous_metrics>
pub(super) fn of_the_node(look: &Look) -> Vec<Value> {
    let (since, until) = (look.time("since").timestamp(), look.time("until").timestamp());
    // Only whole minutes, the newest first.
    let whole = (since + 59).div_euclid(60)..until.div_euclid(60);
    let row = |minute: i64| {
        let at =
            |of, healthy, below_the_limit, lasts| look.at_that_minute(minute, of, [healthy, below_the_limit, lasts]);
        json!({
            "node": NODE, "database": look.database(), "minute": minute * 60,
            "quota_cpu_fraction": at(Shortage::Cpu, 0.35, 0.89, 0.90), "host_cpu_fraction": 0.25,
            "resident_bytes": 0.4 * MEMORY,
            "cgroup_headroom_bytes": MEMORY * at(Shortage::Memory, 0.5, 0.051, 0.05),
            "host_available_bytes": 3.0 * MEMORY, "cgroup_memory_limit_bytes": MEMORY,
            "queued_merges": look.queued_merges(minute), "replica_queue": look.queued_merges(minute) + 2.0,
        })
    };
    whole.rev().take(look.asked.value("row_limit").parse().unwrap()).map(row).collect()
}

/// How long all jobs together waited for a thread. The oldest minute comes first.
pub(super) fn of_the_workers(look: &Look) -> Vec<Value> {
    let until = look.time("until").timestamp().div_euclid(60);
    let count: i64 = look.asked.value("minutes").parse().unwrap();
    let row = |minute: i64| {
        let waited = look.at_that_minute(minute, Shortage::Workers, [12_000.0, 59_999_999.0, 60_000_000.0]);
        json!({ "minute": minute * 60, "wait_us": waited as u64, "scheduled_jobs": 12_000, "intervals": 59 })
    };
    (until - count..until).map(row).collect()
}

impl Look<'_> {
    fn stage_at(&self, minute: i64) -> Stage {
        Moment { now: ServerTime::from_timestamp(minute * 60, 0).unwrap(), ..self.at }.stage()
    }

    /// One of these: on a healthy node, on one that is nearly short of this, and on one that is.
    fn at_that_minute(&self, minute: i64, of: Shortage, [healthy, below_the_limit, lasts]: [f64; 3]) -> f64 {
        match self.stage_at(minute) {
            _ if !self.is_short_of(of) => healthy,
            Stage::BelowTheLimit => below_the_limit,
            Stage::Lasts => lasts,
            Stage::Over => healthy,
        }
    }

    fn is_short_of(&self, of: Shortage) -> bool {
        matches!(self.wrong, Wrong::Short(short) if short == of)
    }

    /// Eight more in five minutes are an incident. Before that there are seven.
    fn queued_merges(&self, minute: i64) -> f64 {
        let since = minute - self.at.lasts_from.timestamp().div_euclid(60);
        match self.stage_at(minute) {
            _ if !self.is_short_of(Shortage::Merges) => 3.0,
            Stage::BelowTheLimit => WAIT_BY_THEN + 1.75 * since as f64,
            Stage::Lasts => WAIT_BY_THEN + 2.0 * since as f64,
            Stage::Over => 3.0,
        }
    }
}
