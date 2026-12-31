//! What the logs of a node have for each of its last minutes.
use super::node::{CLIENT, FAMILY, Look, NODE, SQL, WRITES, Wrong};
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

/// The runs that ended had a third of the time of all threads, and made three quarters of all parts.
pub(super) fn statements_that_ended(look: &Look) -> Vec<Value> {
    look.statements([200_000, 120], [600_000, 160])
}

/// Together with those that still run it's half of the time of all threads.
pub(super) fn statements_that_run(look: &Look) -> Vec<Value> {
    look.statements([200_000, 0], [200_000, 0])
}

impl Look<'_> {
    /// The statement of the shop, and one of somebody else that had too little to be named.
    fn statements(&self, [threads_ms, new_parts]: [u64; 2], [all_threads_ms, all_new_parts]: [u64; 2]) -> Vec<Value> {
        let until = self.at.now.timestamp_micros() - 1_000_000;
        let row = |family: &str, user: &str, threads_ms: u64, new_parts: u64, statement: &str| {
            json!({
                "node": NODE, "family": family, "by_user": user, "application": CLIENT[1], "host": CLIENT[2],
                "used_database": self.database(), "runs": 4, "threads_ms": threads_ms, "new_parts": new_parts,
                "from_us": until - 120_000_000, "until_us": until, "all_threads_ms": all_threads_ms,
                "all_new_parts": all_new_parts, "statement": statement, "statement_complete": 1, "statement_closed": 1,
            })
        };
        let sql = if self.is_short_of(Shortage::Merges) { WRITES } else { SQL };
        let little = row("17", "reports", all_threads_ms / 20, all_new_parts / 20, "SELECT count() FROM customers");
        vec![row(FAMILY, CLIENT[0], threads_ms, new_parts, sql), little]
    }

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
