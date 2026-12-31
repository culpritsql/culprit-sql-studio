//! What a node says about its tables: replicas and queues, and work that it does later for somebody else.
use super::{
    MINUTE,
    node::{CLIENT, FAMILY, Look, NODE, Run, Wrong},
};
use culprit_read::scripted_trouble::Stage;
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum OfTables {
    MutationFails,
    ReplicaRetries,
    ReplicaIsReadOnly,
    ReplicaLostItsSession,
    ReplicaIsLate,
    SendingIsBlocked,
    InsertsFailLater,
    ViewFails,
    ViewIsSlow,
    QueryGotSlower,
}

/// What still fails after so long is an incident.
const STILL_FAILS: Duration = Duration::from_secs(300);
/// The replicas have their own limit for how far they can be behind.
const LATE_SECONDS: u64 = 300;
const USUAL_RUN: Duration = Duration::from_secs(2);
/// With one run each half minute, this is nearly 90 seconds more in a quarter of an hour.
const LONGER_RUN: Duration = Duration::from_millis(4_900);
const SLOW_RUN: Duration = Duration::from_secs(12);

impl Look<'_> {
    pub(super) fn is(&self, of: OfTables) -> bool {
        matches!(self.wrong, Wrong::Tables(wrong) if wrong == of)
    }

    fn seconds(&self) -> i64 {
        self.at.now.timestamp()
    }

    /// Since when this fails. Before the trouble, each case ends a second before it would be one.
    fn fails_since(&self, of: OfTables) -> Option<i64> {
        let below_the_limit = (STILL_FAILS - Duration::from_secs(1)).as_secs() as i64;
        match self.at.stage() {
            _ if !self.is(of) => None,
            Stage::BelowTheLimit => Some(self.seconds() - below_the_limit),
            Stage::Lasts => Some((self.at.lasts_from - STILL_FAILS).timestamp()),
            Stage::Over => None,
        }
    }

    /// How long a run of this query takes that ends now.
    pub(super) fn lasts(&self, of: OfTables) -> Duration {
        match (of, self.at.stage()) {
            (OfTables::QueryGotSlower, Stage::Lasts) => SLOW_RUN,
            (OfTables::QueryGotSlower, Stage::BelowTheLimit) if self.at.now >= self.at.lasts_from - 15 * MINUTE => {
                LONGER_RUN
            }
            _ => USUAL_RUN,
        }
    }
}

/// <https://clickhouse.com/docs/operations/system-tables/mutations>
pub(super) fn mutations(look: &Look) -> Vec<Value> {
    let row = |created: i64| {
        json!({
            "node": NODE, "database": look.database(), "table": "orders",
            "mutation_id": format!("mutation_{}.txt", created % 1_000_000), "created_seconds": created, "parts_to_do": 3,
            "latest_failed_part": "all_1_42_2", "last_failure_seconds": look.seconds(),
        })
    };
    look.fails_since(OfTables::MutationFails).map(row).into_iter().collect()
}

fn late_seconds(look: &Look) -> u64 {
    match look.at.stage() {
        _ if !look.is(OfTables::ReplicaIsLate) => 0,
        Stage::BelowTheLimit => LATE_SECONDS - 1,
        Stage::Lasts => LATE_SECONDS,
        Stage::Over => 0,
    }
}

/// <https://clickhouse.com/docs/operations/system-tables/replicas>
pub(super) fn replicas(look: &Look) -> Vec<Value> {
    let lost_its_session = look.fails_since(OfTables::ReplicaLostItsSession);
    let read_only = lost_its_session.or(look.fails_since(OfTables::ReplicaIsReadOnly));
    let late = late_seconds(look);
    vec![json!({
        "node": NODE, "database": look.database(), "table": "orders", "replica_name": NODE,
        "is_readonly": u8::from(read_only.is_some()), "is_session_expired": u8::from(lost_its_session.is_some()),
        "queue_size": if late > 0 { 40 } else { 0 },
        "oldest_seconds": if late > 0 { look.seconds() as u64 - late } else { 0 }, "absolute_delay": late,
        "read_seconds": look.seconds(), "toUnixTimestamp(readonly_start_time)": read_only,
    })]
}

/// <https://clickhouse.com/docs/operations/system-tables/replication_queue>
pub(super) fn replication_queue(look: &Look) -> Vec<Value> {
    let task = |created: i64, kind: &str, source: &str, tries: u64| {
        json!({
            "node": NODE, "database": look.database(), "table": "orders", "replica_name": NODE,
            "source_replica": source, "node_name": "queue-0000000042", "type": kind, "num_tries": tries,
            "num_postponed": 0, "created_seconds": created, "attempted_seconds": if tries > 0 { look.seconds() } else { 0 },
            "has_exception": u8::from(tries > 0), "postpone_reason": null,
        })
    };
    let retries = look.fails_since(OfTables::ReplicaRetries).map(|created| task(created, "GET_PART", "node-2", 12));
    // The oldest one is always there, also if nobody has tried it yet.
    let late = late_seconds(look);
    let waits = (late > 0).then(|| task(look.seconds() - late as i64, "MERGE_PARTS", NODE, 0));
    retries.into_iter().chain(waits).collect()
}

/// <https://clickhouse.com/docs/operations/system-tables/distribution_queue>
pub(super) fn distribution_queue(look: &Look) -> Vec<Value> {
    let is_blocked = match look.at.stage() {
        _ if !look.is(OfTables::SendingIsBlocked) => return vec![],
        Stage::BelowTheLimit => 0,
        Stage::Lasts => 1,
        Stage::Over => return vec![],
    };
    vec![json!({
        "node": NODE, "database": look.database(), "table": "orders_everywhere",
        "queue_id": "3F2A9C1D5E7B80461122334455667788990011223344556677889900AABBCCDD", "is_blocked": is_blocked,
        "error_count": 3, "data_files": 4, "data_compressed_bytes": 65_536, "last_error_seconds": look.seconds() - 20,
    })]
}

/// The log of queries has who stopped the sending when the trouble began, and that somebody started that of another table.
pub(super) fn sending_stops(look: &Look) -> Vec<Value> {
    let row = |of_table: &str, is_stop: u8, ended_us: i64, statement: &str| {
        json!({
            "node": NODE, "is_read": 1, "of_table": of_table, "is_stop": is_stop, "query_id": format!("7c9e-stop-{is_stop}"),
            "family": "31", "started_us": ended_us - 900, "ended_us": ended_us,
            "by_user": CLIENT[0], "application": CLIENT[1], "host": CLIENT[2], "statement": statement,
            "statement_complete": 1, "statement_closed": 1,
        })
    };
    let stopped = look.at.lasts_from.timestamp_micros() - 5_000;
    vec![
        row("orders_everywhere", 1, stopped, "SYSTEM STOP DISTRIBUTED SENDS orders_everywhere"),
        row("clicks_everywhere", 0, stopped - 600_000_000, "SYSTEM START DISTRIBUTED SENDS clicks_everywhere"),
    ]
}

/// <https://clickhouse.com/docs/operations/system-tables/asynchronous_insert_log>
pub(super) fn async_inserts(look: &Look) -> Vec<Value> {
    if !look.is(OfTables::InsertsFailLater) {
        return vec![];
    }
    let row = |run: Run| {
        let (queued, flushed) = run.us();
        json!({
            "node": NODE, "database": look.database(), "table": "orders", "query_id": run.id,
            "flush_query_id": run.id.replacen("7c9e", "f1a5", 1), "status": if run.is_in_trouble { "FlushError" } else { "Ok" },
            "queued_us": queued, "flushed_us": flushed, "bytes": 2_048,
        })
    };
    look.runs().take(look.asked.value("row_limit").parse().unwrap()).map(row).collect()
}

/// <https://clickhouse.com/docs/operations/system-tables/query_views_log>
pub(super) fn view_events(look: &Look) -> Vec<Value> {
    let fails = look.is(OfTables::ViewFails);
    if !fails && !look.is(OfTables::ViewIsSlow) {
        return vec![];
    }
    let slow_ms: u64 = look.asked.value("slow_ms").parse().unwrap();
    let row = |run: Run| {
        let (outcome, code) = if fails { ("ExceptionWhileProcessing", 241) } else { ("QueryFinish", 0) };
        json!({
            "node": NODE, "database": look.database(), "view_name": format!("{}.orders_by_day", look.database()),
            "view_target": format!("{}.days", look.database()), "initial_query_id": run.id, "ended_us": run.us().1,
            "view_duration_ms": if fails { 40 } else { slow_ms }, "outcome": outcome, "exception_code": code,
            "read_rows": 4_096, "written_rows": if fails { 0 } else { 30 }, "cpu_us": if fails { 9_000 } else { slow_ms * 900 },
        })
    };
    // The others are quick, and nobody asks for them.
    let shown = look.runs().filter(|run| run.is_in_trouble);
    shown.take(look.asked.value("row_limit").parse().unwrap()).map(row).collect()
}

/// The runs of the last quarter of an hour, beside those of the one before.
pub(super) fn distributed_regressions(look: &Look) -> Vec<Value> {
    if !look.is(OfTables::QueryGotSlower) {
        return vec![];
    }
    let [from, boundary, until] = ["compared_since", "since", "until"].map(|name| look.time(name));
    let (earlier, recent): (Vec<_>, Vec<_>) =
        (look.runs_between(from, boundary).collect(), look.runs_between(boundary, until).collect());
    let number = |name: &str| look.asked.value(name).parse::<f64>().unwrap();
    let sum = |runs: &[Run]| runs.iter().map(Run::ms).sum::<u64>();
    let average = |runs: &[Run]| sum(runs) as f64 / runs.len() as f64;
    let is_slower = earlier.len().min(recent.len()) as f64 >= number("min_runs")
        && average(&recent) >= (average(&earlier) * number("factor")).max(average(&earlier) + number("delta_ms"));
    if !is_slower {
        return vec![];
    }
    let longest = |runs: &[Run]| {
        let run = runs.iter().max_by_key(|run| (run.ms(), run.us().1)).unwrap();
        json!([run.id, run.us().0, run.us().1])
    };
    vec![json!({
        "node": NODE, "database": look.database(), "family": FAMILY, "from_us": from.timestamp_micros(),
        "boundary_us": boundary.timestamp_micros(), "until_us": until.timestamp_micros(), "earlier_runs": earlier.len(),
        "recent_runs": recent.len(), "earlier_ms": sum(&earlier), "recent_ms": sum(&recent),
        // As the query gets more rows, it needs that much longer.
        "earlier_rows": sum(&earlier) * 1_000, "recent_rows": sum(&recent) * 1_000,
        "earlier_example": longest(&earlier), "example": longest(&recent),
    })]
}
