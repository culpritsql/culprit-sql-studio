//! What the views of TimescaleDB 2.31 show of its jobs and of a continuous aggregate.
//! https://docs.timescale.com/api/latest/informational-views/
use super::database::{Database, Fields, iso, rows, some};
use culprit_pgwire::scripted_server::Reply;
use culprit_read::scripted_trouble::ServerTime;
use serde_json::json;
use std::time::Duration;

/// The job that refreshes the aggregate.
pub(super) struct Jobs {
    /// When each of its runs ended, and whether that one went well. The last one comes last.
    pub(super) runs: Vec<(ServerTime, bool)>,
    /// Up to when the aggregate has its rows.
    pub(super) materialized_until: ServerTime,
}

const JOB: u32 = 1_001;
const TOOK: Duration = Duration::from_secs(4);
/// By the number of its type, each column that the view has.
/// https://github.com/timescale/timescaledb/blob/2.31.0/sql/views.sql
const VIEWS: [(&str, &[(&str, u32)]); 5] = [
    (
        "continuous_aggregates",
        &[
            ("hypertable_schema", 19),
            ("hypertable_name", 19),
            ("view_schema", 19),
            ("view_name", 19),
            ("view_owner", 19),
            ("materialized_only", 16),
            ("compression_enabled", 16),
            ("materialization_hypertable_schema", 19),
            ("materialization_hypertable_name", 19),
            ("granular_refresh_enabled", 16),
            ("view_definition", 25),
        ],
    ),
    (
        "job_errors",
        &[
            ("job_id", 23),
            ("proc_schema", 25),
            ("proc_name", 25),
            ("pid", 23),
            ("start_time", 1184),
            ("finish_time", 1184),
            ("sqlerrcode", 25),
            ("err_message", 25),
        ],
    ),
    (
        "job_history",
        &[
            ("id", 20),
            ("job_id", 23),
            ("succeeded", 16),
            ("proc_schema", 25),
            ("proc_name", 25),
            ("pid", 23),
            ("start_time", 1184),
            ("finish_time", 1184),
            ("config", 3802),
            ("sqlerrcode", 25),
            ("err_message", 25),
        ],
    ),
    (
        "job_stats",
        &[
            ("hypertable_schema", 19),
            ("hypertable_name", 19),
            ("job_id", 23),
            ("last_run_started_at", 1184),
            ("last_successful_finish", 1184),
            ("last_run_status", 25),
            ("job_status", 25),
            ("last_run_duration", 1186),
            ("next_start", 1184),
            ("total_runs", 20),
            ("total_successes", 20),
            ("total_failures", 20),
        ],
    ),
    (
        "jobs",
        &[
            ("job_id", 23),
            ("application_name", 19),
            ("schedule_interval", 1186),
            ("max_runtime", 1186),
            ("max_retries", 23),
            ("retry_period", 1186),
            ("proc_schema", 19),
            ("proc_name", 19),
            ("owner", 4096),
            ("scheduled", 16),
            ("fixed_schedule", 16),
            ("config", 3802),
            ("next_start", 1184),
            ("initial_start", 1184),
            ("hypertable_schema", 19),
            ("hypertable_name", 19),
            ("check_schema", 19),
            ("check_name", 19),
        ],
    ),
];

/// Every database is asked whether it has the views.
pub(super) fn answers(database: &Database, sql: &str, asked_about: &[String]) -> Option<Reply> {
    if sql.contains("AS window_from") {
        // The read says from which moment on it counts the hours, and it asks again at its end. The driver asks for the
        // columns first, and says no moment then.
        let asked = asked_about.first().map_or(database.at.now, |at| at.parse().unwrap());
        let from = asked - Duration::from_secs(24 * 3_600);
        let found = VIEWS.iter().enumerate().map(|(at, (view, columns))| found(from, at, view, columns));
        let without = |(name, value): (&'static str, Option<String>)| {
            let is_of_postgresql = ["view_name", "role", "database_owner", "window_from"].contains(&name);
            (name, value.filter(|_| is_of_postgresql || database.jobs.is_some()))
        };
        return Some(rows(found.map(|view| view.into_iter().map(without).collect::<Fields>())));
    }
    database.jobs.as_ref()?.answers(database, sql)
}

fn found(from: ServerTime, at: usize, view: &str, columns: &[(&str, u32)]) -> Fields {
    let listed: Vec<_> = columns.iter().map(|(name, oid)| json!({"name": name, "oid": oid})).collect();
    let catalog = "17120.1,17120.3,17120.4,17120.5,17140.1,17140.2";
    vec![
        ("view_name", some(view)),
        ("extension_oid", some(17_000)),
        ("extension_version", some("2.31.0")),
        ("materialization_catalog", (view == "continuous_aggregates").then(|| catalog.to_owned())),
        ("view_oid", some(18_000 + at)),
        ("can_select", some("t")),
        ("columns", some(json!(listed))),
        ("role", some("culprit")),
        ("database_owner", some("t")),
        ("successful_runs_logged", some("on")),
        ("window_from", some(iso(from))),
    ]
}

impl Jobs {
    fn answers(&self, database: &Database, sql: &str) -> Option<Reply> {
        let has = |part| sql.contains(part);
        if has("FROM timescaledb_information.job_history r") {
            // The last failure comes first, then the others, and in each part the newest first.
            let mut runs: Vec<_> = self.runs.iter().rev().collect();
            runs.sort_by_key(|(_, succeeded)| *succeeded);
            let all = some(runs.len());
            let listed = runs.into_iter().map(|(ended, succeeded)| run(database, *ended, *succeeded));
            Some(rows(listed.map(|run| run.into_iter().chain([("all_rows", all.clone())]).collect::<Fields>())))
        } else if has("FROM timescaledb_information.jobs j") {
            Some(rows([self.state(database)]))
        } else if has("FROM timescaledb_information.continuous_aggregates c") {
            Some(rows([self.aggregate(database, has("frontier.watermark"))]))
        } else {
            None
        }
    }

    fn state(&self, database: &Database) -> Fields {
        let (ended, succeeded) = *self.runs.last().unwrap();
        let failed = self.runs.iter().filter(|(_, succeeded)| !succeeded).count();
        let last_success = self.runs.iter().rfind(|(_, succeeded)| *succeeded).map(|(ended, _)| iso(*ended));
        let next = iso(ended + Duration::from_secs(3_600));
        vec![
            ("observed_at", some(database.now())),
            ("job_id", some(JOB)),
            ("proc_schema", some("_timescaledb_functions")),
            ("proc_name", some("policy_refresh_continuous_aggregate")),
            ("owner", some("shop_owner")),
            ("scheduled", some("true")),
            ("schedule_interval", some("01:00:00")),
            ("max_runtime", some("00:00:00")),
            ("max_retries", some(-1)),
            ("retry_period", some("01:00:00")),
            ("fixed_schedule", some("true")),
            ("check_schema", some("_timescaledb_functions")),
            ("check_name", some("policy_refresh_continuous_aggregate_check")),
            // The view itself, and not the table that holds its rows.
            ("hypertable_schema", some("public")),
            ("hypertable_name", some("orders_by_hour")),
            ("initial_start", some(iso(ended - Duration::from_secs(48 * 3_600)))),
            ("next_start", some(&next)),
            ("stats_present", some("true")),
            ("stats_job_status", some("Scheduled")),
            ("stats_last_run_status", some(if succeeded { "Success" } else { "Failed" })),
            ("stats_last_run_duration", some("00:00:04")),
            ("stats_total_runs", some(48)),
            ("stats_total_successes", some(48 - failed)),
            ("stats_total_failures", some(failed)),
            ("stats_last_run_started_at", some(iso(ended - TOOK))),
            ("stats_last_successful_finish", last_success),
            ("stats_next_start", some(next)),
            ("stats_last_run_finished_at", some(iso(ended))),
            ("runs_shown", some(true)),
            ("all_rows", some(1)),
            ("jobs_with_runs", some(1)),
        ]
    }

    fn aggregate(&self, database: &Database, with_materialization: bool) -> Fields {
        let mut row = vec![
            ("observed_at", some(database.now())),
            ("hypertable_schema", some("public")),
            ("hypertable_name", some("order_events")),
            ("view_schema", some("public")),
            ("view_name", some("orders_by_hour")),
            ("view_owner", some("shop_owner")),
            ("materialized_only", some("true")),
            ("compression_enabled", some("false")),
            ("materialization_hypertable_schema", some("_timescaledb_internal")),
            ("materialization_hypertable_name", some("_materialized_hypertable_2")),
            ("granular_refresh_enabled", some("false")),
            ("all_rows", some(1)),
        ];
        if with_materialization {
            row.extend([
                ("mat_hypertable_id", some(2)),
                ("watermark", some(self.materialized_until.timestamp_micros())),
                ("lowest_modified_value", None),
                ("greatest_modified_value", None),
            ]);
        }
        row
    }
}

fn run(database: &Database, ended: ServerTime, succeeded: bool) -> Fields {
    vec![
        ("observed_at", some(database.now())),
        ("native_run_id", some(ended.timestamp())),
        ("succeeded", some(succeeded)),
        ("job_id", some(JOB)),
        ("process_id", some(20_114)),
        // https://www.postgresql.org/docs/18/errcodes-appendix.html: lock_not_available
        ("sql_state", (!succeeded).then(|| "55P03".to_owned())),
        ("proc_schema", some("_timescaledb_functions")),
        ("proc_name", some("policy_refresh_continuous_aggregate")),
        ("started_at", some(iso(ended - TOOK))),
        ("finished_at", some(iso(ended))),
    ]
}
