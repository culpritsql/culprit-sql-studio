//! What every server of these tests says about its statements, its settings and its tables. No trouble shows in them.
use super::database::{DATABASE_OID, Database, Fields, Release, iso, rows, rows_or, some};
use culprit_pgwire::scripted_server::Reply;
use serde_json::json;
use std::{collections::BTreeMap, time::Duration};

/// The one statement that the server has counted.
pub(super) const QUERY: &str = "6012345678901234567";
/// The columns of `pg_stat_statements` 1.12, which PostgreSQL 18 ships, with the counters of that statement. Those without a
/// value depend on the database. The files that create the view:
/// https://github.com/postgres/postgres/tree/REL_18_STABLE/contrib/pg_stat_statements
const STATEMENT: &[(&str, &str)] = &[
    ("userid", "16391"),
    ("dbid", ""),
    ("toplevel", "true"),
    ("queryid", QUERY),
    ("query", "SELECT o.id FROM orders o WHERE o.customer_id = $1 FOR UPDATE"),
    ("plans", "0"),
    ("total_plan_time", "0"),
    ("min_plan_time", "0"),
    ("max_plan_time", "0"),
    ("mean_plan_time", "0"),
    ("stddev_plan_time", "0"),
    ("calls", ""),
    ("total_exec_time", ""),
    ("min_exec_time", "0.25"),
    ("max_exec_time", "4.5"),
    ("mean_exec_time", "0.5"),
    ("stddev_exec_time", "0.125"),
    ("rows", ""),
    ("shared_blks_hit", "364816"),
    ("shared_blks_read", "310"),
    ("shared_blks_dirtied", "20114"),
    ("shared_blks_written", "0"),
    ("local_blks_hit", "0"),
    ("local_blks_read", "0"),
    ("local_blks_dirtied", "0"),
    ("local_blks_written", "0"),
    ("temp_blks_read", "0"),
    ("temp_blks_written", "0"),
    ("shared_blk_read_time", "0"),
    ("shared_blk_write_time", "0"),
    ("local_blk_read_time", "0"),
    ("local_blk_write_time", "0"),
    ("temp_blk_read_time", "0"),
    ("temp_blk_write_time", "0"),
    ("wal_records", ""),
    ("wal_fpi", "14"),
    ("wal_bytes", "5472240"),
    ("wal_buffers_full", "0"),
    ("jit_functions", "0"),
    ("jit_generation_time", "0"),
    ("jit_inlining_count", "0"),
    ("jit_inlining_time", "0"),
    ("jit_optimization_count", "0"),
    ("jit_optimization_time", "0"),
    ("jit_emission_count", "0"),
    ("jit_emission_time", "0"),
    ("jit_deform_count", "0"),
    ("jit_deform_time", "0"),
    ("parallel_workers_to_launch", "0"),
    ("parallel_workers_launched", "0"),
    ("stats_since", ""),
    ("minmax_stats_since", ""),
];

/// Name, value, unit and context. Each has the default of PostgreSQL 18, except for the last one.
/// https://www.postgresql.org/docs/18/runtime-config.html
const SETTINGS: &[(&str, &str, Option<&str>, &str)] = &[
    ("autovacuum", "on", None, "sighup"),
    ("autovacuum_analyze_scale_factor", "0.1", None, "sighup"),
    ("autovacuum_analyze_threshold", "50", None, "sighup"),
    ("autovacuum_freeze_max_age", "200000000", None, "postmaster"),
    ("autovacuum_multixact_freeze_max_age", "400000000", None, "postmaster"),
    ("autovacuum_vacuum_max_threshold", "100000000", None, "sighup"),
    ("autovacuum_vacuum_scale_factor", "0.2", None, "sighup"),
    ("autovacuum_vacuum_threshold", "50", None, "sighup"),
    ("constraint_exclusion", "partition", None, "user"),
    ("data_checksums", "on", None, "internal"),
    ("default_statistics_target", "100", None, "user"),
    ("effective_cache_size", "524288", Some("8kB"), "user"),
    ("effective_io_concurrency", "16", None, "user"),
    ("jit", "on", None, "user"),
    ("jit_above_cost", "100000", None, "user"),
    ("lock_timeout", "0", Some("ms"), "user"),
    ("log_lock_waits", "off", None, "superuser"),
    ("maintenance_work_mem", "65536", Some("kB"), "user"),
    ("max_connections", "100", None, "postmaster"),
    ("max_parallel_workers_per_gather", "2", None, "user"),
    ("pg_stat_statements.max", "5000", None, "postmaster"),
    ("pg_stat_statements.track", "top", None, "superuser"),
    ("pg_stat_statements.track_planning", "off", None, "superuser"),
    ("random_page_cost", "4", None, "user"),
    ("seq_page_cost", "1", None, "user"),
    ("shared_buffers", "16384", Some("8kB"), "postmaster"),
    ("statement_timeout", "0", Some("ms"), "user"),
    ("stats_fetch_consistency", "cache", None, "user"),
    ("track_activities", "on", None, "superuser"),
    ("track_io_timing", "off", None, "superuser"),
    ("track_wal_io_timing", "off", None, "superuser"),
    ("wal_compression", "off", None, "superuser"),
    ("work_mem", "4096", Some("kB"), "user"),
];
/// Without it, a slot would never lose its log.
const KEPT_LOG_MB: &str = "1024";

/// The columns of the view in this release, with their values.
fn columns(release: &Release) -> impl Iterator<Item = (&'static str, &'static str)> {
    let renamed = release.renamed.iter().copied().collect::<BTreeMap<_, _>>();
    STATEMENT.iter().filter_map(move |(name, value)| Some((renamed.get(name).copied().unwrap_or(Some(*name))?, *value)))
}

/// What the read of the database's own facts says about the extension.
pub(super) fn extension(release: &Release) -> Fields {
    let columns: Vec<_> = columns(release).map(|(name, _)| name).collect();
    vec![
        ("pgss_max_entries", some(5_000)),
        ("pgss_version", some(release.extension)),
        ("pgss_schema", some("public")),
        ("pgss_columns", some(json!(columns))),
        ("pgss_info", some("t")),
    ]
}

pub(super) fn answers(database: &Database, sql: &str, asked_about: &[String]) -> Option<Reply> {
    Some(if sql.contains(r#""pg_stat_statements"(false) s"#) {
        statements(database, sql)
    } else if sql.contains("FROM pg_catalog.pg_settings WHERE name=ANY(") {
        settings(asked_about)
    } else if sql.starts_with("SELECT k.oid::text AS table_oid") {
        // No trouble is about a table, so the lists of them and of their indexes are empty.
        rows_or(&["table_oid"], [])
    } else if sql.starts_with("SELECT found.*, listed.all_rows") {
        rows_or(&["all_rows"], [])
    } else {
        return None;
    })
}

/// The one statement, or what the server says about the number of its statements.
fn statements(database: &Database, sql: &str) -> Reply {
    let since = iso(database.at.lasts_from - Duration::from_secs(30 * 86_400));
    let known = columns(database.release).map(|(name, value)| {
        let value = match name {
            "dbid" => some(DATABASE_OID),
            "stats_since" | "minmax_stats_since" => some(&since),
            "calls" | "rows" | "wal_records" => some(database.calls),
            "total_exec_time" => some(database.calls / 2),
            _ => some(value),
        };
        (name, value)
    });
    let own = [
        ("observed_at", some(database.now())),
        ("all_reset", some(&since)),
        ("removals", some(0)),
        ("statements", some(1)),
    ];
    // There are more places than statements, so no amount is the least one with a place.
    let least = ["w0", "w1", "w2", "w3", "w4"].map(|name| (name, None));
    let place = |name: &str| [",", " FROM"].iter().filter_map(|end| sql.rfind(&format!(" AS {name}{end}"))).max();
    let mut asked: Vec<_> =
        known.chain(own).chain(least).filter_map(|column| Some((place(column.0)?, column))).collect();
    asked.sort_by_key(|(place, _)| *place);
    rows([asked.into_iter().map(|(_, column)| column).collect::<Fields>()])
}

fn settings(asked_about: &[String]) -> Reply {
    let row = |name: &'static str, value: &str, default: &str, unit: Option<&str>, context: &str| -> Fields {
        vec![
            ("name", some(name)),
            ("setting", some(value)),
            ("unit", unit.and_then(some)),
            ("boot_value", some(default)),
            ("reset_value", some(value)),
            ("source", some(if value == default { "default" } else { "configuration file" })),
            ("reset_source", None),
            ("context", some(context)),
            ("pending_restart", some("f")),
        ]
    };
    let defaults = SETTINGS.iter().map(|(name, value, unit, context)| row(name, value, value, *unit, context));
    let kept = row("max_slot_wal_keep_size", KEPT_LOG_MB, "-1", Some("MB"), "sighup");
    let names: Vec<_> = kept.iter().map(|(column, _)| *column).collect();
    let is_asked = |row: &Fields| asked_about.iter().any(|asked| Some(asked) == row[0].1.as_ref());
    rows_or(&names, defaults.chain([kept]).filter(is_asked))
}
