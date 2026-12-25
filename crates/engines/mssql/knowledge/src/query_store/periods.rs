//! Query Store period aggregation uses only the native population selected for the read.

use culprit_model::{t, workload::HistoryWording};

/// What Query Store says about a comparison that its history covers in part, and about its numbered plans.
pub const HISTORY_WORDING: HistoryWording = HistoryWording {
    coverage: |share| t!("core.changes.coverage.query_store", share = share),
    incomplete: || t!("core.changes.reason.query_store"),
    plan_switch: Some(|from, to, what| match what {
        None => t!("core.changes.switch.query_store", from = from, to = to),
        Some(what) => {
            t!("core.changes.switch.query_store_what", from = from, to = to, what = what.message().render())
        }
    }),
};

/// Queries that a comparison keeps, by their time in both periods. The read asks for one more, to know whether there are
/// others.
pub const MAX_QUERIES: usize = 400;
/// Period boundaries snap to the start of the Query Store interval they fall in.
fn snapped(b0: &str, r0: &str) -> String {
    format!(
        r#"
DECLARE @b0 datetimeoffset = {b0}, @r0 datetimeoffset = {r0};
SELECT @b0 = ISNULL((SELECT MAX(start_time) FROM sys.query_store_runtime_stats_interval WHERE start_time <= @b0 AND end_time > @b0), @b0);
SELECT @r0 = ISNULL((SELECT MAX(start_time) FROM sys.query_store_runtime_stats_interval WHERE start_time <= @r0 AND end_time > @r0), @r0);"#
    )
}

fn intervals_cte(b0: &str, r0: &str, r1: &str, population: &super::sql::PopulationSql, workload: &str) -> String {
    format!(
        r#"{snap}
DECLARE @r1 datetimeoffset = {r1};
{relation}, s AS (
  SELECT {population_projection}, p.query_id, rs.plan_id, CASE WHEN i.start_time >= @r0 THEN 1 ELSE 0 END AS recent,
         rs.count_executions AS n, rs.culprit_duration_us AS total_us, rs.min_duration AS min_us, rs.max_duration AS max_us,
         i.start_time, i.end_time
  FROM culprit_runtime rs
  JOIN sys.query_store_runtime_stats_interval i ON i.runtime_stats_interval_id = rs.runtime_stats_interval_id
  JOIN sys.query_store_plan p ON p.plan_id = rs.plan_id
  JOIN sys.query_store_query q ON q.query_id = p.query_id
  JOIN sys.query_store_query_text t ON t.query_text_id = q.query_text_id
  WHERE i.start_time >= @b0 AND i.start_time < @r1 AND {population} AND {workload}
)"#,
        snap = snapped(b0, r0),
        relation = super::sql::relation(false).trim_end(),
        population = population.predicate,
        population_projection = population.projection,
    )
}

pub fn per_plan_sql(
    b0: &str,
    r0: &str,
    r1: &str,
    population: &super::sql::PopulationSql,
    workload: &str,
    first: &str,
) -> String {
    format!(
        r#"{cte},
agg AS (
  SELECT replica_group_id, query_id, plan_id, recent, SUM(n) AS executions, SUM(total_us) / 1000.0 AS total_ms,
         MIN(min_us) / 1000.0 AS min_ms, MAX(max_us) / 1000.0 AS max_ms, MIN(start_time) AS first_start
  FROM s GROUP BY replica_group_id, query_id, plan_id, recent
),
top_q AS (SELECT TOP ({limit}) query_id FROM agg GROUP BY query_id ORDER BY SUM(total_ms) DESC)
SELECT a.replica_group_id, a.query_id, a.plan_id, a.recent, a.executions, a.total_ms, a.min_ms, a.max_ms, {first} AS first_start
FROM agg a JOIN top_q t ON t.query_id = a.query_id
"#,
        cte = intervals_cte(b0, r0, r1, population, workload),
        limit = MAX_QUERIES + 1,
    )
}

pub fn totals_sql(
    b0: &str,
    r0: &str,
    r1: &str,
    population: &super::sql::PopulationSql,
    workload: &str,
    start: &str,
    end: &str,
) -> String {
    format!(
        r#"{cte}
SELECT replica_group_id, recent, SUM(n) AS executions, SUM(total_us) / 1000.0 AS total_ms,
       {start} AS period_start, {end} AS period_end
FROM s GROUP BY replica_group_id, recent
"#,
        cte = intervals_cte(b0, r0, r1, population, workload),
    )
}

/// Global intervals do not establish that a replica group was recording. A partitioned period counts only
/// intervals with native rows for that exact group; an idle or unobserved interval cannot prove query absence.
pub fn coverage_sql(b0: &str, r0: &str, r1: &str, predicate: Option<&str>, until: &str) -> String {
    let membership = predicate.map_or_else(String::new, |predicate| format!(
        " AND EXISTS (SELECT 1 FROM sys.query_store_runtime_stats rs WHERE rs.runtime_stats_interval_id=i.runtime_stats_interval_id AND {predicate})"
    ));
    format!(
        r#"{snap}
DECLARE @r1 datetimeoffset = {r1};
SELECT SUM(CASE WHEN start_time < @r0 THEN CAST(DATEDIFF(second, start_time, CASE WHEN end_time > @r0 THEN @r0 ELSE end_time END) AS float) ELSE 0 END) AS covered,
       CAST(DATEDIFF(second, @b0, @r0) AS float) AS wanted,
       SUM(CASE WHEN start_time >= @r0 THEN CAST(DATEDIFF(second, start_time, CASE WHEN end_time > @r1 THEN @r1 ELSE end_time END) AS float) ELSE 0 END) AS recent_covered,
       CAST(DATEDIFF(second, @r0, @r1) AS float) AS recent_wanted,
       {until} AS recorded_until
FROM sys.query_store_runtime_stats_interval i
WHERE start_time >= @b0 AND start_time < @r1{membership}
"#,
        snap = snapped(b0, r0),
    )
}
