//! Owner-specific SQL used by more than one acquisition route.

use crate::sql_parameter::SqlParameter;
use crate::sql_time::{utc_local_iso, utc_offset_precise_iso};

pub const MICROSECONDS_PER_MILLISECOND: f64 = 1000.0;
pub fn milliseconds(microseconds: f64) -> f64 {
    microseconds / MICROSECONDS_PER_MILLISECOND
}

/// This relation carries native units; aggregation is a source operation, not another counter interpretation.
pub fn relation(with_tempdb: bool) -> String {
    let tempdb = if with_tempdb { "r.avg_tempdb_space_used * r.count_executions" } else { "CAST(NULL AS float)" };
    format!(
        r#"WITH culprit_runtime AS (
 SELECT /* culprit */ r.*,
  r.avg_duration*r.count_executions AS culprit_duration_us,
  r.avg_cpu_time*r.count_executions AS culprit_cpu_us,
  r.avg_logical_io_reads*r.count_executions AS culprit_logical_reads,
  r.avg_physical_io_reads*r.count_executions AS culprit_physical_reads,
  r.avg_rowcount*r.count_executions AS culprit_rows,
  {tempdb} AS culprit_tempdb_pages,
  r.count_executions*(SQUARE(r.stdev_duration)+SQUARE(r.avg_duration)) AS culprit_sum_sq_us
 FROM sys.query_store_runtime_stats r
)
"#
    )
}

pub const WAIT_RELATION: &str = "WITH culprit_waits AS (SELECT /* culprit */ w.* FROM sys.query_store_wait_stats w)\n";

pub const INTERVAL_SQL: &str =
    "SELECT CAST(interval_length_minutes AS int) AS minutes FROM sys.database_query_store_options";

pub fn recommendations_sql() -> String {
    format!(
        r#"SELECT TOP (@P1) name,type,reason,score,valid_since AS native_valid_since,last_refresh,
 execute_action_start_time AS native_applied,is_executable_action,is_revertable_action,
 {valid} AS valid_since,{applied} AS applied_at,
 JSON_VALUE(state,'$.currentValue') AS state,JSON_VALUE(state,'$.reason') AS state_reason,
 JSON_VALUE(details,'$.planForceDetails.queryId') AS query_id,
 JSON_VALUE(details,'$.planForceDetails.regressedPlanId') AS regressed_plan_id,
 JSON_VALUE(details,'$.planForceDetails.recommendedPlanId') AS recommended_plan_id,
 JSON_VALUE(details,'$.planForceDetails.regressedPlanExecutionCount') AS regressed_executions,
 JSON_VALUE(details,'$.planForceDetails.recommendedPlanExecutionCount') AS recommended_executions,
 JSON_VALUE(details,'$.planForceDetails.regressedPlanAbortedCount') AS regressed_aborted,
 JSON_VALUE(details,'$.planForceDetails.recommendedPlanAbortedCount') AS recommended_aborted,
 JSON_VALUE(details,'$.planForceDetails.regressedPlanCpuTimeAverage') AS regressed_cpu,
 JSON_VALUE(details,'$.planForceDetails.recommendedPlanCpuTimeAverage') AS recommended_cpu,
 JSON_VALUE(details,'$.planForceDetails.regressedPlanCpuTimeStddev') AS regressed_cpu_stdev,
 JSON_VALUE(details,'$.planForceDetails.recommendedPlanCpuTimeStddev') AS recommended_cpu_stdev,
 JSON_VALUE(details,'$.implementationDetails.script') AS script,
 COALESCE(JSON_VALUE(details,'$.createIndexDetails.schema'),JSON_VALUE(details,'$.dropIndexDetails.schema')) AS index_schema,
 COALESCE(JSON_VALUE(details,'$.createIndexDetails.table'),JSON_VALUE(details,'$.dropIndexDetails.table')) AS index_table,
 COALESCE(JSON_VALUE(details,'$.createIndexDetails.indexName'),JSON_VALUE(details,'$.dropIndexDetails.indexName')) AS index_name,
 COALESCE(JSON_VALUE(details,'$.createIndexDetails.indexColumns'),JSON_VALUE(details,'$.dropIndexDetails.indexColumns')) AS index_columns,
 COALESCE(JSON_VALUE(details,'$.createIndexDetails.includedColumns'),JSON_VALUE(details,'$.dropIndexDetails.includedColumns')) AS included_columns,
 (SELECT {last} FROM sys.query_store_plan p WHERE p.query_id=TRY_CAST(JSON_VALUE(details,'$.planForceDetails.queryId') AS bigint)) AS last_execution
 FROM sys.dm_db_tuning_recommendations ORDER BY name OPTION(MAXDOP 1)"#,
        valid = utc_local_iso("valid_since"),
        applied = utc_local_iso("execute_action_start_time"),
        last = utc_offset_precise_iso("MAX(p.last_execution_time)")
    )
}
pub fn forced_plans_sql(with_forcing: bool) -> String {
    format!(
        "SELECT TOP (@P1) query_id,plan_id,force_failure_count,last_force_failure_reason_desc,{last} AS last_execution,{forcing} AS forcing FROM sys.query_store_plan WHERE is_forced_plan=1 ORDER BY plan_id OPTION(MAXDOP 1)",
        last = utc_offset_precise_iso("last_execution_time"),
        forcing = if with_forcing { "plan_forcing_type_desc" } else { "CAST(NULL AS nvarchar(60))" }
    )
}

pub fn cache_summary(database: &str) -> String {
    format!(
        r#"SELECT COUNT_BIG(*) AS total_plans,COUNT_BIG(cp.size_in_bytes) AS known_sizes,
 SUM(CAST(cp.size_in_bytes AS bigint)) AS total_bytes,
 SUM(CASE WHEN cp.usecounts=1 AND cp.objtype='Adhoc' THEN CAST(1 AS bigint) ELSE 0 END) AS adhoc_lookup_one_entries,
 SUM(CASE WHEN cp.usecounts=1 AND cp.objtype='Adhoc' THEN CAST(cp.size_in_bytes AS bigint) ELSE 0 END) AS adhoc_lookup_one_bytes,
 SUM(CASE WHEN cp.usecounts=1 AND cp.objtype='Prepared' THEN CAST(1 AS bigint) ELSE 0 END) AS prepared_lookup_one_entries,
 SUM(CASE WHEN cp.usecounts=1 AND cp.objtype='Prepared' THEN CAST(cp.size_in_bytes AS bigint) ELSE 0 END) AS prepared_lookup_one_bytes
 FROM sys.dm_exec_cached_plans cp CROSS APPLY sys.dm_exec_plan_attributes(cp.plan_handle) pa
 WHERE {database} OPTION(MAXDOP 1)"#
    )
}

/// A bound Query Store membership predicate shared by runtime and wait reads.
pub struct IntervalFilter {
    pub declaration: &'static str,
    pub membership: String,
    pub parameters: Vec<SqlParameter>,
}

pub const MAX_INTERVALS: usize = 4096;
pub const DECLARATION: &str = "DECLARE /* culprit */ @culprit_intervals xml=CONVERT(xml,@P1);\n";
pub const MEMBERSHIP: &str = "EXISTS(SELECT 1 FROM @culprit_intervals.nodes('/intervals/interval') n(x) WHERE i.runtime_stats_interval_id=x.value('@id[1]','bigint'))";

pub fn cached_workload_summary(relation: &str, database: &str, application: &str, first: &str, last: &str) -> String {
    format!(
        r#"WITH db_stats AS (
 SELECT qs.* {relation} WHERE {database} AND {application}
)
SELECT CONVERT(varchar(18),query_hash,1) AS query_hash,
 SUM(execution_count) AS executions, SUM(total_elapsed_time) AS duration_us,
 MAX(max_elapsed_time) AS maximum_us, MIN(min_elapsed_time) AS minimum_us,
 SUM(total_worker_time) AS worker_us, SUM(total_logical_reads) AS logical_reads,
 SUM(total_physical_reads) AS physical_reads, SUM(total_rows) AS row_total,
 COUNT(DISTINCT query_plan_hash) AS plan_count,
 SUM(CASE WHEN plan_handle={zero_handle} THEN CAST(1 AS bigint) ELSE 0 END) AS unqualified_entries,
 {first} AS first_seen, {last} AS last_seen,
 DATEDIFF(second,MIN(creation_time),GETDATE()) AS age_seconds
FROM db_stats GROUP BY query_hash OPTION(MAXDOP 1)"#,
        zero_handle = format_args!("0x{}", "00".repeat(64))
    )
}

/// SQL fragments built by the already-admitted native population selector.
pub struct PopulationSql {
    pub predicate: String,
    pub projection: String,
    pub group_by: String,
}
