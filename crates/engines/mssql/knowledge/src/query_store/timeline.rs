//! Native time buckets keep their interval and replica membership explicit.

/// Bucket number of an interval's start: whole buckets since 1970-01-01 UTC.
fn bucket_expr(minutes: u32) -> String {
    format!("DATEDIFF(minute, '19700101', CAST(SWITCHOFFSET(i.start_time, '+00:00') AS datetime2(0))) / {minutes}")
}

pub fn totals_sql(
    minutes: u32,
    population: &super::sql::PopulationSql,
    window: &str,
    membership: &str,
    workload: &str,
) -> String {
    let bucket = bucket_expr(minutes);
    format!(
        r#"
{window}
{relation}
SELECT {population_projection},{bucket} AS bucket,
  SUM(rs.count_executions) AS executions,
  SUM(rs.culprit_duration_us) / 1000.0 AS total_ms
FROM culprit_runtime rs
JOIN sys.query_store_runtime_stats_interval i ON i.runtime_stats_interval_id = rs.runtime_stats_interval_id
JOIN sys.query_store_plan p ON p.plan_id = rs.plan_id
JOIN sys.query_store_query q ON q.query_id = p.query_id
JOIN sys.query_store_query_text t ON t.query_text_id = q.query_text_id
WHERE {membership} AND {population} AND {workload}
GROUP BY {bucket}{population_group} OPTION(MAXDOP 1)
"#,
        population = population.predicate,
        population_projection = population.projection,
        population_group = population.group_by,
        relation = super::sql::relation(false),
    )
}

pub fn per_query_sql(
    minutes: u32,
    ids: &[i64],
    population: &super::sql::PopulationSql,
    window: &str,
    membership: &str,
    identity: &str,
) -> String {
    let bucket = bucket_expr(minutes);
    let ids =
        if ids.is_empty() { "NULL".to_owned() } else { ids.iter().map(i64::to_string).collect::<Vec<_>>().join(",") };
    format!(
        r#"
{window}
{relation}
SELECT {population_projection},{identity}, {bucket} AS bucket,
  SUM(rs.count_executions) AS executions,
  SUM(rs.culprit_duration_us) / 1000.0 AS total_ms
FROM culprit_runtime rs
JOIN sys.query_store_runtime_stats_interval i ON i.runtime_stats_interval_id = rs.runtime_stats_interval_id
JOIN sys.query_store_plan p ON p.plan_id = rs.plan_id
JOIN sys.query_store_query q ON q.query_id=p.query_id
WHERE {membership} AND {population} AND p.query_id IN ({ids})
GROUP BY p.query_id, {bucket}{population_group},q.context_settings_id,q.object_id,q.query_hash,q.initial_compile_start_time OPTION(MAXDOP 1)
"#,
        population = population.predicate,
        population_projection = population.projection,
        population_group = population.group_by,
        relation = super::sql::relation(false)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_query_sql_formats_typed_integer_ids() {
        let population = super::super::sql::PopulationSql {
            projection: "NULL AS replica_group_id".into(),
            predicate: "1=1".into(),
            group_by: String::new(),
        };
        let sql = per_query_sql(15, &[3, 8], &population, "", "1=1", "p.query_id");
        assert!(sql.contains("AND p.query_id IN (3,8)"), "{sql}");
        let empty = per_query_sql(15, &[], &population, "", "1=1", "p.query_id");
        assert!(empty.contains("AND p.query_id IN (NULL)"), "{empty}");
    }
}
