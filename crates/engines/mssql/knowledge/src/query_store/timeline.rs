//! Native time buckets keep their interval and replica membership explicit.

use std::num::NonZeroU32;

use culprit_model::Result;

use crate::{row::invalid_data, sql_parameter::SqlParameter};

/// Upper bound on Query Store query IDs bound into a single per-query timeline statement
/// (well below SQL Server's 2,100-parameter RPC cap after interval and bucket parameters).
pub const MAX_PER_QUERY_IDS: usize = 512;

/// Bucket number of an interval's start: whole buckets since 1970-01-01 UTC.
fn bucket_expr(param_index: usize) -> String {
    format!(
        "DATEDIFF(minute, '19700101', CAST(SWITCHOFFSET(i.start_time, '+00:00') AS datetime2(0))) / @P{param_index}"
    )
}

pub fn totals_sql(
    minutes: NonZeroU32,
    first_param_index: usize,
    population: &super::sql::PopulationSql,
    window: &str,
    membership: &str,
    workload: &str,
) -> Result<(String, Vec<SqlParameter>)> {
    if first_param_index == 0 {
        return Err(invalid_data());
    }
    let bucket = bucket_expr(first_param_index);
    let sql = format!(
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
    );
    Ok((sql, vec![SqlParameter::Integer(i64::from(minutes.get()))]))
}

pub fn per_query_sql(
    minutes: NonZeroU32,
    ids: &[i64],
    first_param_index: usize,
    population: &super::sql::PopulationSql,
    window: &str,
    membership: &str,
    identity: &str,
) -> Result<(String, Vec<SqlParameter>)> {
    if first_param_index == 0 || ids.len() > MAX_PER_QUERY_IDS || ids.iter().any(|id| *id <= 0) {
        return Err(invalid_data());
    }
    let bucket = bucket_expr(first_param_index);
    let mut parameters = Vec::with_capacity(1 + ids.len());
    parameters.push(SqlParameter::Integer(i64::from(minutes.get())));
    let query_filter = if ids.is_empty() {
        "1=0".to_owned()
    } else {
        let mut placeholders = Vec::with_capacity(ids.len());
        for (offset, &id) in ids.iter().enumerate() {
            let index = first_param_index.checked_add(1 + offset).ok_or_else(invalid_data)?;
            placeholders.push(format!("@P{index}"));
            parameters.push(SqlParameter::Integer(id));
        }
        format!("p.query_id IN ({})", placeholders.join(","))
    };
    let sql = format!(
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
WHERE {membership} AND {population} AND {query_filter}
GROUP BY p.query_id, {bucket}{population_group},q.context_settings_id,q.object_id,q.query_hash,q.initial_compile_start_time OPTION(MAXDOP 1)
"#,
        population = population.predicate,
        population_projection = population.projection,
        population_group = population.group_by,
        relation = super::sql::relation(false)
    );
    Ok((sql, parameters))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn population() -> super::super::sql::PopulationSql {
        super::super::sql::PopulationSql {
            projection: "NULL AS replica_group_id".into(),
            predicate: "1=1".into(),
            group_by: String::new(),
        }
    }

    #[test]
    fn totals_and_per_query_sql_bind_bucket_minutes_and_positive_ids_as_parameters() {
        let population = population();
        let minutes = NonZeroU32::new(47).unwrap();

        let (totals, totals_params) = totals_sql(minutes, 2, &population, "", "1=1", "1=1").unwrap();
        assert!(totals.contains("/ @P2 AS bucket"), "{totals}");
        assert!(totals.contains("GROUP BY DATEDIFF(minute, '19700101', CAST(SWITCHOFFSET(i.start_time, '+00:00') AS datetime2(0))) / @P2"), "{totals}");
        assert!(!totals.contains("47"), "{totals}");
        assert_eq!(totals_params, vec![SqlParameter::Integer(47)]);

        let (sql, params) =
            per_query_sql(minutes, &[300_001, 800_002], 2, &population, "", "1=1", "p.query_id").unwrap();
        assert!(sql.contains("AND p.query_id IN (@P3,@P4)"), "{sql}");
        assert!(sql.contains("/ @P2 AS bucket"), "{sql}");
        assert!(!sql.contains("300001") && !sql.contains("800002") && !sql.contains("47"), "{sql}");
        assert_eq!(
            params,
            vec![SqlParameter::Integer(47), SqlParameter::Integer(300_001), SqlParameter::Integer(800_002)]
        );

        let (empty, empty_params) = per_query_sql(minutes, &[], 2, &population, "", "1=1", "p.query_id").unwrap();
        assert!(empty.contains("AND 1=0"), "{empty}");
        assert!(!empty.contains("p.query_id IN"), "{empty}");
        assert_eq!(empty_params, vec![SqlParameter::Integer(47)]);
    }

    #[test]
    fn timeline_sql_refuses_non_positive_ids_excess_counts_and_zero_param_index() {
        let population = population();
        let minutes = NonZeroU32::new(15).unwrap();

        assert!(totals_sql(minutes, 0, &population, "", "1=1", "1=1").is_err());
        assert!(per_query_sql(minutes, &[1], 0, &population, "", "1=1", "p.query_id").is_err());
        for bad in [&[0_i64][..], &[-1], &[i64::MIN], &[1, 0], &[1, -5]] {
            assert!(per_query_sql(minutes, bad, 2, &population, "", "1=1", "p.query_id").is_err());
        }
        let too_many: Vec<i64> = (1..=(MAX_PER_QUERY_IDS as i64 + 1)).collect();
        assert!(per_query_sql(minutes, &too_many, 2, &population, "", "1=1", "p.query_id").is_err());
    }
}
