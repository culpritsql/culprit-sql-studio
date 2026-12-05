//! Native statement ownership at a qualified local node.

use std::collections::BTreeSet;

use crate::family::statements::StatementIdentity;
use culprit_model::{NativeQueryIdentity, Result};
use culprit_protocol::CollectionStop;

pub const SOURCE: &str = "ysql-node-pg-stat-statements";

/// Native TServer identity shared by YSQL read contexts and statement-counter qualification. This is a member
/// identifier, not a process generation, database identity or proof of cluster-wide visibility.
pub fn node_member(node: &str) -> Option<culprit_model::SharedResourceIdentity> {
    use culprit_model::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
    (node.len() == 32
        && node.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && node.bytes().any(|byte| byte != b'0'))
    .then(|| SharedResourceIdentity {
        engine: culprit_yugabyte_portable::ID,
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("yugabyte-tserver-uuid"),
        native: NativeIdentity::new(node),
    })
}

pub fn counter_member(identity: &culprit_model::NativeQueryIdentity) -> Option<culprit_model::SharedResourceIdentity> {
    fn oid(value: &str) -> bool {
        value.parse::<u32>().ok().is_some_and(|number| number > 0 && number.to_string() == value)
    }
    if !identity.is_valid()
        || !identity.query_id.parse::<i64>().ok().is_some_and(|value| value.to_string() == identity.query_id)
        || !identity.qualifiers.get("database_oid").is_some_and(|value| oid(value))
        || !identity.qualifiers.get("userid").is_some_and(|value| oid(value))
        || identity.qualifiers.get("toplevel").is_some_and(|value| !matches!(value.as_str(), "true" | "false"))
    {
        return None;
    }
    node_member(identity.qualifiers.get("node")?)
}

pub fn local_identity(native: StatementIdentity, database_oid: u32, node: &str) -> Result<NativeQueryIdentity> {
    let invalid = || CollectionStop::InvalidPage.error();
    if native.database_oid != database_oid {
        return Err(invalid());
    }
    let mut identity = native.qualified("database_oid");
    identity.qualifiers.insert("node".into(), node.into());
    counter_member(&identity).map(|_| identity).ok_or_else(invalid)
}

pub const READ_BLOCKS: &str = "temp_blks_read";
pub const WRITTEN_BLOCKS: &str = "temp_blks_written";
pub const READ_TIME: &str = "temp_blk_read_time";
pub const WRITE_TIME: &str = "temp_blk_write_time";
pub const BLOCK_BYTES: &str = "temp_block_bytes";

#[derive(Clone, Copy)]
pub enum Projection {
    Point,
    SingleIdentityGroup,
}

pub fn projection(columns: &BTreeSet<String>, projection: Projection) -> String {
    let mut fields = [READ_BLOCKS, WRITTEN_BLOCKS, READ_TIME, WRITE_TIME]
        .into_iter()
        .map(|column| {
            if !columns.contains(column) {
                return format!("NULL::text AS {column}");
            }
            match projection {
                Projection::Point => format!("s.{column}::text AS {column}"),
                // Existing scan query-id groups can combine users or top-level contexts. Preserve only a
                // single original native row; do not assign pooled work to a representative statement.
                Projection::SingleIdentityGroup => {
                    format!("CASE WHEN count(*)=1 THEN min({column})::text END AS {column}")
                }
            }
        })
        .collect::<Vec<_>>();
    fields.push(format!("pg_catalog.current_setting('block_size',true)::text AS {BLOCK_BYTES}"));
    fields.join(",")
}

fn ranked_sql(
    relation: &str,
    columns: &std::collections::BTreeSet<String>,
    database_oid: u32,
    user_oid: Option<u32>,
    cluster: bool,
    limit: usize,
) -> Result<String> {
    use crate::statement_metrics::METRICS;
    let time_column = |modern: &str, legacy: &str| {
        if columns.contains(modern) {
            Ok(modern.to_string())
        } else if columns.contains(legacy) {
            Ok(legacy.to_string())
        } else {
            Err(culprit_model::Error::invalid(culprit_model::t!("provider.yugabyte.error.no_time_columns")))
        }
    };
    let total = time_column("total_exec_time", "total_time")?;
    let min = time_column("min_exec_time", "min_time")?;
    let max = time_column("max_exec_time", "max_time")?;
    let mean = time_column("mean_exec_time", "mean_time")?;
    let stddev = time_column("stddev_exec_time", "stddev_time")?;
    let unavailable_columns = std::collections::BTreeSet::new();
    let temporary = projection(if cluster { &unavailable_columns } else { columns }, Projection::SingleIdentityGroup);
    let native_identity = if cluster {
        "NULL::text AS native_userid,NULL::text AS native_toplevel,0::bigint AS native_rows".into()
    } else {
        format!(
            "CASE WHEN count(*)=1 THEN min(userid)::text END AS native_userid,{} AS native_toplevel,count(*)::text AS native_rows",
            if columns.contains("toplevel") {
                "CASE WHEN count(*)=1 THEN min(toplevel::text) END"
            } else {
                "NULL::text"
            }
        )
    };
    let role_filter = user_oid.map(|role| format!(" AND userid={role}")).unwrap_or_default();
    let extras = METRICS
        .iter()
        .map(|metric| {
            let column = metric.column;
            let sql_type = if metric.exact_count { "numeric" } else { "float8" };
            if columns.contains(column) {
                format!("CASE WHEN count({column})=count(*) THEN sum({column}::{sql_type}) END AS {column}")
            } else {
                format!("NULL::{sql_type} AS {column}")
            }
        })
        .collect::<Vec<_>>()
        .join(",");
    // Project only the fields used here. A whole-row JSON conversion also fetches latency histograms and every
    // unrelated column across the global FDW, before aggregating even a small top-query request.
    Ok(format!(
        "WITH grouped AS (
         SELECT queryid::text AS id,min(query) AS text,sum(calls::float8) AS calls,
         sum({total}::float8) AS ms,sum(rows::float8) AS rows,
         min({min}::float8) AS min_ms,max({max}::float8) AS max_ms,
         sum(calls::float8*(power({stddev}::float8,2)+power({mean}::float8,2))) AS moment,
         {extras},{temporary},{native_identity} FROM {relation} WHERE dbid={} AND calls>0{role_filter}
         AND rtrim(query) NOT LIKE '%/* culprit */' GROUP BY queryid)
         SELECT *,sum(ms) OVER() AS all_ms,sum(calls) OVER() AS all_calls,count(*) OVER() AS all_queries
         FROM grouped ORDER BY ms DESC,id LIMIT {}",
        database_oid, limit
    ))
}

/// One ranked workload read after the native view and visible role have been admitted.
pub async fn acquire_ranked<R, F>(
    relation: &str,
    columns: &std::collections::BTreeSet<String>,
    database_oid: u32,
    user_oid: Option<u32>,
    cluster: bool,
    top: u32,
    query: impl FnOnce(String, usize) -> F,
) -> Result<(Vec<R>, bool)>
where
    R: culprit_protocol::NativeRow,
    F: std::future::Future<Output = Result<(Vec<R>, bool)>>,
{
    let limit = top.clamp(1, 1000) as usize;
    let sql = ranked_sql(relation, columns, database_oid, user_oid, cluster, limit)?;
    query(sql, limit).await
}

pub fn grouped_identity(
    row: &impl culprit_protocol::NativeRow,
    database_oid: u32,
    node: Option<&str>,
    cluster: bool,
) -> Option<NativeQueryIdentity> {
    if cluster || row.value("native_rows").flatten() != Some("1") {
        return None;
    }
    let mut qualifiers = std::collections::BTreeMap::from([
        ("database_oid".into(), database_oid.to_string()),
        ("node".into(), node?.into()),
        ("userid".into(), row.value("native_userid").flatten()?.into()),
    ]);
    if let Some(toplevel) = row.value("native_toplevel").flatten().map(str::to_owned) {
        qualifiers.insert("toplevel".into(), toplevel);
    }
    let identity = NativeQueryIdentity { query_id: row.value("id").flatten()?.into(), qualifiers };
    counter_member(&identity).map(|_| identity)
}
