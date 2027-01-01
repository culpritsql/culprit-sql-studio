//! Native statement ownership at a qualified local node.

use std::collections::BTreeSet;

use crate::{
    family::{
        QuotedRelation,
        statement_selection::{Amount, Selection, Work},
        statements as family,
    },
    row::{Columns, invalid},
    statement_metrics::{Instruments, METRICS},
};
use culprit_model::{
    Counter, GrammarProfile, MeasurementScope, NativeQueryIdentity, Profile, ResetMarker, Result,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
    workload::StatementTemporaryWork,
};
use culprit_protocol::{CollectionBudget, CollectionStop, NativeRow, StatementCounter, StatementCounterSample};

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

pub fn local_identity(native: family::StatementIdentity, database_oid: u32, node: &str) -> Result<NativeQueryIdentity> {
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
    relation: &QuotedRelation,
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
    relation: &QuotedRelation,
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

/// Bound `$1::text[]` carries `[qualified_relation]`.
pub const RELATION_COLUMNS_SQL: &str = "SELECT attname::text AS attname FROM pg_catalog.pg_attribute \
    WHERE attrelid=pg_catalog.to_regclass(($1::text[])[1]) AND attnum>0 AND NOT attisdropped";

/// Bound `$1::text[]` carries `[extension_schema]`.
pub const TRUSTED_EXTENSION_FUNCTION_SQL: &str = "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p \
    JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace \
    JOIN pg_catalog.pg_depend d ON d.classid='pg_catalog.pg_proc'::regclass AND d.objid=p.oid AND d.deptype='e' \
    JOIN pg_catalog.pg_extension e ON e.oid=d.refobjid JOIN pg_catalog.pg_roles r ON r.oid=p.proowner \
    WHERE e.extname='pg_stat_statements' AND n.nspname=($1::text[])[1] AND p.proname='pg_stat_statements' \
    AND p.pronargs=1 AND p.proargtypes='16'::oidvector AND r.rolsuper AND NOT p.prosecdef) AS trusted";

pub const STATEMENT_EXTENSION_SCHEMA_SQL: &str = "SELECT n.nspname::text AS schema FROM pg_catalog.pg_extension e \
    JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='pg_stat_statements'";

pub fn statement_relation(cluster: bool, schema: Option<&str>, profile: &Profile) -> Result<QuotedRelation> {
    if cluster {
        QuotedRelation::pg_catalog(profile, "gv$pg_stat_statements")
    } else {
        QuotedRelation::qualified(profile, schema.unwrap_or("pg_catalog"), "pg_stat_statements")
    }
}

/// Bound `$1::bigint[]` carries `[queryid]`.
pub fn own_statement_sql(relation: &QuotedRelation) -> String {
    format!(
        "SELECT query::text AS query FROM {relation} WHERE queryid=($1::bigint[])[1] \
         AND dbid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()) \
         AND pg_catalog.pg_get_userbyid(userid)=session_user AND current_user=session_user LIMIT 1"
    )
}

pub fn global_metric_settings_sql(relation: &QuotedRelation) -> String {
    format!(
        "SELECT server_uuid::text AS node,
        bool_or(name='yb_enable_pg_stat_statements_docdb_metrics' AND setting='on') AS metrics,
        bool_or(name='yb_enable_pg_stat_statements_rpc_stats' AND setting='on') AS rpc_metrics
        FROM {relation} WHERE name IN ('yb_enable_pg_stat_statements_docdb_metrics','yb_enable_pg_stat_statements_rpc_stats')
        GROUP BY server_uuid"
    )
}

/// Every column of `pg_stat_statements` that a capture can use.
pub(crate) fn known_columns() -> BTreeSet<String> {
    let own = ["userid", "dbid", "queryid", "query", "calls", "rows", "total_exec_time", "toplevel"];
    let temporary = [READ_BLOCKS, WRITTEN_BLOCKS, READ_TIME, WRITE_TIME];
    own.into_iter().chain(temporary).chain(METRICS.iter().map(|metric| metric.column)).map(str::to_owned).collect()
}

pub struct StatementLayout {
    pub columns: BTreeSet<String>,
    /// How to ask since when the node counts. An older one doesn't say it.
    pub epoch: Option<[String; 2]>,
    pub function: QuotedRelation,
    pub total: &'static str,
}

impl StatementLayout {
    pub fn from_columns(
        function: QuotedRelation,
        columns: BTreeSet<String>,
        epoch: Option<[String; 2]>,
    ) -> Result<Self> {
        let total = if columns.contains("total_exec_time") { "total_exec_time" } else { "total_time" };
        if !["userid", "dbid", "queryid", "query", "calls", "rows", total].iter().all(|name| columns.contains(*name)) {
            return Err(invalid());
        }
        Ok(Self { columns, epoch, function, total })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn query(
        &self,
        database_oid: u32,
        statement_schema: Option<&str>,
        statement_role: Option<u32>,
        instruments: Instruments,
        definitions: bool,
        listed: Option<&str>,
        limit: usize,
        sql_bytes: usize,
        grammar: &GrammarProfile,
    ) -> Result<String> {
        let mut fields = family::entry_columns(!definitions, self.columns.contains("toplevel"));
        let (function, user_oid, limit) = if definitions {
            let schema = statement_schema.ok_or_else(invalid)?;
            fields.extend(
                family::DefinitionColumn::Sql
                    .columns(sql_bytes.min(CollectionBudget::upper_limits().max_sql_bytes as usize)),
            );
            (
                QuotedRelation::strict_schema(grammar, schema, "pg_stat_statements")?,
                statement_role,
                limit.min(culprit_model::limits::MAX_CAPTURE_ROWS as usize),
            )
        } else {
            fields.extend(
                point_metrics(self, instruments).iter().map(|metric| format!("s.{0}::text AS {0}", metric.column)),
            );
            fields.push(projection(&self.columns, Projection::Point));
            fields.extend(self.epoch.iter().flatten().cloned());
            (self.function.clone(), None, limit)
        };
        // This capture retains cumulative native counters from one node.
        Ok(family::point_sql(
            &function,
            database_oid,
            user_oid,
            definitions.then_some(self.total),
            &fields,
            listed,
            limit,
        ))
    }
}

impl StatementLayout {
    /// The work by which a statement gets into a read. DocDB counts rows and requests where PostgreSQL counts blocks.
    pub fn selected_work(&self) -> Work {
        let present = |counters: Amount| -> Amount {
            counters.into_iter().filter(|(column, _)| self.columns.contains(*column)).collect()
        };
        let native = |name: &str| {
            let metrics = METRICS.iter().filter(|metric| metric.column == name);
            present(metrics.map(|metric| (metric.column, metric.point_key())).collect())
        };
        let temporary = vec![
            (READ_BLOCKS, RuntimeMetricKey::TemporaryBlocksRead),
            (WRITTEN_BLOCKS, RuntimeMetricKey::TemporaryBlocksWritten),
        ];
        Work {
            time: present(vec![(self.total, RuntimeMetricKey::Duration)]),
            others: [
                present(vec![("calls", RuntimeMetricKey::Executions)]),
                native("docdb_rows_scanned"),
                native("docdb_write_rpcs"),
                present(temporary),
            ],
        }
    }

    /// The counters whose sums a read gives for all statements, if it lists only some of them.
    fn sums(&self) -> [&str; 3] {
        ["calls", "rows", self.total]
    }

    pub fn survey_sql(&self, database_oid: u32, listed: u32) -> String {
        self.selected_work().survey_sql(&self.function, database_oid, listed, &self.sums())
    }

    pub fn declared_condition(&self) -> Result<String> {
        self.selected_work().declared_condition()
    }

    /// None if the node has no more statements than the read may list.
    pub fn selection(&self, survey: &impl NativeRow, listed: u32) -> Result<Option<Selection>> {
        let mut metrics = point_metrics(self, Instruments::default());
        // The sum over no statement is NULL, not 0. A node that has just started has none of this database yet.
        let has_sum = |column| survey.value(column).flatten().is_some();
        metrics.retain(|metric| self.sums().contains(&metric.column) && has_sum(metric.column));
        self.selected_work().selection(survey, listed, totals(survey, metrics)?)
    }
}

struct PointMetric {
    column: &'static str,
    key: RuntimeMetricKey,
    unit: RuntimeMetricUnit,
    integer: bool,
}

fn point_metrics(layout: &StatementLayout, instruments: Instruments) -> Vec<PointMetric> {
    let mut metrics = vec![
        PointMetric {
            column: "calls",
            key: RuntimeMetricKey::Executions,
            unit: RuntimeMetricUnit::Count,
            integer: true,
        },
        PointMetric { column: "rows", key: RuntimeMetricKey::Rows, unit: RuntimeMetricUnit::Count, integer: true },
        PointMetric {
            column: layout.total,
            key: RuntimeMetricKey::Duration,
            unit: RuntimeMetricUnit::Milliseconds,
            integer: false,
        },
    ];
    for metric in METRICS {
        if metric.enabled(instruments) && layout.columns.contains(metric.column) {
            let column = metric.column;
            metrics.push(PointMetric {
                column,
                key: metric.point_key(),
                unit: if metric.milliseconds { RuntimeMetricUnit::Milliseconds } else { RuntimeMetricUnit::Count },
                integer: !metric.milliseconds,
            });
        }
    }
    metrics
}

fn unsigned_text(row: &impl NativeRow, column: &str) -> Result<Option<String>> {
    match row.value(column).ok_or_else(invalid)? {
        Some(value) => {
            Counter::parse(value).map_err(|_| invalid())?;
            Ok(Some(value.to_owned()))
        }
        None => Ok(None),
    }
}

fn milliseconds(row: &impl NativeRow, column: &str) -> Result<Option<f64>> {
    match row.value(column).ok_or_else(invalid)? {
        Some(value) => {
            value.parse::<f64>().ok().filter(|value| value.is_finite() && *value >= 0.0).map(Some).ok_or_else(invalid)
        }
        None => Ok(None),
    }
}

fn read_temporary_work(row: &impl NativeRow) -> Result<StatementTemporaryWork> {
    let block_bytes = unsigned_text(row, BLOCK_BYTES)?
        .map(|bytes| bytes.parse::<u32>().ok().filter(|bytes| *bytes > 0).ok_or_else(invalid))
        .transpose()?;
    let work = StatementTemporaryWork::BlockIo {
        source: SOURCE.into(),
        bytes_per_block: block_bytes,
        read_blocks: unsigned_text(row, READ_BLOCKS)?.as_deref().map(Counter::parse).transpose()?,
        written_blocks: unsigned_text(row, WRITTEN_BLOCKS)?.as_deref().map(Counter::parse).transpose()?,
        read_time_ms: milliseconds(row, READ_TIME)?,
        write_time_ms: milliseconds(row, WRITE_TIME)?,
    };
    if work.is_valid() { Ok(work) } else { Err(invalid()) }
}

pub fn decode_temporary_work(row: &impl NativeRow) -> Result<Option<StatementTemporaryWork>> {
    let work = read_temporary_work(row)?;
    Ok(work.has_measurements().then_some(work))
}

pub fn decode_temporary_counters(row: &impl NativeRow) -> Result<Vec<StatementCounter>> {
    let StatementTemporaryWork::BlockIo {
        bytes_per_block,
        read_blocks,
        written_blocks,
        read_time_ms,
        write_time_ms,
        ..
    } = read_temporary_work(row)?
    else {
        return Err(invalid());
    };
    let mut counters = Vec::new();
    for (key, value) in [
        (RuntimeMetricKey::TemporaryBlocksRead, read_blocks),
        (RuntimeMetricKey::TemporaryBlocksWritten, written_blocks),
    ] {
        if let Some(value) = value {
            counters.push(StatementCounter {
                key,
                unit: RuntimeMetricUnit::Pages { bytes_per_page: bytes_per_block.ok_or_else(invalid)? },
                total: MeasurementValue::Integer(value),
            });
        }
    }
    for (key, value) in
        [(RuntimeMetricKey::TemporaryReadTime, read_time_ms), (RuntimeMetricKey::TemporaryWriteTime, write_time_ms)]
    {
        if let Some(value) = value {
            counters.push(StatementCounter {
                key,
                unit: RuntimeMetricUnit::Milliseconds,
                total: MeasurementValue::Real(value),
            });
        }
    }
    Ok(counters)
}

fn totals(row: &impl NativeRow, metrics: Vec<PointMetric>) -> Result<Vec<StatementCounter>> {
    let total = |spec: PointMetric| {
        let total = if spec.integer {
            MeasurementValue::Integer(family::integer(row, spec.column)?.ok_or_else(invalid)?)
        } else {
            MeasurementValue::Real(family::nonnegative(row, spec.column)?.ok_or_else(invalid)?)
        };
        Ok(StatementCounter { key: spec.key, unit: spec.unit, total })
    };
    metrics.into_iter().map(total).collect()
}

pub fn decode_statement_counters(
    row: &impl NativeRow,
    layout: &StatementLayout,
    node: &str,
    database_oid: u32,
    instruments: Instruments,
) -> Result<StatementCounterSample> {
    let mut totals = totals(row, point_metrics(layout, instruments))?;
    totals.extend(decode_temporary_counters(row)?);
    let sample = StatementCounterSample {
        member: Some(node_member(node).ok_or_else(invalid)?),
        identity: local_identity(family::identity(row)?, database_oid, node)?,
        scope: MeasurementScope::Node,
        observed_at: culprit_model::UtcInstant::parse(Columns(row).text("observed_at")?).map_err(|_| invalid())?,
        reset: ResetMarker::Unknown,
        totals,
        distributions: vec![],
    };
    if sample.is_valid() { Ok(sample) } else { Err(invalid()) }
}

pub fn decode_statement_definition(
    row: &impl NativeRow,
    node: &str,
    database_oid: u32,
) -> Result<family::CapturedStatement> {
    let statement = family::definition(row, family::DefinitionColumn::Sql.alias())?;
    let identity = local_identity(statement.identity, database_oid, node)?;
    statement.capture("database_oid", identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statement_lookup_queries_bind_dynamic_values() {
        let profile = &culprit_yugabyte_portable::PROFILE;
        assert!(RELATION_COLUMNS_SQL.contains("pg_catalog.to_regclass(($1::text[])[1])"));
        assert!(TRUSTED_EXTENSION_FUNCTION_SQL.contains("n.nspname=($1::text[])[1]"));
        let own = own_statement_sql(&statement_relation(false, Some("public"), profile).unwrap());
        assert!(own.contains("FROM \"public\".\"pg_stat_statements\" "));
        assert!(own.contains("queryid=($1::bigint[])[1]"));
        let spaced = QuotedRelation::qualified(profile, "stats views", "gv$pg_settings").unwrap();
        assert!(global_metric_settings_sql(&spaced).contains(r#"FROM "stats views"."gv$pg_settings""#));
    }

    #[test]
    fn native_picosecond_totals_keep_exact_precision_and_node_scope() {
        let sample = StatementCounterSample {
            member: crate::statements::node_member("0123456789abcdef0123456789abcdef"),
            identity: NativeQueryIdentity { query_id: "digest".into(), qualifiers: Default::default() },
            scope: culprit_model::MeasurementScope::Node,
            observed_at: culprit_model::UtcInstant::parse("2026-11-11T00:00:00Z").unwrap(),
            reset: culprit_model::time::ResetMarker::Unknown,
            totals: vec![StatementCounter {
                key: RuntimeMetricKey::Duration,
                unit: RuntimeMetricUnit::Picoseconds,
                total: MeasurementValue::count(u64::MAX),
            }],
            distributions: vec![],
        };
        assert!(sample.is_valid());
        let encoded = serde_json::to_value(&sample).unwrap();
        assert_eq!(encoded["scope"], "node");
        assert_eq!(encoded["totals"][0]["unit"]["kind"], "picoseconds");
        assert_eq!(encoded["totals"][0]["total"]["value"], u64::MAX.to_string());
        assert_eq!(serde_json::from_value::<StatementCounterSample>(encoded).unwrap(), sample);
    }
}
