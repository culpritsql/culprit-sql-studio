//! Node-native cumulative counters, separate from QPM's independently evictable cache and from SQL definitions.
use super::metadata::Metadata;
use super::*;
use culprit_core::{Error, ErrorCode, MeasurementScope, ResetMarker};
use std::collections::{BTreeMap, BTreeSet};
mod temporary;
pub(crate) use temporary::{Projection as TemporaryProjection, projection as temporary_projection, temporary_work};
#[cfg(test)]
mod tests;
pub(crate) const SOURCE: &str = "ysql-node-pg-stat-statements";
pub(crate) async fn columns(reader: &mut impl QueryRead, relation: &str) -> Result<BTreeSet<String>> {
    reader.query(&format!("SELECT attname FROM pg_catalog.pg_attribute WHERE attrelid='{}'::regclass AND attnum>0 AND NOT attisdropped",relation.replace('\'',"''")),128)
        .await?.iter().map(|row|text(row,"attname")).collect()
}
pub(crate) struct Layout {
    pub columns: BTreeSet<String>,
    pub function: String,
    pub total: &'static str,
}
impl Layout {
    pub(crate) async fn read(
        reader: &mut impl QueryRead,
        meta: &Metadata,
        profile: &culprit_core::Profile,
    ) -> Result<Self> {
        if meta.probe.statement_role.is_some() {
            return Err(Error::new(ErrorCode::PermissionDenied, culprit_core::t!("collection.invalid_source")));
        }
        let schema = meta
            .probe
            .statement_schema
            .as_deref()
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, culprit_core::t!("collection.unsupported")))?;
        let function = profile.dialect().qualified(&[schema, "pg_stat_statements"]);
        let member = one(reader,&format!("SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
            JOIN pg_catalog.pg_depend d ON d.classid='pg_catalog.pg_proc'::regclass AND d.objid=p.oid AND d.deptype='e'
            JOIN pg_catalog.pg_extension e ON e.oid=d.refobjid JOIN pg_catalog.pg_roles r ON r.oid=p.proowner
            WHERE e.extname='pg_stat_statements' AND n.nspname='{}' AND p.proname='pg_stat_statements'
            AND p.pronargs=1 AND p.proargtypes='16'::oidvector AND r.rolsuper AND NOT p.prosecdef) AS trusted",schema.replace('\'',"''"))).await?;
        if !flag(&member, "trusted")? {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        let columns = columns(reader, &function).await?;
        let total = if columns.contains("total_exec_time") { "total_exec_time" } else { "total_time" };
        if !["userid", "dbid", "queryid", "query", "calls", "rows", total].iter().all(|name| columns.contains(*name)) {
            return Err(invalid());
        }
        Ok(Self { columns, function, total })
    }
    pub(crate) fn query(
        &self,
        meta: &Metadata,
        definitions: bool,
        limit: usize,
        sql_bytes: usize,
        grammar: &culprit_core::dialect::GrammarProfile,
    ) -> Result<String> {
        if definitions {
            use culprit_yugabyte_knowledge::family::statements::{Selection, StatementLayout};
            let schema = meta.probe.statement_schema.as_deref().ok_or_else(invalid)?;
            let layout = StatementLayout {
                execution_time_columns: self.total == "total_exec_time",
                top_level: self.columns.contains("toplevel"),
            };
            let sql = layout.query(
                grammar,
                schema,
                meta.probe.oid,
                meta.probe.statement_role,
                Selection::Definitions { max_sql_bytes: u32::try_from(sql_bytes).unwrap_or(u32::MAX) },
                u32::try_from(limit).unwrap_or(u32::MAX),
            );
            let toplevel = if layout.top_level { ",top_level::text AS toplevel" } else { "" };
            return Ok(format!(
                "SELECT user_oid AS userid,database_oid AS dbid,query_id AS queryid,text AS sql,
                 text_bytes AS source_text_bytes{toplevel} FROM ({sql}) native_definition"
            ));
        }
        let mut fields = vec![
            "s.userid::text AS userid".into(),
            "s.dbid::text AS dbid".into(),
            "s.queryid::text AS queryid".into(),
            format!("{} AS observed_at", crate::probe::timestamp("pg_catalog.clock_timestamp()")),
        ];
        if self.columns.contains("toplevel") {
            fields.push("s.toplevel::text AS toplevel".into());
        }
        fields.extend(metrics(self, meta).iter().map(|metric| format!("s.{0}::text AS {0}", metric.column)));
        fields.push(temporary_projection(&self.columns, TemporaryProjection::Point));
        // This capture retains cumulative native counters from one node and never fetches query text.
        Ok(format!(
            "SELECT {} FROM {}(false) s WHERE s.dbid={} LIMIT {limit}",
            fields.join(","),
            self.function,
            meta.probe.oid
        ))
    }
}
struct Metric {
    column: &'static str,
    key: RuntimeMetricKey,
    unit: RuntimeMetricUnit,
    integer: bool,
}
fn metrics(layout: &Layout, meta: &Metadata) -> Vec<Metric> {
    let mut metrics = vec![
        Metric { column: "calls", key: RuntimeMetricKey::Executions, unit: RuntimeMetricUnit::Count, integer: true },
        Metric { column: "rows", key: RuntimeMetricKey::Rows, unit: RuntimeMetricUnit::Count, integer: true },
        Metric {
            column: layout.total,
            key: RuntimeMetricKey::Duration,
            unit: RuntimeMetricUnit::Milliseconds,
            integer: false,
        },
    ];
    let instruments =
        crate::statement_metrics::Instruments { storage: meta.probe.metrics, rpc: meta.probe.rpc_metrics };
    for metric in crate::statement_metrics::METRICS {
        if metric.enabled(instruments) && layout.columns.contains(metric.column) {
            let column = metric.column;
            metrics.push(Metric {
                column,
                key: RuntimeMetricKey::Native(format!("ysql.{column}")),
                unit: if metric.milliseconds { RuntimeMetricUnit::Milliseconds } else { RuntimeMetricUnit::Count },
                integer: !metric.milliseconds,
            });
        }
    }
    metrics
}
fn identity(row: &Row, meta: &Metadata) -> Result<NativeQueryIdentity> {
    qualified_identity(&culprit_yugabyte_knowledge::family::statements::identity(row)?, meta)
}

fn qualified_identity(
    native: &culprit_yugabyte_knowledge::family::statements::StatementIdentity,
    meta: &Metadata,
) -> Result<NativeQueryIdentity> {
    if native.database_oid != meta.probe.oid {
        return Err(invalid());
    }
    let query_id = native.query_id.to_string();
    let mut qualifiers = BTreeMap::from([
        ("database_oid".into(), native.database_oid.to_string()),
        ("node".into(), meta.node.clone()),
        ("userid".into(), native.user_oid.to_string()),
    ]);
    if let Some(top_level) = native.top_level {
        qualifiers.insert("toplevel".into(), top_level.to_string());
    }
    let identity = NativeQueryIdentity { query_id, qualifiers };
    if culprit_core::native_spec(crate::native_owner()).statement_counter_member(&identity).is_none() {
        return Err(invalid());
    }
    Ok(identity)
}
pub(crate) fn counters(row: &Row, layout: &Layout, meta: &Metadata) -> Result<StatementCounterSample> {
    let mut totals = metrics(layout, meta)
        .into_iter()
        .map(|spec| {
            Ok(StatementCounter {
                key: spec.key,
                unit: spec.unit,
                total: if spec.integer {
                    MeasurementValue::Integer(integer(row, spec.column)?.to_string())
                } else {
                    MeasurementValue::Real(number(row, spec.column)?)
                },
            })
        })
        .collect::<Result<Vec<_>>>()?;
    totals.extend(temporary::counters(row)?);
    let sample = StatementCounterSample {
        member: Some(culprit_core::engines::ysql_node_member(&meta.node).ok_or_else(invalid)?),
        identity: identity(row, meta)?,
        scope: MeasurementScope::Node,
        observed_at: text(row, "observed_at")?,
        reset: ResetMarker::Unknown,
        totals,
        distributions: vec![],
    };
    if sample.is_valid() { Ok(sample) } else { Err(invalid()) }
}
pub(crate) fn definition(
    row: &Row,
    meta: &Metadata,
    source: &CollectionDescription,
    sql_bytes: usize,
    grammar: &culprit_core::dialect::GrammarProfile,
) -> Result<QueryDefinition> {
    let statement = culprit_yugabyte_knowledge::family::statements::identity(row)?;
    let identity = qualified_identity(&statement, meta)?;
    let native = culprit_yugabyte_knowledge::family::statements::definition(row, statement, "sql")?;
    let sql = native.text;
    let (origin, monitoring_template_id) = sql
        .as_deref()
        .map_or((StatementOrigin::Unknown, None), |text| StatementOrigin::from_sql_for_grammar(text, grammar));
    let source_text_bytes = native.text_bytes.map(String::from);
    let payload = match sql {
        Some(sql) if sql.len() <= sql_bytes => DefinitionPayload::sql_with_grammar(&sql, grammar),
        Some(_) => return Err(invalid()),
        None => DefinitionPayload::Unavailable {
            reason: if source_text_bytes
                .as_deref()
                .and_then(|value| value.parse::<usize>().ok())
                .is_some_and(|bytes| bytes > sql_bytes)
            {
                PayloadUnavailable::Oversized
            } else {
                PayloadUnavailable::Missing
            },
        },
    };
    Ok(QueryDefinition {
        variant_family: None,
        id: identity.definition_id(source)?,
        identity,
        origin,
        monitoring_template_id,
        context: BTreeMap::new(),
        context_available: false,
        source_text_bytes,
        sql: payload,
    })
}
