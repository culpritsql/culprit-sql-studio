//! Node-native cumulative counters, separate from QPM's independently evictable cache and from SQL definitions.
use super::metadata::Metadata;
use super::*;
use culprit_model::{
    Error, ErrorCode, MeasurementScope, ResetMarker,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
};
use culprit_protocol::{CollectionBudget, CollectionStop, StatementCounter, StatementCounterSample};
use culprit_yugabyte_knowledge::family::statements as family;
use std::collections::BTreeSet;
mod temporary;
use culprit_yugabyte_knowledge::statements::{Projection as TemporaryProjection, projection as temporary_projection};
pub(crate) use temporary::temporary_work;
#[cfg(test)]
mod tests;
pub(crate) use culprit_yugabyte_knowledge::statements::SOURCE;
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
        profile: &culprit_model::Profile,
    ) -> Result<Self> {
        if meta.probe.statement_role.is_some() {
            return Err(Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source")));
        }
        let schema = meta
            .probe
            .statement_schema
            .as_deref()
            .ok_or_else(|| Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")))?;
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
        grammar: &culprit_model::GrammarProfile,
    ) -> Result<String> {
        let mut fields = family::entry_columns(!definitions, self.columns.contains("toplevel"));
        let (function, user_oid, limit) = if definitions {
            let schema = meta.probe.statement_schema.as_deref().ok_or_else(invalid)?;
            fields.extend(
                family::DefinitionColumn::Sql
                    .columns(sql_bytes.min(CollectionBudget::upper_limits().max_sql_bytes as usize)),
            );
            (
                format!("{}.pg_stat_statements", grammar.quote_strict(schema)),
                meta.probe.statement_role,
                limit.min(culprit_model::limits::MAX_CAPTURE_ROWS as usize),
            )
        } else {
            fields.extend(metrics(self, meta).iter().map(|metric| format!("s.{0}::text AS {0}", metric.column)));
            fields.push(temporary_projection(&self.columns, TemporaryProjection::Point));
            (self.function.clone(), None, limit)
        };
        // This capture retains cumulative native counters from one node.
        Ok(family::point_sql(&function, meta.probe.oid, user_oid, definitions, &fields, limit))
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
    let instruments = culprit_yugabyte_knowledge::statement_metrics::Instruments {
        storage: meta.probe.metrics,
        rpc: meta.probe.rpc_metrics,
    };
    for metric in culprit_yugabyte_knowledge::statement_metrics::METRICS {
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
pub(crate) fn counters(row: &Row, layout: &Layout, meta: &Metadata) -> Result<StatementCounterSample> {
    let mut totals = metrics(layout, meta)
        .into_iter()
        .map(|spec| {
            Ok(StatementCounter {
                key: spec.key,
                unit: spec.unit,
                total: if spec.integer {
                    MeasurementValue::Integer(family::integer(row, spec.column)?.ok_or_else(invalid)?.into())
                } else {
                    MeasurementValue::Real(family::nonnegative(row, spec.column)?.ok_or_else(invalid)?)
                },
            })
        })
        .collect::<Result<Vec<_>>>()?;
    totals.extend(temporary::counters(row)?);
    let sample = StatementCounterSample {
        member: Some(culprit_yugabyte_knowledge::statements::node_member(&meta.node).ok_or_else(invalid)?),
        identity: culprit_yugabyte_knowledge::statements::local_identity(
            family::identity(row)?,
            meta.probe.oid,
            &meta.node,
        )?,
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
) -> Result<(culprit_model::NativeQueryIdentity, family::StatementDefinition)> {
    let statement = family::identity(row)?;
    let identity = culprit_yugabyte_knowledge::statements::local_identity(statement, meta.probe.oid, &meta.node)?;
    let native = family::definition(row, statement, family::DefinitionColumn::Sql.alias())?;
    Ok((identity, native))
}
