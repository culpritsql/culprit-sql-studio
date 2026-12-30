use super::Kind;
use crate::query_store::reads::{catalog_sql, replicas};
use crate::row::{
    NativeRow, RowError, count, decode_rows, integer, invalid_data, optional_boolean, optional_integer, optional_text,
    optional_text_count, text,
};
use crate::session::{ReadError, SqlServerSession, stops_remaining_reads};
use crate::sql_parameter::SqlParameter;
use crate::sql_time::native_time;
use crate::workload_advice::capture::{TuningRow, TuningRows};
use crate::workload_advice::originals::{
    NativeForcedPlan, NativeQueryHint, NativeTuningRecommendation, TuningPlanStatistics,
};
use crate::workload_advice::{AutomaticTuningOption, QueryStoreScope};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::time::canonical_time;
use culprit_model::{Error, Result};
use culprit_protocol::CollectionStop;

/// SQL Server hides the names of objects from a login without VIEW DEFINITION, but not those of its own views. So a view
/// that isn't found here isn't there. No server has confirmed that yet: the live test for such a login still has to run.
///
/// Only a database in an availability group has readable secondaries on a server of one's own. Azure has them without such a
/// group, so nothing follows from its absence there.
pub const LAYOUT: &str = r#"SELECT
 CASE WHEN OBJECT_ID(N'sys.database_automatic_tuning_options') IS NOT NULL THEN 1 ELSE 0 END AS automatic_tuning,
 CASE WHEN OBJECT_ID(N'sys.dm_db_tuning_recommendations') IS NOT NULL THEN 1 ELSE 0 END AS recommendations,
 CASE WHEN OBJECT_ID(N'sys.query_store_plan') IS NOT NULL THEN 1 ELSE 0 END AS query_store,
 CASE WHEN OBJECT_ID(N'sys.query_store_query_hints') IS NOT NULL THEN 1 ELSE 0 END AS hints,
 CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.query_store_plan') AND name=N'plan_forcing_type_desc') THEN 1 ELSE 0 END AS forcing_type,
 CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.query_store_runtime_stats') AND name=N'replica_group_id') THEN 1 ELSE 0 END AS runtime_replica,
 CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.query_store_query_hints') AND name=N'replica_group_id') THEN 1 ELSE 0 END AS hint_replica,
 CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.query_store_query_hints') AND name=N'source') THEN 1 ELSE 0 END AS hint_source,
 CASE WHEN CONVERT(int,SERVERPROPERTY(N'EngineEdition')) IN (2,3,4) AND EXISTS(SELECT 1 FROM sys.databases WHERE database_id=DB_ID() AND group_database_id IS NULL) THEN 1 ELSE 0 END AS no_secondary"#;
const OPTIONS: &str = "SELECT TOP (@P1) name,desired_state_desc,actual_state_desc,reason_desc FROM sys.database_automatic_tuning_options ORDER BY name OPTION(MAXDOP 1)";
pub const PAYLOAD_NATIVE_BYTES: i64 = 256 * 1024;

#[derive(Clone)]
pub struct Layout {
    automatic_tuning: bool,
    recommendations: bool,
    query_store: bool,
    forcing_type: bool,
    runtime_replica: bool,
    /// The only group of replicas that writes into this Query Store.
    only_replica: Option<String>,
    /// Why nobody knows whether there is only one.
    unread_replicas: Option<Error>,
    hints: bool,
    hint_replica: bool,
    hint_source: bool,
}
impl Layout {
    pub async fn read<R: SqlServerSession>(reader: &mut R) -> Result<Self> {
        let rows = reader.query(LAYOUT, vec![], 2).await.map_err(ReadError::into_error)?;
        let [row] = rows.as_slice() else { return Err(invalid_data()) };
        let mut layout = Self::decode(row)?;
        if layout.query_store && layout.runtime_replica && layout.only_replica.is_none() {
            match replicas::read(reader).await {
                Ok(known) => layout.only_replica = replicas::only_group(known.as_ref()),
                Err(error) if stops_remaining_reads(&error) => return Err(error),
                // Without the list, nobody can say whose a plan is. The plans are still worth showing.
                Err(error) => layout.unread_replicas = Some(error),
            }
        }
        Ok(layout)
    }
    pub fn decode(row: &NativeRow) -> Result<Self> {
        let flag = |name| -> Result<bool> {
            match integer(row, name)? {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(invalid_data()),
            }
        };
        Ok(Self {
            automatic_tuning: flag("automatic_tuning")?,
            recommendations: flag("recommendations")?,
            query_store: flag("query_store")?,
            forcing_type: flag("forcing_type")?,
            runtime_replica: flag("runtime_replica")?,
            only_replica: (flag("no_secondary")? && flag("runtime_replica")?).then(|| replicas::PRIMARY.into()),
            unread_replicas: None,
            hints: flag("hints")?,
            hint_replica: flag("hint_replica")?,
            hint_source: flag("hint_source")?,
        })
    }
    pub fn plan_scope(&self) -> QueryStoreScope {
        match &self.only_replica {
            Some(id) => QueryStoreScope::ReplicaGroup { id: id.clone() },
            None if self.query_store && !self.runtime_replica => QueryStoreScope::Local,
            // The global is_forced_plan flag does not identify a replica group. No forcing-location read is implied.
            None => QueryStoreScope::Unknown,
        }
    }
    pub fn available(&self, kind: Kind) -> bool {
        match kind {
            Kind::Options => self.automatic_tuning,
            Kind::Recommendations => self.recommendations,
            Kind::ForcedPlans => self.query_store,
            Kind::Hints => self.query_store && self.hints,
        }
    }
}
pub async fn read_kind<R: SqlServerSession>(
    reader: &mut R,
    kind: Kind,
    layout: &Layout,
    limit: usize,
) -> Result<Option<TuningRows>> {
    if !layout.available(kind) {
        return Ok(None);
    }
    if limit == 0 || limit > 10_000 {
        return Err(CollectionStop::RowLimit.error());
    }
    let sql = match kind {
        Kind::Options => OPTIONS.into(),
        Kind::Recommendations => recommendations_sql(),
        Kind::ForcedPlans => forced_plans_sql(layout.forcing_type),
        Kind::Hints => hints_sql(layout.hint_replica, layout.hint_source),
    };
    let mut parameters = vec![SqlParameter::Integer((limit + 1) as i64)];
    if matches!(kind, Kind::Hints) {
        parameters.push(SqlParameter::Integer(PAYLOAD_NATIVE_BYTES));
    }
    let rows = reader.query(&sql, parameters, limit + 1).await.map_err(ReadError::into_error)?;
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    let mut keys = std::collections::BTreeSet::new();
    let mut unread_counts = Vec::new();
    let mut rows = decode_rows(&rows, &mut unread_counts, |row| {
        let fact = decode(row, kind, layout)?;
        if !fact.evidence().is_valid() || !keys.insert(fact.evidence().key()) {
            return Err(invalid_data().into());
        }
        Ok(fact)
    })?;
    // SQL Server would reserve memory to sort these, and more rows than the limit are refused, not cut.
    rows.sort_by(|left, right| match (left, right) {
        (TuningRow::Recommendation(left), TuningRow::Recommendation(right)) => left.name.cmp(&right.name),
        (TuningRow::ForcedPlan(left), TuningRow::ForcedPlan(right)) => {
            left.plan_id.parse::<i64>().ok().cmp(&right.plan_id.parse::<i64>().ok())
        }
        _ => std::cmp::Ordering::Equal,
    });
    let unread_replicas = layout.unread_replicas.clone().filter(|_| !kind.has_complete_attribution(&rows));
    Ok(Some(TuningRows { rows, unread_counts, unread_replicas }))
}
pub use crate::query_store::sql::{forced_plans_sql, recommendations_sql};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub fn hints_sql(replica: bool, source: bool) -> String {
    format!(
        "SELECT TOP (@P1) query_hint_id,query_id,{replica} AS replica_group_id,DATALENGTH(query_hint_text) AS source_bytes,CASE WHEN DATALENGTH(query_hint_text)<=@P2 THEN query_hint_text END AS query_hint_text,query_hint_failure_count,last_query_hint_failure_reason_desc,{source} FROM sys.query_store_query_hints ORDER BY query_hint_id{order} OPTION(MAXDOP 1)",
        replica = if replica { "replica_group_id" } else { "CAST(NULL AS bigint)" },
        source = if source {
            "source AS native_source,source_desc AS native_source_name"
        } else {
            "CAST(NULL AS int) AS native_source,CAST(NULL AS nvarchar(128)) AS native_source_name"
        },
        order = if replica { ",replica_group_id" } else { "" }
    )
}
/// The layout, and what each layout that a server can have selects.
pub(crate) fn templates() -> Vec<String> {
    let mut statements =
        vec![LAYOUT.to_owned(), catalog_sql::REPLICAS.to_owned(), OPTIONS.to_owned(), recommendations_sql()];
    statements.extend([false, true].map(forced_plans_sql));
    statements.extend([(false, false), (false, true), (true, false), (true, true)].map(|(r, s)| hints_sql(r, s)));
    statements
}
fn decode(row: &NativeRow, kind: Kind, layout: &Layout) -> Result<TuningRow, RowError> {
    let fact = match kind {
        Kind::Options => TuningRow::Option(AutomaticTuningOption {
            name: text(row, "name")?,
            desired: text(row, "desired_state_desc")?,
            actual: text(row, "actual_state_desc")?,
            reason: optional_text(row, "reason_desc")?,
        }),
        Kind::Recommendations => TuningRow::Recommendation(Box::new(recommendation(row, layout)?)),
        Kind::ForcedPlans => TuningRow::ForcedPlan(Box::new(NativeForcedPlan {
            plan_scope: layout.plan_scope(),
            query_id: integer(row, "query_id")?.to_string(),
            plan_id: integer(row, "plan_id")?.to_string(),
            failures: count(row, "force_failure_count")?,
            last_failure_reason: optional_text(row, "last_force_failure_reason_desc")?,
            last_execution_at: instant(row, "last_execution")?,
            forcing: optional_text(row, "forcing")?,
            reset: culprit_model::ResetMarker::Unknown,
        })),
        Kind::Hints => TuningRow::Hint(Box::new(NativeQueryHint {
            hint_id: integer(row, "query_hint_id")?.to_string(),
            query_id: integer(row, "query_id")?.to_string(),
            scope: hint_scope(row, layout)?,
            hint: hint_payload(row)?,
            failures: count(row, "query_hint_failure_count")?,
            last_failure_reason: optional_text(row, "last_query_hint_failure_reason_desc")?,
            native_source: crate::row::optional_code::<i32>(row, "native_source")?,
            native_source_name: optional_text(row, "native_source_name")?,
            reset: culprit_model::ResetMarker::Unknown,
        })),
    };
    Ok(fact)
}
fn hint_scope(row: &NativeRow, layout: &Layout) -> Result<QueryStoreScope> {
    Ok(match (layout.hint_replica, optional_integer(row, "replica_group_id")?) {
        (true, Some(id)) => QueryStoreScope::ReplicaGroup { id: id.to_string() },
        (false, Some(_)) => return Err(invalid_data()),
        (false, None) => layout.plan_scope(),
        (true, None) => QueryStoreScope::Unknown,
    })
}
fn recommendation(row: &NativeRow, layout: &Layout) -> Result<NativeTuningRecommendation, RowError> {
    let kind = text(row, "type")?;
    let script = optional_text(row, "script")?;
    let index =
        kind.to_ascii_lowercase().contains("index").then(|| super::recommended_index(row, script.as_deref())).flatten();
    Ok(NativeTuningRecommendation {
        plan_scope: layout.plan_scope(),
        name: text(row, "name")?,
        kind,
        reason: optional_text(row, "reason")?,
        state: optional_text(row, "state")?,
        state_reason: optional_text(row, "state_reason")?,
        score: crate::row::optional_code::<u8>(row, "score")?,
        query_id: native_id(row, "query_id")?,
        regressed: plan_statistics(row, "regressed")?,
        recommended: plan_statistics(row, "recommended")?,
        script: script
            .map(DefinitionPayload::for_native_display)
            .unwrap_or(DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }),
        index,
        valid_since_without_offset: local(row, "native_valid_since")?,
        last_refresh_without_offset: local(row, "last_refresh")?,
        applied_without_offset: local(row, "native_applied")?,
        valid_since_utc_estimate: instant(row, "valid_since")?,
        applied_utc_estimate: instant(row, "applied_at")?,
        last_execution_at: instant(row, "last_execution")?,
        is_executable: optional_boolean(row, "is_executable_action")?,
        is_revertable: optional_boolean(row, "is_revertable_action")?,
    })
}
fn plan_statistics(row: &NativeRow, prefix: &str) -> Result<TuningPlanStatistics, RowError> {
    Ok(TuningPlanStatistics {
        plan_id: native_id(row, &format!("{prefix}_plan_id"))?,
        executions: optional_text_count(row, &format!("{prefix}_executions"))?,
        aborted: optional_text_count(row, &format!("{prefix}_aborted"))?,
        avg_cpu_us: json_number(row, &format!("{prefix}_cpu"))?,
        stdev_cpu_us: json_number(row, &format!("{prefix}_cpu_stdev"))?,
    })
}
/// An ID that can't be read says nothing about which plan the row means, so unlike a count it fails the read.
fn native_id(row: &NativeRow, name: &str) -> Result<Option<String>> {
    Ok(optional_text_count(row, name)?.map(String::from))
}
fn json_number(row: &NativeRow, name: &str) -> Result<Option<f64>> {
    optional_text(row, name)?
        .map(|v| v.parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.0).ok_or_else(invalid_data))
        .transpose()
}
fn local(row: &NativeRow, name: &str) -> Result<Option<String>> {
    optional_text(row, name)?.map(|v| native_time(&v)).transpose()
}
fn instant(row: &NativeRow, name: &str) -> Result<Option<String>> {
    optional_text(row, name)?.map(|v| canonical_time(&v)).transpose()
}
fn hint_payload(row: &NativeRow) -> Result<DefinitionPayload> {
    let bytes = optional_integer(row, "source_bytes")?;
    match (bytes, optional_text(row, "query_hint_text")?) {
        (Some(bytes), None) if bytes > PAYLOAD_NATIVE_BYTES => {
            Ok(DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized })
        }
        (Some(bytes), Some(value))
            if bytes <= PAYLOAD_NATIVE_BYTES && value.encode_utf16().count() as i64 * 2 == bytes =>
        {
            Ok(DefinitionPayload::for_native_display(value))
        }
        _ => Err(invalid_data()),
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod read_tests;
