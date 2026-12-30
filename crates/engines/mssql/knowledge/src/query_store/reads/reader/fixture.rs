use crate::query_store::reads::fixture::summary_row;
use crate::query_store::reads::layout::NativeLayout;
use crate::query_store::reads::reader::Reader;
use crate::query_store::reads::replicas::fixture::row as replica;
use crate::query_store::reads::window_sql::fixture::{layout_row, row as window_row};
use crate::query_store::reads::{catalog_sql, replicas, runtime};
use crate::rights::HAS_DATABASE_PERFORMANCE_STATE;
use crate::row::{NativeRow, Val, replace};
use crate::row::{integer, invalid_data};
use crate::session::ReadResult;
use crate::session::scripted::FakeRead;
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::NativeQueryIdentity;
use culprit_model::Result;
use culprit_model::plan::digest;
use culprit_model::time::canonical_time;
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_protocol::{CollectionStop, SourceShutdown};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashMap;

pub fn layout() -> NativeRow {
    replace(&layout_row(), &[("replicas", Val::Int(1))])
}

pub fn lengths(definition: &NativeRow) -> NativeRow {
    NativeRow::of(
        &definition
            .columns()
            .filter(|(key, _)| matches!(*key, "id" | "source_bytes"))
            .map(|(key, value)| (key, value.clone()))
            .collect::<Vec<_>>(),
    )
}

/// What a server with two groups says before a batch knows which of them wrote. Here both did.
pub fn discovery() -> Vec<ReadResult<Vec<NativeRow>>> {
    let wrote = |group, query| {
        let ids = [("query_id", query), ("plan_id", query + 1), ("definition_plan_id", query + 1)];
        let row = replace(&summary_row(), &ids.map(|(name, id)| (name, Val::Int(id))));
        replace(&row, &[("replica_group_id", Val::Int(group)), ("is_forced", Val::Null)])
    };
    vec![
        Ok(vec![layout()]),
        Ok(vec![replica(1, 1, None), replica(7, 2, None)]),
        Ok(vec![window_row()]),
        Ok(vec![wrote(1, 3), wrote(7, 8)]),
    ]
}

pub fn reader(mut replies: Vec<ReadResult<Vec<NativeRow>>>) -> Reader<FakeRead> {
    let mut initial = discovery();
    initial.append(&mut replies);
    Reader::new(FakeRead::new(initial))
}

pub fn identities(definition: &NativeRow) -> HashMap<String, NativeQueryIdentity> {
    [("3".into(), crate::query_store::identity::query_identity(definition).unwrap())].into()
}

pub fn metadata_stages(metrics: Option<&ClientReadMetrics>) -> Value {
    let stage = |sql: &str| {
        let template_id = digest(sql.as_bytes());
        let metric =
            metrics.and_then(|metrics| metrics.templates.iter().find(|metric| metric.template_id == template_id));
        json!({"template_id":template_id,"read_metrics":metric})
    };
    json!({
        "layout":stage(crate::query_store::reads::runtime::LAYOUT),
        "replica_catalog":stage(crate::query_store::reads::catalog_sql::REPLICAS),
    })
}

pub fn after_shutdown(error: culprit_model::Error, shutdown: SourceShutdown) -> culprit_model::Error {
    if shutdown == SourceShutdown::Unconfirmed { CollectionStop::CancellationUnconfirmed.error() } else { error }
}

pub const MAX_CATALOG_ROWS: usize = crate::query_store::reads::replicas::MAX_REPLICA_GROUP_ROWS + 1;

pub const RUNTIME_SAMPLE_ROWS: usize = 3;

#[derive(Default, serde::Serialize)]
pub struct Observations {
    pub stage: Stage,
    pub before_rows: Option<usize>,
    pub before: Option<NativeProfilePoint>,
    pub runtime_rows: Option<usize>,
    pub runtime: Vec<RuntimeFragment>,
    pub after_rows: Option<usize>,
    pub after: Option<NativeProfilePoint>,
}

impl Observations {
    pub fn configuration_unchanged(&self) -> Option<bool> {
        self.before.as_ref()?.same_configuration(self.after.as_ref()?)
    }
}

#[derive(Default, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    #[default]
    NotStarted,
    Before,
    Runtime,
    After,
    Complete,
}

pub async fn observe<R: SqlServerSession>(
    owner: &mut R,
    original: &NativeQueryIdentity,
    database: &str,
    observations: &mut Observations,
) -> Result<()> {
    let query_id = original.query_id.parse::<i64>().ok().filter(|id| *id > 0).ok_or_else(invalid_data)?;
    if !original.is_valid() {
        return Err(invalid_data());
    }
    observations.stage = Stage::Before;
    read_profile(owner, database, &mut observations.before_rows, &mut observations.before).await?;
    observations.stage = Stage::Runtime;
    let rows = owner
        .query(
            &crate::query_store::reads::reader::fixture::runtime_sql(),
            vec![SqlParameter::Integer(query_id)],
            RUNTIME_SAMPLE_ROWS,
        )
        .await
        .map_err(ReadError::into_error)?;
    observations.runtime_rows = Some(rows.len());
    if rows.len() > RUNTIME_SAMPLE_ROWS {
        return Err(CollectionStop::RowLimit.error());
    }
    for row in rows {
        observations.runtime.push(RuntimeFragment::decode(&row, original)?);
    }
    observations.stage = Stage::After;
    read_profile(owner, database, &mut observations.after_rows, &mut observations.after).await?;
    observations.stage = Stage::Complete;
    Ok(())
}

/// Preserve each completed component before the next read. The production reader rejects multiple result sets.
pub async fn read_profile<R: SqlServerSession>(
    owner: &mut R,
    database: &str,
    observed_rows: &mut Option<usize>,
    point: &mut Option<NativeProfilePoint>,
) -> Result<()> {
    let mut rows = Vec::new();
    for (sql, limit) in [
        (crate::query_store::reads::reader::fixture::metadata_sql(), 1),
        (crate::query_store::reads::reader::fixture::TRACE_STATUS_SQL.into(), 1),
        (crate::query_store::reads::catalog_sql::REPLICAS.into(), MAX_CATALOG_ROWS),
    ] {
        let component = owner.query(&sql, vec![], limit).await.map_err(ReadError::into_error)?;
        if component.len() > limit {
            return Err(CollectionStop::RowLimit.error());
        }
        rows.extend(component);
        *observed_rows = Some(rows.len());
        let observed = NativeProfilePoint::decode(&rows)?;
        let binding = observed.require_database(database);
        *point = Some(observed);
        binding?;
    }
    Ok(())
}

// The same current layout SELECT is embedded unchanged, so this experiment observes the real native profile.
// DBCC only reads the explicit flag status. It never enables the SQL2022 limited preview.
pub fn metadata_sql() -> String {
    format!(
        r#"SELECT /* culprit */ 1 AS culprit_profile_marker,l.*,
 CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS profile_observed_at,
 CAST(SERVERPROPERTY('ProductMajorVersion') AS int) AS profile_major,
 CAST(SERVERPROPERTY('IsHadrEnabled') AS int) AS profile_hadr_enabled,
 DB_ID() AS profile_database_id,CONVERT(nvarchar(128),DB_NAME()) AS profile_database,
 o.desired_state AS profile_desired_state,o.actual_state AS profile_actual_state,
 o.readonly_reason AS profile_readonly_reason,
 {HAS_DATABASE_PERFORMANCE_STATE} AS profile_performance_permission
FROM ({}) l CROSS JOIN sys.database_query_store_options o"#,
        runtime::LAYOUT,
    )
}

pub const TRACE_STATUS_SQL: &str = "DBCC /* culprit */ TRACESTATUS(12606,-1) WITH NO_INFOMSGS";

pub fn runtime_sql() -> String {
    format!(
        r#"SELECT TOP(3) /* culprit */ {},r.runtime_stats_id,r.plan_id,r.runtime_stats_interval_id,
 r.replica_group_id,r.count_executions
FROM sys.query_store_query q
JOIN sys.query_store_plan p ON p.query_id=q.query_id
JOIN sys.query_store_runtime_stats r ON r.plan_id=p.plan_id
WHERE q.query_id=@P1
ORDER BY r.runtime_stats_id,r.plan_id OPTION(MAXDOP 1)"#,
        catalog_sql::QUERY_IDENTITY_COLUMNS
    )
}

#[derive(Serialize, PartialEq, Eq)]
pub struct ProfileFacts {
    pub native_major: Option<i64>,
    pub hadr_enabled: Option<bool>,
    pub database_id: Option<String>,
    pub database: Option<String>,
    pub desired_state: Option<i64>,
    pub actual_state: Option<i64>,
    pub readonly_reason: Option<String>,
    pub performance_permission: Option<bool>,
}

impl ProfileFacts {
    pub fn is_complete(&self) -> bool {
        self.native_major.is_some_and(|major| major > 0)
            && self.hadr_enabled.is_some()
            && self.database_id.as_ref().is_some_and(|id| id.parse::<u32>().is_ok_and(|id| id > 0))
            && self.database.is_some()
            && self.desired_state.is_some_and(|state| matches!(state, 0 | 1 | 2 | 4))
            && self.actual_state.is_some_and(|state| (0..=4).contains(&state))
            && self.readonly_reason.is_some()
            && self.performance_permission.is_some()
    }
}

#[derive(Serialize, PartialEq, Eq)]
pub struct TraceStatus {
    pub trace_flag: i64,
    pub status: bool,
    pub global: bool,
    pub session: bool,
}

impl TraceStatus {
    pub fn is_consistent(&self) -> bool {
        self.status == (self.global || self.session)
    }
}

#[derive(Serialize)]
pub struct ComponentError {
    pub code: culprit_model::ErrorCode,
    pub detail: Option<culprit_model::ErrorDetail>,
}

impl From<culprit_model::Error> for ComponentError {
    fn from(error: culprit_model::Error) -> Self {
        Self { code: error.code, detail: error.detail }
    }
}

#[derive(Serialize)]
pub struct NativeProfilePoint {
    pub metadata_rows: usize,
    pub observed_at: Option<String>,
    pub facts: ProfileFacts,
    pub layout_fields: Option<serde_json::Value>,
    pub layout_error: Option<ComponentError>,
    pub trace_rows: usize,
    pub trace: Option<TraceStatus>,
    pub trace_error: Option<ComponentError>,
    pub catalog_rows: usize,
    pub catalog_limit_reached: bool,
    pub catalog: Option<culprit_model::workload::RuntimePopulationCatalog>,
    pub catalog_error: Option<ComponentError>,
    #[serde(skip_serializing)]
    pub native_layout: Option<NativeLayout>,
    #[serde(skip_serializing)]
    pub native_catalog: Option<replicas::Catalog>,
}

impl NativeProfilePoint {
    pub(super) fn decode(rows: &[NativeRow]) -> Result<Self> {
        let mut metadata = Vec::new();
        let mut trace = Vec::new();
        let mut catalog = Vec::new();
        for row in rows {
            if has(row, "culprit_profile_marker") {
                metadata.push(row);
            } else if has(row, "traceflag") {
                trace.push(row);
            } else if has(row, "replica_group_id") && has(row, "role_type") {
                catalog.push(row.clone());
            } else {
                return Err(invalid_data());
            }
        }
        // Never choose a representative row when the supposedly singular metadata or flag result is ambiguous.
        let row = if metadata.len() == 1 { Some(metadata[0]) } else { None };
        let observed_at = field_text(row, "profile_observed_at")?.map(|at| canonical_time(&at)).transpose()?;
        let facts = ProfileFacts {
            native_major: field_integer(row, "profile_major")?,
            hadr_enabled: field_boolean(row, "profile_hadr_enabled")?,
            database_id: field_integer(row, "profile_database_id")?.map(|value| value.to_string()),
            database: field_text(row, "profile_database")?,
            desired_state: field_integer(row, "profile_desired_state")?,
            actual_state: field_integer(row, "profile_actual_state")?,
            readonly_reason: field_integer(row, "profile_readonly_reason")?.map(|value| value.to_string()),
            performance_permission: field_boolean(row, "profile_performance_permission")?,
        };
        let layout = row.map(NativeLayout::decode);
        let (native_layout, layout_error) = component(layout);
        let layout_fields = native_layout.map(|layout| {
            json!({
                "engine_edition":layout.edition,"replica_group_column_present":layout.partitioned,
                "tempdb_column_present":layout.tempdb,"log_bytes_column_present":layout.log_bytes,
                "waits_supported":layout.waits,"query_store_mode":format!("{:?}",layout.mode),
            })
        });
        let trace_result = if trace.len() == 1 { Some(decode_trace(trace[0])) } else { None };
        let (trace_value, trace_error) = component(trace_result);
        let catalog_result = if catalog.is_empty() { None } else { Some(replicas::decode_catalog(&catalog)) };
        let (native_catalog, catalog_error) = component(catalog_result);
        let public_catalog = native_catalog.as_ref().map(replicas::Catalog::population_catalog).transpose()?;
        Ok(Self {
            metadata_rows: metadata.len(),
            observed_at,
            facts,
            layout_fields,
            layout_error,
            trace_rows: trace.len(),
            trace: trace_value,
            trace_error,
            catalog_rows: catalog.len(),
            catalog_limit_reached: catalog.len() > replicas::MAX_REPLICA_GROUP_ROWS,
            catalog: public_catalog,
            catalog_error,
            native_layout,
            native_catalog,
        })
    }
    pub(super) fn require_database(&self, expected: &str) -> Result<()> {
        if self.facts.database.as_deref().is_some_and(|database| database != expected) {
            Err(CollectionStop::SourceChanged.error())
        } else {
            Ok(())
        }
    }
    pub(super) fn same_configuration(&self, other: &Self) -> Option<bool> {
        if !self.facts.is_complete()
            || !other.facts.is_complete()
            || self.observed_at.is_none()
            || other.observed_at.is_none()
        {
            return None;
        }
        let before_clock = culprit_model::parse_utc_instant(self.observed_at.as_deref()?).ok()?;
        let after_clock = culprit_model::parse_utc_instant(other.observed_at.as_deref()?).ok()?;
        if after_clock < before_clock {
            return None;
        }
        let (Some(before_layout), Some(after_layout)) = (self.native_layout, other.native_layout) else { return None };
        let (Some(before_trace), Some(after_trace)) = (&self.trace, &other.trace) else { return None };
        if !before_trace.is_consistent() || !after_trace.is_consistent() {
            return None;
        }
        let (Some(before_catalog), Some(after_catalog)) = (&self.native_catalog, &other.native_catalog) else {
            return None;
        };
        let same = self.facts == other.facts
            && before_layout == after_layout
            && before_trace == after_trace
            && before_catalog == after_catalog;
        // This optional observation is not permission to fall back. Changed configuration withholds authority.
        same.then_some(true)
    }
}

pub fn component<T>(result: Option<Result<T>>) -> (Option<T>, Option<ComponentError>) {
    match result {
        Some(Ok(value)) => (Some(value), None),
        Some(Err(error)) => (None, Some(error.into())),
        None => (None, None),
    }
}

pub fn has(row: &NativeRow, name: &str) -> bool {
    row.columns().any(|(field, _)| field == name)
}

pub fn field_integer(row: Option<&NativeRow>, name: &str) -> Result<Option<i64>> {
    row.filter(|row| has(row, name))
        .map(|row| crate::row::optional_signed_integer(row, name))
        .transpose()
        .map(Option::flatten)
}

pub fn field_text(row: Option<&NativeRow>, name: &str) -> Result<Option<String>> {
    row.filter(|row| has(row, name)).map(|row| crate::row::optional_text(row, name)).transpose().map(Option::flatten)
}

pub fn field_boolean(row: Option<&NativeRow>, name: &str) -> Result<Option<bool>> {
    match field_integer(row, name)? {
        None => Ok(None),
        Some(0) => Ok(Some(false)),
        Some(1) => Ok(Some(true)),
        _ => Err(invalid_data()),
    }
}

pub fn decode_trace(row: &NativeRow) -> Result<TraceStatus> {
    let flag = field_integer(Some(row), "traceflag")?.ok_or_else(invalid_data)?;
    if flag != 12606 {
        return Err(invalid_data());
    }
    Ok(TraceStatus {
        trace_flag: flag,
        status: field_boolean(Some(row), "status")?.ok_or_else(invalid_data)?,
        global: field_boolean(Some(row), "global")?.ok_or_else(invalid_data)?,
        session: field_boolean(Some(row), "session")?.ok_or_else(invalid_data)?,
    })
}

#[derive(Serialize)]
pub struct RuntimeFragment {
    pub query: NativeQueryIdentity,
    pub runtime_stats_id: String,
    pub plan_id: String,
    pub runtime_stats_interval_id: String,
    pub replica_group_id: Option<String>,
    pub count_executions: String,
}

impl RuntimeFragment {
    pub(super) fn decode(row: &NativeRow, original: &NativeQueryIdentity) -> Result<Self> {
        let query = crate::query_store::identity::query_identity(row)?;
        if query != *original {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(Self {
            query,
            runtime_stats_id: integer(row, "runtime_stats_id")?.to_string(),
            plan_id: integer(row, "plan_id")?.to_string(),
            runtime_stats_interval_id: integer(row, "runtime_stats_interval_id")?.to_string(),
            replica_group_id: crate::row::optional_signed_integer(row, "replica_group_id")?
                .map(|value| value.to_string()),
            count_executions: integer(row, "count_executions")?.to_string(),
        })
    }
}

pub fn with_fields(row: &NativeRow, values: &[(&str, Val)]) -> NativeRow {
    let mut fields = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    for (name, value) in values {
        if let Some((_, current)) = fields.iter_mut().find(|(field, _)| field == name) {
            *current = value.clone();
        } else {
            fields.push((name, value.clone()));
        }
    }
    NativeRow::of(&fields)
}

pub fn profile_row(at: &str) -> NativeRow {
    with_fields(
        &crate::query_store::reads::window_sql::fixture::layout_row(),
        &[
            ("replicas", Val::Int(1)),
            ("no_secondary", Val::Int(0)),
            ("culprit_profile_marker", Val::Int(1)),
            ("profile_observed_at", Val::Text(at.into())),
            ("profile_major", Val::Int(16)),
            ("profile_hadr_enabled", Val::Int(0)),
            ("profile_database_id", Val::Int(7)),
            ("profile_database", Val::Text("fixture".into())),
            ("profile_desired_state", Val::Int(2)),
            ("profile_actual_state", Val::Int(2)),
            ("profile_readonly_reason", Val::Int(0)),
            ("profile_performance_permission", Val::Int(1)),
        ],
    )
}

pub fn trace(status: i64) -> NativeRow {
    NativeRow::of(&[
        ("TraceFlag", Val::Int(12606)),
        ("Status", Val::Int(status)),
        ("Global", Val::Int(status)),
        ("Session", Val::Int(0)),
    ])
}

pub fn profile_replies() -> Vec<crate::session::ReadResult<Vec<NativeRow>>> {
    vec![Ok(vec![profile_row("2026-01-01T12:00:00Z")]), Ok(vec![trace(0)]), Ok(vec![])]
}

pub fn runtime_row(group: Val) -> NativeRow {
    with_fields(
        &crate::query_store::reads::fixture::summary_row(),
        &[
            ("runtime_stats_id", Val::Int(9_007_199_254_740_993)),
            ("runtime_stats_interval_id", Val::Int(1)),
            ("replica_group_id", group),
            ("count_executions", Val::Int(9_007_199_254_740_993)),
        ],
    )
}

pub fn original() -> NativeQueryIdentity {
    crate::query_store::identity::query_identity(&runtime_row(Val::Int(0))).unwrap()
}
