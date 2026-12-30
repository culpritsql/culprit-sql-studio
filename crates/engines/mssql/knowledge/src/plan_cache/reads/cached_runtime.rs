//! Completed statement-cache work, with the same native database relation used by grants and workload summaries.
use crate::plan_cache::reads::cached_statements;
use crate::plan_cache::runtime::{CachedCounterDistribution, CachedRuntimeMetric, CachedStatementRuntime};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::row::{NativeRow, RowError, count, decode_rows, integer, invalid_data, optional_text};
use crate::{
    capture_recipes::CaptureLimit,
    dataset::DatabaseAnalysis,
    local_source::Detail,
    plan_cache::{
        reads::capture::{CacheCapture, CacheRecipe},
        runtime::CachedStatementIdentity,
    },
    plan_capture::{
        PlanInputOrigin,
        cache::{CACHED_RUNTIME_READ_SOURCE, CacheHeader, CacheSelection},
    },
    read_sources::query_store::PLAN_CACHE,
    reads::{
        Cost, DatasetRead, DeclaredRecipe, OnStandby, PagedRead, Process, ReadId, ReadRow as _, Recipe, Repeats, Saved,
        WithoutRights,
    },
    rights,
    safety::{Admission, DeclaredSql, streams},
    session::{Opening, SqlServerSession},
};
use culprit_model::time::canonical_time;
use culprit_model::{Counter, Result, coverage::UnreadCount};
use culprit_protocol::{CollectionBudget, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};
use std::collections::BTreeMap;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
mod layout;
pub use layout::Layout;

pub const STATISTICS: [&str; 4] = ["total", "last", "min", "max"];

pub fn native_suffix(metric: CachedRuntimeMetric) -> &'static str {
    match metric {
        CachedRuntimeMetric::WorkerMicroseconds => "worker_time",
        CachedRuntimeMetric::ElapsedMicroseconds => "elapsed_time",
        CachedRuntimeMetric::ClrMicroseconds => "clr_time",
        CachedRuntimeMetric::LogicalReads => "logical_reads",
        CachedRuntimeMetric::PhysicalReads => "physical_reads",
        CachedRuntimeMetric::LogicalWrites => "logical_writes",
        CachedRuntimeMetric::Rows => "rows",
        CachedRuntimeMetric::SpilledPages => "spills",
    }
}
pub(crate) fn templates() -> Vec<String> {
    std::iter::once(Layout::sql()).chain(Layout::ALL.iter().map(acquisition_sql)).collect()
}
pub fn select_sql(layout: &Layout) -> String {
    select_projection(layout, cached_statements::acquisition_frame::Projection::Statement)
}
pub fn acquisition_sql(layout: &Layout) -> String {
    select_projection(layout, cached_statements::acquisition_frame::Projection::AcquisitionFrame)
}
fn select_projection(layout: &Layout, projection: cached_statements::acquisition_frame::Projection) -> String {
    let counters = CachedRuntimeMetric::ALL
        .into_iter()
        .flat_map(|metric| {
            STATISTICS.map(|statistic| {
                let column = format!("{statistic}_{}", native_suffix(metric));
                if layout.supports(metric) {
                    format!("qs.{column}")
                } else {
                    format!("CAST(NULL AS bigint) AS {column}")
                }
            })
        })
        .collect::<Vec<_>>()
        .join(",");
    projection.batch(format!(
        r#"SELECT TOP (@P1) {context},qs.execution_count,
 CONVERT(varchar(18),qs.query_plan_hash,1) AS query_plan_hash,
 CONVERT(varchar(40),qs.last_execution_time,126) AS last_execution,
 {counters}
 {relation} WHERE {database} OPTION(MAXDOP 1)"#,
        context = projection.context_columns("qs", "st", "pa.value"),
        relation = cached_statements::relation(),
        database = cached_statements::DATABASE_PREDICATE
    ))
}
pub fn decode(row: &NativeRow) -> Result<CachedStatementRuntime, RowError> {
    let context = cached_statements::context(row)?;
    let measured = context.identity.has_plan_handle();
    let mut counters = BTreeMap::new();
    if measured {
        for metric in CachedRuntimeMetric::ALL {
            if let Some(distribution) = distribution(row, metric)? {
                counters.insert(metric, distribution);
            }
        }
    }
    let value = CachedStatementRuntime {
        context,
        query_plan_hash: optional_text(row, "query_plan_hash")?,
        executions: measured.then(|| count(row, "execution_count")).transpose()?,
        counters,
        last_execution_without_offset: optional_text(row, "last_execution")?
            .map(|at| crate::sql_time::native_time(&at))
            .transpose()?,
        reset: culprit_model::ResetMarker::Unknown,
    };
    if !value.is_valid() {
        return Err(invalid_data().into());
    }
    Ok(value)
}

/// The four statistics are one measurement, so a refused one leaves the row out instead of going missing alone.
fn distribution(row: &NativeRow, metric: CachedRuntimeMetric) -> Result<Option<CachedCounterDistribution>, RowError> {
    let [total, last, minimum, maximum] = STATISTICS.map(|statistic| {
        crate::row::optional_count(row, &format!("{statistic}_{}", native_suffix(metric))).map_err(RowError::required)
    });
    match [total?, last?, minimum?, maximum?] {
        [None, None, None, None] if !metric.is_required() => Ok(None),
        [Some(total), Some(last), Some(minimum), Some(maximum)] => {
            Ok(Some(CachedCounterDistribution { total, last, minimum, maximum }))
        }
        _ => Err(invalid_data().into()),
    }
}

pub struct CachedRuntime;

impl DeclaredRecipe for CachedRuntime {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.cached-runtime"),
        version: 4,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::SERVER_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Inclusive(Clone::clone),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, _| Ok(streams::cached_runtime()),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let of_a_server = |columns| vec![(COLUMNS_OF_SPILLS, columns), (STATEMENTS, vec![fixture::recorded()])];
        vec![of_a_server(vec![]), of_a_server(fixture::spill_columns())]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "elapsed-microseconds": { "total": "9007199254740993", "last": "9007199254740993" } })
    }
}

#[cfg(any(test, feature = "native-test-support"))]
const COLUMNS_OF_SPILLS: &[&str] = &["sys.all_columns"];
#[cfg(any(test, feature = "native-test-support"))]
const STATEMENTS: &[&str] = &["FROM sys.dm_exec_query_stats"];

impl DatasetRead for CachedRuntime {
    type Row = CachedStatementRuntime;
    const SAVED: Saved = Saved {
        source: PLAN_CACHE.id,
        capture: CACHED_RUNTIME_READ_SOURCE,
        // The report of the spills asks for the process itself. So a host can name this capture as it likes.
        process: Process::IfKnown,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Read(DatabaseAnalysis::Spills);
}

impl PagedRead for CachedRuntime {
    type Header = CacheHeader;
    type Stream = CacheCapture<Self>;
    fn stream(Opening { budget, host, port, .. }: Opening) -> Self::Stream {
        CacheCapture::new(Self, budget, None, host, port)
    }
    fn is_whole(row: &CachedStatementRuntime) -> bool {
        row.is_complete_scope()
    }
}

#[async_trait::async_trait]
impl CacheRecipe for CachedRuntime {
    type Layout = Layout;
    type Row = CachedStatementRuntime;
    const SOURCE: &'static str = Self::SAVED.source;
    async fn layout<R: SqlServerSession>(
        &self,
        reader: &mut R,
        _: &CollectionBudget,
        _: Option<&CacheSelection>,
    ) -> Result<Option<Layout>> {
        Layout::read(reader).await.map(Some)
    }
    fn query(&self, layout: &Layout) -> String {
        acquisition_sql(layout)
    }
    fn decode(&self, row: &NativeRow, _: &Layout, _: PlanInputOrigin<'_>) -> Result<CachedStatementRuntime, RowError> {
        decode(row)
    }
    fn records_role() -> bool {
        true
    }
    fn counted_statement(row: &mut CachedStatementRuntime) -> Option<&mut CachedStatementIdentity> {
        Some(&mut row.context.identity)
    }
}

pub struct Summary {
    pub query_hash: String,
    pub counts: Option<SummaryCounts>,
    pub first_seen_utc_estimate: String,
    pub last_seen_utc_estimate: String,
    pub oldest_entry_age_seconds: i64,
}
pub struct SummaryCounts {
    pub executions: u64,
    pub duration_us: u64,
    pub maximum_us: u64,
    pub minimum_us: u64,
    pub worker_us: u64,
    pub logical_reads: u64,
    pub physical_reads: u64,
    pub rows: u64,
    pub plans: u32,
}
impl Summary {
    pub fn decode(row: &NativeRow) -> Result<Self, RowError> {
        let query_hash = crate::row::text(row, "query_hash")?;
        if !cached_statements::valid_hash(&query_hash) {
            return Err(invalid_data().into());
        }
        let counts = if integer(row, "unqualified_entries")? > 0 {
            None
        } else {
            let counter = |name| count(row, name).map(Counter::get);
            Some(SummaryCounts {
                executions: counter("executions")?,
                duration_us: counter("duration_us")?,
                maximum_us: counter("maximum_us")?,
                minimum_us: counter("minimum_us")?,
                worker_us: counter("worker_us")?,
                logical_reads: counter("logical_reads")?,
                physical_reads: counter("physical_reads")?,
                rows: counter("row_total")?,
                plans: crate::row::code(row, "plan_count")?,
            })
        };
        Ok(Self {
            query_hash,
            counts,
            first_seen_utc_estimate: canonical_time(&crate::row::text(row, "first_seen")?)?,
            last_seen_utc_estimate: canonical_time(&crate::row::text(row, "last_seen")?)?,
            oldest_entry_age_seconds: crate::row::signed_integer(row, "age_seconds")?,
        })
    }
}
pub async fn summary<R: crate::session::SqlServerSession>(
    reader: &mut R,
    unread: &mut Vec<UnreadCount>,
) -> Result<Vec<Summary>> {
    decode_rows(&crate::session::rows(reader, &summary_sql()).await?, unread, Summary::decode)
}
pub fn summary_sql() -> String {
    crate::query_store::sql::cached_workload_summary(
        cached_statements::relation(),
        cached_statements::DATABASE_PREDICATE,
        &crate::statement_origin::application_candidates_sql("st.text"),
        &crate::sql_time::utc_local_iso("MIN(creation_time)"),
        &crate::sql_time::utc_local_iso("MAX(last_execution_time)"),
    )
}

#[cfg(test)]
mod tests;
