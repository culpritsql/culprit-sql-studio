//! A database-scoped cache aggregate. Cache lookups, memory footprint and query executions have distinct meanings.
use crate::capture_recipes::{CaptureLimit, Reader, Selects, limits};
use crate::dataset::{DatabaseAnalysis, MssqlDataset, PlainSubject, SAMPLES, Unscoped, UnscopedRead};
use crate::plan_cache::summary::PlanCacheSummary;
use crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE;
use crate::read_sources::query_store::PLAN_CACHE_USE;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::reads::{
    Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, ONLY_AZURE, OnStandby, OwnRead, ReadId, Recipe, Repeats,
    WithoutRights,
};
use crate::rights;
use crate::row::{integer, invalid_data, optional_integer};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::Result;
use culprit_protocol::{DatasetFields, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};

/// How many plans a database has in the cache, how much memory they take, and how many were found only once.
pub struct CacheTotals;

impl DeclaredRecipe for CacheTotals {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.plan-cache-summary"),
        version: 2,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: &[ENGINE_EDITION_AZURE_SQL_DATABASE],
        rights: rights::AZURE_SERVER_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(limits::catalog),
        cost: Cost::ApprovedUnmeasured(ONLY_AZURE),
        repeats: Repeats::EverySeconds(300),
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabase]),
            statements: |_, _| Ok(vec![summary_sql()]),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![vec![(&["sys.dm_exec_cached_plans"], vec![fixture::row()])]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "native_name": "total_plans",
            "native_object": "sys.dm_exec_cached_plans",
            "value": { "value": "3" },
        })
    }
}

impl OwnRead for CacheTotals {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Native(MssqlDataset::PlanCacheSummary));
    const SOURCES: &'static [&'static str] = &[PLAN_CACHE_USE.id];
    const READER: Reader = Reader::QueryPlan;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for CacheTotals {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Any,
        complete_without_scope: true,
        unscoped: Unscoped::Always(UnscopedRead::PlanCacheSummary),
        answered_by: None,
        read_by: ScanUse::Read(DatabaseAnalysis::PlanCache),
    };
}

// Inspect plan attributes only when the complete visible cache fits. A partial
// cache cannot support either a database total or a single-use ratio.
pub const MAX_VISIBLE_PLANS: i64 = 2_048;

pub fn summary_sql() -> String {
    let database = super::cached_statements::DATABASE_PREDICATE;
    let lookahead = MAX_VISIBLE_PLANS + 1;
    format!(
        r#"WITH candidates AS (
 SELECT TOP ({lookahead}) plan_handle,size_in_bytes,usecounts,objtype FROM sys.dm_exec_cached_plans
), bounded AS (
 SELECT plan_handle,size_in_bytes,usecounts,objtype,COUNT_BIG(*) OVER() AS visible_plans FROM candidates
), scoped AS (
 SELECT CASE WHEN db_scope.in_database=1 THEN cp.size_in_bytes END AS size_in_bytes,
        cp.usecounts,cp.objtype,db_scope.in_database
 FROM bounded cp OUTER APPLY (
   SELECT TOP (1) 1 AS in_database FROM sys.dm_exec_plan_attributes(cp.plan_handle) pa
   WHERE cp.visible_plans<={MAX_VISIBLE_PLANS} AND {database}
 ) db_scope
)
SELECT COUNT_BIG(*) AS visible_plans, COUNT_BIG(in_database) AS total_plans,COUNT_BIG(size_in_bytes) AS known_sizes,
 SUM(CAST(size_in_bytes AS bigint)) AS total_bytes,
 SUM(CASE WHEN in_database=1 AND usecounts=1 AND objtype='Adhoc' THEN CAST(1 AS bigint) ELSE 0 END) AS adhoc_lookup_one_entries,
 SUM(CASE WHEN usecounts=1 AND objtype='Adhoc' THEN CAST(size_in_bytes AS bigint) ELSE 0 END) AS adhoc_lookup_one_bytes,
 SUM(CASE WHEN in_database=1 AND usecounts=1 AND objtype='Prepared' THEN CAST(1 AS bigint) ELSE 0 END) AS prepared_lookup_one_entries,
 SUM(CASE WHEN usecounts=1 AND objtype='Prepared' THEN CAST(size_in_bytes AS bigint) ELSE 0 END) AS prepared_lookup_one_bytes
FROM scoped OPTION(MAXDOP 1)"#
    )
}

pub async fn read<R: SqlServerSession>(reader: &mut R) -> Result<PlanCacheSummary> {
    let rows = reader.query(&summary_sql(), vec![], 2).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    let visible = integer(row, "visible_plans")?;
    if visible > MAX_VISIBLE_PLANS {
        return Err(culprit_protocol::CollectionStop::RowLimit.error());
    }
    let total = integer(row, "total_plans")?;
    if !(0..=visible).contains(&total) || integer(row, "known_sizes")? != total {
        return Err(invalid_data());
    }
    let aggregate = |name| -> Result<u64> {
        match (total, optional_integer(row, name)?) {
            (0, None | Some(0)) => Ok(0),
            (1.., Some(value)) if value >= 0 => Ok(value as u64),
            _ => Err(invalid_data()),
        }
    };
    let summary = PlanCacheSummary {
        total_plans: total as u64,
        total_bytes: aggregate("total_bytes")?,
        adhoc_lookup_one_entries: aggregate("adhoc_lookup_one_entries")?,
        adhoc_lookup_one_bytes: aggregate("adhoc_lookup_one_bytes")?,
        prepared_lookup_one_entries: aggregate("prepared_lookup_one_entries")?,
        prepared_lookup_one_bytes: aggregate("prepared_lookup_one_bytes")?,
    };
    if !summary.consistent() {
        return Err(invalid_data());
    }
    Ok(summary)
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;
