//! Read-only index advisor inputs: statements that differ only in literals and Query Store tuning state.

use std::collections::{HashMap, HashSet};

use culprit_check_kit::workload_family::{FAMILIES_READ, families_left_out};
use culprit_model::{QueryFamilyGrouping, i18n::Message, workload::QueryFamily};

use crate::plan_cache::reads::cached_statements::{bind_hashes, hash_placeholders, valid_hash};
use crate::row::NativeRow;
use crate::row::{integer, invalid_data, optional_integer, optional_text, required_nonnegative_number, text};
use crate::session::{ReadError, SqlServerSession, stops_remaining_reads};

/// Ad-hoc plans in this database's plan cache grouped by query_hash: the fallback when Query Store is off, and the
/// memory attributable to each family's single-lookup Adhoc cache objects. A plan belongs to its compilation
/// database (the plan attribute `dbid`); the batch text's own dbid is empty for ad-hoc and prepared statements.
/// Variants are counted as for Query
/// Store, and Culprit's own statements are left out.
///
/// Cache objects belong to batches, while query_stats describes individual completed statements. A batch can have
/// unexecuted statements missing from that DMV. Attribute its bytes only when one native statement spans the entire
/// text; otherwise ownership is unknown. Prepared/reused objects do not belong to this measured subset.
///
/// One native relation supplies both families and ownership. The window partition and family aggregates still visit
/// native cache metadata: TOP bounds the result, not that work. There are no correlated per-plan cache rereads.
pub fn cache_families_sql(hash_count: usize) -> String {
    // Select whole plans first so the ownership count includes siblings with other hashes.
    let (plans, statements) = if hash_count == 0 {
        (String::new(), String::new())
    } else {
        let hashes = hash_placeholders(1, hash_count);
        (
            format!(
                " AND qs.plan_handle IN (SELECT hits.plan_handle FROM sys.dm_exec_query_stats hits WHERE hits.query_hash IN ({hashes}))"
            ),
            format!(" AND st.query_hash IN ({hashes})"),
        )
    };
    format!(
        r#"
WITH native_statements AS (
 SELECT qs.query_hash,qs.execution_count,qs.total_elapsed_time,st.text,cp.objtype,cp.usecounts,cp.size_in_bytes,
  COUNT_BIG(*) OVER(PARTITION BY qs.plan_handle) AS native_statement_rows,
  CASE WHEN st.text IS NOT NULL AND qs.statement_start_offset=0 AND (qs.statement_end_offset=-1
   OR CONVERT(bigint,qs.statement_end_offset)+2=DATALENGTH(st.text)) THEN 1 ELSE 0 END AS spans_batch
 {relation}
 JOIN sys.dm_exec_cached_plans cp ON cp.plan_handle=qs.plan_handle
 WHERE cp.objtype IN ('Adhoc','Prepared') AND {database}{plans}
), cache_statements AS (
 SELECT *,CASE WHEN objtype<>'Adhoc' OR usecounts<>1 THEN CAST(0 AS bigint)
  WHEN objtype='Adhoc' AND usecounts=1 AND native_statement_rows=1 AND spans_batch=1 THEN CAST(size_in_bytes AS bigint)
  ELSE NULL END AS owned_cache_bytes
 FROM native_statements
)
SELECT TOP ({FAMILIES_READ}) CONVERT(varchar(20), st.query_hash, 1) AS query_hash,
  COUNT(DISTINCT HASHBYTES('SHA2_256', LEFT({body}, 4000))) AS variants, SUM(st.execution_count) AS executions,
  SUM(st.total_elapsed_time) / 1000.0 AS total_ms,
  CASE WHEN COUNT_BIG(owned_cache_bytes)=COUNT_BIG(*) THEN SUM(owned_cache_bytes) END AS cached_bytes,
  MAX(LEFT(CAST(st.text AS nvarchar(max)), 600)) AS sample
FROM cache_statements st
WHERE {application} AND st.query_hash IS NOT NULL{statements}
GROUP BY st.query_hash
HAVING COUNT(DISTINCT HASHBYTES('SHA2_256', LEFT({body}, 4000))) >= 10
ORDER BY variants DESC OPTION(MAXDOP 1)
"#,
        body = crate::query_store::reads::families::body_sql("CAST(st.text AS nvarchar(max))"),
        database = crate::plan_cache::reads::cached_statements::DATABASE_PREDICATE,
        relation = crate::plan_cache::reads::cached_statements::relation(),
        application = crate::statement_origin::application_candidates_sql("st.text"),
    )
}

/// More than the read can return, so that the reader never cuts it.
pub const MOST_ROWS: usize = FAMILIES_READ + 1;

pub struct QueryFamilies {
    pub families: Vec<QueryFamily>,
    pub left_out: Option<Message>,
    pub cache_failure: Option<culprit_model::Error>,
}

pub async fn query_families<R: SqlServerSession>(
    client: &mut impl SqlServerSession,
    window_minutes: u32,
    query_store: Option<&mut R>,
) -> culprit_model::Result<QueryFamilies> {
    let window_minutes = culprit_model::window::WindowMinutes::checked(window_minutes)?.minutes();
    let mut families: Vec<QueryFamily> = Vec::new();
    // Families whose heaviest member reads the catalog (a monitoring tool's): no application literals to fix.
    let mut monitoring: HashSet<String> = HashSet::new();
    let has_query_store = query_store.is_some();
    // The copies of each family that was read, also of those that a monitoring tool sent.
    let mut copies: HashMap<String, f64> = HashMap::new();
    let left_out = |copies: &HashMap<String, f64>| {
        families_left_out(QueryFamilyGrouping::CachedStatements, copies.values().copied())
    };
    if let Some(reader) = query_store {
        let rows = crate::session::bounded_rows(
            reader,
            &crate::query_store::reads::families::sql(),
            vec![crate::sql_parameter::SqlParameter::Integer(i64::from(window_minutes))],
            crate::query_store::reads::families::MOST_ROWS,
        )
        .await?;
        for row in rows {
            let family = decode_family(&row, FamilySource::QueryStore)?;
            copies.insert(family.key.clone(), family.variants);
            if culprit_mssql_portable::PLAN_POLICY.is_monitoring_text(&family.sample) {
                monitoring.insert(family.key);
                continue;
            }
            if monitoring.contains(&family.key) {
                continue;
            }
            match families.iter_mut().find(|existing| existing.key == family.key) {
                Some(existing) => existing.query_ids.extend(family.query_ids),
                None => families.push(family),
            }
        }
    }

    // The plan cache adds memory per family, and stands in for Query Store when it is off.
    families.retain(|family| !monitoring.contains(&family.key));
    if has_query_store && families.is_empty() {
        return Ok(QueryFamilies { families, left_out: left_out(&copies), cache_failure: None });
    }
    let mut parameters = Vec::new();
    bind_hashes(&mut parameters, families.iter().map(|family| family.key.as_str()))?;
    let sql = cache_families_sql(parameters.len());
    let cached = client.query(&sql, parameters, MOST_ROWS).await.map_err(ReadError::into_error).and_then(|rows| {
        rows.iter().map(|row| decode_family(row, FamilySource::PlanCache)).collect::<culprit_model::Result<Vec<_>>>()
    });
    let cached = match cached {
        Ok(rows) => rows,
        Err(error) if has_query_store && !stops_remaining_reads(&error) => {
            return Ok(QueryFamilies { families, left_out: left_out(&copies), cache_failure: Some(error) });
        }
        Err(error) => return Err(error),
    };
    if !has_query_store {
        copies.extend(cached.iter().map(|family| (family.key.clone(), family.variants)));
    }
    for family in cached {
        if monitoring.contains(&family.key) || culprit_mssql_portable::PLAN_POLICY.is_monitoring_text(&family.sample) {
            continue;
        }
        match families.iter_mut().find(|existing| existing.key == family.key) {
            Some(existing) => existing.cached_bytes = family.cached_bytes,
            None if !has_query_store => families.push(family),
            None => {}
        }
    }
    Ok(QueryFamilies { families, left_out: left_out(&copies), cache_failure: None })
}

#[derive(Clone, Copy)]
pub enum FamilySource {
    QueryStore,
    PlanCache,
}
pub fn decode_family(row: &NativeRow, source: FamilySource) -> culprit_model::Result<QueryFamily> {
    let key = text(row, "query_hash")?;
    if !valid_hash(&key) {
        return Err(invalid_data());
    }
    let (sample, cached_bytes, query_ids) = match source {
        FamilySource::QueryStore => {
            // Only the first ranked member carries the family's native sample text.
            let query_id = text(row, "query_id")?;
            if query_id.parse::<u64>().is_err() {
                return Err(invalid_data());
            }
            (optional_text(row, "sample")?.unwrap_or_default(), None, vec![query_id])
        }
        FamilySource::PlanCache => {
            (text(row, "sample")?, optional_integer(row, "cached_bytes")?.map(|value| value as f64), vec![])
        }
    };
    Ok(QueryFamily {
        key,
        sample,
        variants: integer(row, "variants")? as f64,
        executions: integer(row, "executions")? as f64,
        total_time_ms: required_nonnegative_number(row, "total_ms")?,
        cached_bytes,
        query_ids,
    })
}

#[cfg(test)]
mod tests;
