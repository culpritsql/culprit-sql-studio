//! Database-scoped recommendations and optional query associations share strict native decoding.
pub mod capture;
use crate::catalog::missing_indexes::MssqlMissingIndexSnapshot;
use crate::row::{
    NativeRow, RowError, count, decode_rows, integer, invalid_data, optional_text, required_nonnegative_number, text,
};
use culprit_model::catalog::MissingIndex;
use culprit_model::{Error, Result, coverage::UnreadCount};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::CollectionStop;

use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use crate::sql_time::utc_local_iso;

pub(crate) fn missing_indexes_sql() -> String {
    format!(
        r#"
SELECT TOP (@P1) DB_ID() AS database_id,t.object_id,
 CONVERT(varchar(40),t.create_date,126) AS created_without_offset,
 mid.index_handle,s.name AS schema_name, t.name AS table_name,
  mid.equality_columns, mid.inequality_columns, mid.included_columns,
  migs.user_seeks, migs.user_scans, migs.avg_total_user_cost, migs.avg_user_impact,
  {last_used} AS last_used,
 CONVERT(varchar(40),migs.last_user_seek,126) AS last_seek,
 CONVERT(varchar(40),migs.last_user_scan,126) AS last_scan,
  migs.group_handle
FROM sys.dm_db_missing_index_details mid
JOIN sys.dm_db_missing_index_groups mig ON mig.index_handle = mid.index_handle
JOIN sys.dm_db_missing_index_group_stats migs ON migs.group_handle = mig.index_group_handle
JOIN sys.tables t ON t.object_id = mid.object_id
JOIN sys.schemas s ON s.schema_id = t.schema_id
WHERE mid.database_id = DB_ID() AND (migs.user_seeks > 0 OR migs.user_scans > 0)
OPTION(MAXDOP 1)
"#,
        last_used = utc_local_iso("(SELECT MAX(v) FROM (VALUES (migs.last_user_seek), (migs.last_user_scan)) AS x(v))")
    )
}

use crate::catalog::sql::{MISSING_INDEX_QUERIES_SQL, bracket_list};

#[cfg(feature = "native-reads")]
pub(crate) fn templates() -> Vec<String> {
    vec![missing_indexes_sql(), MISSING_INDEX_QUERIES_SQL.to_owned()]
}

const APPLICATION_RECOMMENDATIONS: usize = 10_000;
pub struct NativeRecommendation {
    pub sample: MssqlMissingIndexSnapshot,
    display_last_used: Option<String>,
}
fn decode(row: &NativeRow) -> Result<NativeRecommendation, RowError> {
    let narrow = |field| crate::row::narrow(integer(row, field)?);
    let sample = MssqlMissingIndexSnapshot {
        table: MssqlObjectIdentity {
            database_id: narrow("database_id")?,
            object_id: narrow("object_id")?,
            created_without_offset: text(row, "created_without_offset")?,
        },
        schema: text(row, "schema_name")?,
        table_name: text(row, "table_name")?,
        index_handle: narrow("index_handle")?,
        group_handle: narrow("group_handle")?,
        equality: bracket_list(optional_text(row, "equality_columns")?)?,
        inequality: bracket_list(optional_text(row, "inequality_columns")?)?,
        include: bracket_list(optional_text(row, "included_columns")?)?,
        seeks: count(row, "user_seeks")?,
        scans: count(row, "user_scans")?,
        average_query_cost: required_nonnegative_number(row, "avg_total_user_cost")?,
        estimated_impact_percent: required_nonnegative_number(row, "avg_user_impact")?,
        last_seek_without_offset: optional_text(row, "last_seek")?,
        last_scan_without_offset: optional_text(row, "last_scan")?,
        reset: culprit_model::ResetMarker::Unknown,
        query_hashes: None,
    };
    if !sample.is_valid() {
        return Err(invalid_data().into());
    }
    Ok(NativeRecommendation { sample, display_last_used: optional_text(row, "last_used")? })
}
pub struct NativeRecommendations {
    pub indexes: Vec<NativeRecommendation>,
    pub unread_counts: Vec<UnreadCount>,
    pub query_link_failure: Option<Error>,
}
pub async fn read(reader: &mut impl SqlServerSession, limit: usize) -> Result<NativeRecommendations> {
    read_for_database(reader, limit, None).await
}

/// The scheduled native catalog supplies its acquired DB id before optional association SQL may run.
/// Normal scans keep their existing source contract and use the same query/decoder without this binding.
pub async fn read_for_database(
    reader: &mut impl SqlServerSession,
    limit: usize,
    database_id: Option<u32>,
) -> Result<NativeRecommendations> {
    let rows = reader
        .query(&missing_indexes_sql(), vec![SqlParameter::Integer((limit + 1) as i64)], limit + 1)
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    let mut unread_counts = Vec::new();
    let mut indexes = decode_rows(&rows, &mut unread_counts, |row| {
        let index = decode(row)?;
        if database_id.is_some_and(|expected| index.sample.table.database_id != expected) {
            return Err(CollectionStop::SourceChanged.error().into());
        }
        Ok(index)
    })?;
    let mut groups = std::collections::BTreeMap::new();
    for (position, index) in indexes.iter().enumerate() {
        if groups.insert(index.sample.group_handle, position).is_some() {
            return Err(invalid_data());
        }
    }
    if indexes.is_empty() {
        return Ok(NativeRecommendations { indexes, unread_counts, query_link_failure: None });
    }
    // Apply the same lookahead to associations. Deduplicate only a fully drained result.
    let links = match super::bounded_rows(reader, MISSING_INDEX_QUERIES_SQL, limit).await {
        Ok(links) => links,
        Err(error) if crate::session::stops_remaining_reads(&error) => return Err(error),
        Err(error) => return Ok(NativeRecommendations { indexes, unread_counts, query_link_failure: Some(error) }),
    };
    let mut hashes = vec![Vec::new(); indexes.len()];
    for row in links {
        let group: u32 = crate::row::narrow(integer(&row, "group_handle")?)?;
        let hash = text(&row, "query_hash")?;
        if !hash
            .strip_prefix("0x")
            .is_some_and(|hex| hex.len() == 16 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(invalid_data());
        }
        if let Some(index) = groups.get(&group) {
            hashes[*index].push(hash);
        }
    }
    for (index, mut hashes) in indexes.iter_mut().zip(hashes) {
        hashes.sort();
        hashes.dedup();
        index.sample.query_hashes = Some(hashes);
    }
    Ok(NativeRecommendations { indexes, unread_counts, query_link_failure: None })
}
pub struct Recommendations {
    pub indexes: Vec<MissingIndex>,
    pub unread_counts: Vec<UnreadCount>,
    pub query_link_failure: Option<Error>,
}
pub async fn application(reader: &mut impl SqlServerSession) -> Result<Recommendations> {
    let read = read(reader, APPLICATION_RECOMMENDATIONS).await?;
    let indexes = read
        .indexes
        .into_iter()
        .map(|native| {
            let sample = native.sample;
            MissingIndex {
                seeks: sample.seeks.get() as f64,
                scans: sample.scans.get() as f64,
                schema: sample.schema,
                table: sample.table_name,
                equality: sample.equality,
                inequality: sample.inequality,
                include: sample.include,
                avg_query_cost: sample.average_query_cost,
                avg_impact_pct: sample.estimated_impact_percent,
                last_used: native.display_last_used,
                query_hashes: sample.query_hashes.unwrap_or_default(),
            }
        })
        .collect();
    Ok(Recommendations { indexes, unread_counts: read.unread_counts, query_link_failure: read.query_link_failure })
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;
