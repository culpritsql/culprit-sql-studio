//! Database-scoped recommendations and optional query associations share strict native decoding.
use crate::catalog::missing_indexes::MssqlMissingIndexSnapshot;
use crate::row::{
    NativeRow, RowError, count, decode_rows, invalid_data, optional_integer, optional_text,
    required_nonnegative_number, text,
};
use culprit_model::catalog::MissingIndex;
use culprit_model::{Error, ErrorCode, Result, coverage::UnreadCount};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::CollectionStop;

#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::sql_parameter::SqlParameter;
use crate::sql_time::utc_local_iso;
use crate::{
    capture_recipes::{CaptureLimit, Most::AtMost, Uses, limits},
    dataset::DatabaseAnalysis,
    reads::{
        Asked, Cost, DatasetRead, DeclaredRecipe, Found, OnStandby, PointRead, Process, Proof, ReadId, ReadRow, Recipe,
        Repeats, Saved, WithoutRights,
    },
    rights,
    safety::{Admission, DeclaredSql, Owner},
    session::{ReadError, SqlServerSession},
    subject::DatabaseAuthority,
};
use culprit_model::SourceFailure;
use culprit_protocol::{RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};

/// The server's own view of the statistics sorts them, so this statement always asks for a little query memory. `sys.tables`
/// would look up much more of each table than its name.
pub(crate) fn missing_indexes_sql() -> String {
    format!(
        r#"{suggestions}SELECT TOP (@P1) DB_ID() AS database_id,t.object_id,
 CONVERT(varchar(40),t.create_date,126) AS created_without_offset,
 mid.index_handle,s.name AS schema_name, t.name AS table_name,
  mid.equality_columns, mid.inequality_columns, mid.included_columns,
  migs.user_seeks, migs.user_scans, migs.avg_total_user_cost, migs.avg_user_impact,
  {last_used} AS last_used,
 CONVERT(varchar(40),migs.last_user_seek,126) AS last_seek,
 CONVERT(varchar(40),migs.last_user_scan,126) AS last_scan,
  migs.group_handle
FROM sys.dm_db_missing_index_group_stats migs
JOIN @groups mig ON mig.group_handle = migs.group_handle
JOIN @suggested mid ON mid.index_handle = mig.index_handle
JOIN sys.objects t ON t.object_id = mid.object_id AND t.type = 'U'
JOIN sys.schemas s ON s.schema_id = t.schema_id
WHERE migs.user_seeks > 0 OR migs.user_scans > 0
OPTION(FORCE ORDER,LOOP JOIN,MAXDOP 1)
"#,
        suggestions = database_missing_index_groups!(),
        last_used = utc_local_iso("(SELECT MAX(v) FROM (VALUES (migs.last_user_seek), (migs.last_user_scan)) AS x(v))")
    )
}

use crate::catalog::sql::{MISSING_INDEX_QUERIES_SQL, bracket_list, database_missing_index_groups};

pub(crate) fn templates() -> Vec<String> {
    vec![missing_indexes_sql(), MISSING_INDEX_QUERIES_SQL.to_owned()]
}

const APPLICATION_RECOMMENDATIONS: usize = 10_000;
fn decode(row: &NativeRow) -> Result<MssqlMissingIndexSnapshot, RowError> {
    let narrow = |field| crate::row::code(row, field);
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
        last_used: optional_text(row, "last_used")?,
        reset: culprit_model::ResetMarker::Unknown,
        query_hashes: None,
    };
    if !sample.is_valid() {
        return Err(invalid_data().into());
    }
    Ok(sample)
}
pub struct NativeRecommendations {
    pub indexes: Vec<MssqlMissingIndexSnapshot>,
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
        if database_id.is_some_and(|expected| index.table.database_id != expected) {
            return Err(CollectionStop::SourceChanged.error().into());
        }
        Ok(index)
    })?;
    let mut groups = std::collections::BTreeMap::new();
    for (position, index) in indexes.iter().enumerate() {
        if groups.insert(index.group_handle, position).is_some() {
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
    if let [row] = &links[..]
        && optional_integer(row, "group_handle")?.is_none()
    {
        let unsupported = Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"));
        return Ok(NativeRecommendations { indexes, unread_counts, query_link_failure: Some(unsupported) });
    }
    let mut hashes = vec![Vec::new(); indexes.len()];
    for row in links {
        let group: u32 = crate::row::code(&row, "group_handle")?;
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
        index.query_hashes = Some(hashes);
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
    let indexes = read.indexes.into_iter().map(MissingIndex::from).collect();
    Ok(Recommendations { indexes, unread_counts: read.unread_counts, query_link_failure: read.query_link_failure })
}

/// The recommendations for the selected database.
pub struct MissingIndexes;

impl DeclaredRecipe for MissingIndexes {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.missing-indexes"),
        version: 3,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: crate::catalog::EDITIONS,
        rights: rights::SERVER_STATE_AND_DEFINITION,
        without_rights: WithoutRights::ObjectsHidden,
        parts: &[],
        limit: CaptureLimit::Source(limits::catalog),
        // The highest number that anybody saw on the measured releases, at any size. Nobody counted the workers on 2017 with
        // 10,000 tables and on 2019 with 2,000.
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(974),
            log_writes: AtMost(2_154),
            memory_grants: AtMost(1_056),
            ..Uses::UNMEASURED
        }),
        repeats: Repeats::EverySeconds(300),
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabase, Owner::LocalDatabase]),
            statements: |_, _| Ok(templates()),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![vec![(&["query_hash"], vec![fixture::link()]), (&["avg_user_impact"], vec![fixture::row()])]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "equality": ["owner, name"], "include": ["payload"], "estimated_impact_percent": 85.0 })
    }
}

impl DatasetRead for MissingIndexes {
    type Row = MssqlMissingIndexSnapshot;
    const SAVED: Saved = Saved {
        source: crate::read_sources::catalog::MISSING_INDEXES.id,
        capture: "missing-index-state",
        process: Process::IfKnown,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Read(DatabaseAnalysis::SuggestedIndexes);
}

#[async_trait::async_trait]
impl PointRead for MissingIndexes {
    const PROOF: Proof = Proof::Database(DatabaseAuthority::Catalog);
    async fn rows<S: SqlServerSession>(
        io: &mut S,
        asked: &Asked<'_>,
    ) -> Result<Option<Found<MssqlMissingIndexSnapshot>>> {
        let found = read_for_database(io, asked.limit(), asked.database_id()).await?;
        let gap = found.query_link_failure.map(|error| SourceFailure::of(&error, rights::SERVER_STATE.named));
        Ok(Some(Found { unread_counts: found.unread_counts, gap, ..found.indexes.into() }))
    }
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;
