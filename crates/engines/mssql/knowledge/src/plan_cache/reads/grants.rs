//! One native cache relation and decoder retain original statement-grant observations for scans and telemetry.
use crate::plan_cache::grants::StatementGrantStatistics;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::{Answers, CUSTOMER_VALUE};
use crate::rights::HAS_DEFINITION;
use crate::row::{NativeRow, RowError, count, decode_rows, integer, invalid_data, optional_count, optional_text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use crate::{
    capture_recipes::CaptureLimit,
    dataset::DatabaseAnalysis,
    local_source::Detail,
    plan_cache::{
        reads::capture::{CacheAuthority, CacheCapture, CacheRecipe},
        runtime::CachedStatementIdentity,
    },
    plan_capture::{
        PlanInputOrigin,
        cache::{CacheHeader, CacheSelection},
    },
    platform::ENGINE_EDITION_AZURE_SQL_DATABASE,
    read_sources,
    reads::{
        Cost, DatasetRead, DeclaredRecipe, OnStandby, PagedRead, Process, ReadId, ReadRow, Recipe, Repeats, Saved,
        WithoutRights,
    },
    rights,
    safety::{Admission, DeclaredSql, streams},
    session::Opening,
};
use culprit_model::{Result, coverage::UnreadCount, error::SourceRefusal};
use culprit_mssql_portable::reports::statements::Twins;
use culprit_protocol::{CollectionBudget, CollectionStop, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};

pub const MAX_APPLICATION_ENTRIES: usize = 10_000;
use crate::plan_cache::reads::cached_statements::{MAX_HASH_SELECTORS, bind_hashes, hash_placeholders, valid_hash};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub const COLUMNS: [&str; 8] = [
    "total_grant_kb",
    "total_used_grant_kb",
    "last_grant_kb",
    "last_used_grant_kb",
    "min_grant_kb",
    "min_used_grant_kb",
    "max_grant_kb",
    "max_used_grant_kb",
];

#[derive(Clone)]
pub struct Layout {
    columns: Vec<String>,
}
impl Layout {
    pub async fn read<R: SqlServerSession>(reader: &mut R) -> Result<Option<Self>> {
        let rows = reader.query(&Self::sql(), vec![], 2).await.map_err(ReadError::into_error)?;
        let [row] = rows.as_slice() else { return Err(invalid_data()) };
        Self::decode(row)
    }
    fn sql() -> String {
        let projection=COLUMNS.iter().map(|column|format!("CASE WHEN EXISTS(SELECT 1 FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.dm_exec_query_stats') AND name=N'{column}') THEN 1 ELSE 0 END AS {column}")).collect::<Vec<_>>().join(",");
        format!("SELECT {HAS_DEFINITION} AS metadata_visibility,{projection} OPTION(MAXDOP 1)")
    }
    pub fn decode(row: &NativeRow) -> Result<Option<Self>> {
        let mut columns = Vec::new();
        for name in COLUMNS {
            match integer(row, name)? {
                1 => columns.push(name.to_string()),
                0 => {}
                _ => return Err(invalid_data()),
            }
        }
        if columns.is_empty() {
            if crate::row::optional_boolean(row, "metadata_visibility")? != Some(true) {
                return Err(culprit_model::Error::new(
                    culprit_model::ErrorCode::PermissionDenied,
                    culprit_model::t!("provider.mssql.grants.metadata_unavailable"),
                )
                .with_hint("GRANT VIEW DEFINITION TO [<user>];")
                .with_refusal(SourceRefusal::missing_right(rights::DEFINITION.named)));
            }
            return Ok(None);
        }
        Ok(Some(Self { columns }))
    }
    pub fn has(&self, name: &str) -> bool {
        self.columns.iter().any(|column| column == name)
    }
}

/// SQL Server 2016 added the columns together, so a server has all of them or is asked nothing more.
pub(crate) fn templates() -> Vec<String> {
    let layout = Layout { columns: COLUMNS.map(String::from).to_vec() };
    vec![Layout::sql(), select_sql(&layout, 0)]
}

pub fn select_sql(layout: &Layout, hash_count: usize) -> String {
    let fields = COLUMNS
        .iter()
        .map(|name| {
            format!("{} AS {name}", if layout.has(name) { format!("qs.{name}") } else { "CAST(NULL AS bigint)".into() })
        })
        .collect::<Vec<_>>()
        .join(",");
    let selected = if hash_count == 0 {
        String::new()
    } else {
        format!("qs.query_hash IN ({}) AND ", hash_placeholders(2, hash_count))
    };
    format!(
        r#"WITH owned AS (
 SELECT TOP (@P1) qs.plan_handle,qs.sql_handle,qs.statement_start_offset,qs.statement_end_offset,
 qs.creation_time,qs.plan_generation_num,qs.query_hash,CAST(pa.value AS int) AS compilation_database_id,
 qs.execution_count,qs.last_execution_time,{fields}
 FROM sys.dm_exec_query_stats qs CROSS APPLY sys.dm_exec_plan_attributes(qs.plan_handle) pa
 WHERE {selected}{database}
)
SELECT {context},o.execution_count,CONVERT(varchar(40),o.last_execution_time,126) AS last_execution,{counters}
 FROM owned o OUTER APPLY sys.dm_exec_sql_text(o.sql_handle) st OPTION(MAXDOP 1)"#,
        context =
            crate::plan_cache::reads::cached_statements::context_columns_from("o", "st", "o.compilation_database_id"),
        database = crate::plan_cache::reads::cached_statements::DATABASE_PREDICATE,
        counters = COLUMNS.map(|name| format!("o.{name}")).join(","),
    )
}

pub fn decode(row: &NativeRow, layout: &Layout) -> Result<StatementGrantStatistics, RowError> {
    let context = crate::plan_cache::reads::cached_statements::context(row)?;
    let measured = context.identity.has_plan_handle();
    let counter = |name| if measured { optional_count(row, name) } else { Ok(None) };
    let value = StatementGrantStatistics {
        statement: crate::plan_capture::statement_from_prefix(&context, optional_text(row, "text_prefix")?.as_deref()),
        context,
        available_columns: layout.columns.clone(),
        executions: measured.then(|| count(row, "execution_count")).transpose()?,
        last_execution_without_offset: optional_text(row, "last_execution")?
            .map(|value| crate::sql_time::native_time(&value))
            .transpose()?,
        total_grant_kibibytes: counter("total_grant_kb")?,
        total_used_kibibytes: counter("total_used_grant_kb")?,
        last_grant_kibibytes: counter("last_grant_kb")?,
        last_used_kibibytes: counter("last_used_grant_kb")?,
        min_grant_kibibytes: counter("min_grant_kb")?,
        min_used_kibibytes: counter("min_used_grant_kb")?,
        max_grant_kibibytes: counter("max_grant_kb")?,
        max_used_kibibytes: counter("max_used_grant_kb")?,
        reset: culprit_model::ResetMarker::Unknown,
    };
    if !value.is_valid() {
        return Err(invalid_data().into());
    }
    Ok(value)
}

pub fn validate_hashes(hashes: &[String]) -> Result<()> {
    if hashes.is_empty() {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    if hashes.len() > MAX_APPLICATION_ENTRIES {
        return Err(CollectionStop::RowLimit.error());
    }
    if !hashes.iter().all(|hash| valid_hash(hash)) {
        return Err(invalid_data());
    }
    Ok(())
}
pub struct SelectedGrants {
    pub entries: Vec<StatementGrantStatistics>,
    pub unread_counts: Vec<UnreadCount>,
}
pub async fn application<R: SqlServerSession>(reader: &mut R, hashes: &[String]) -> Result<Option<SelectedGrants>> {
    validate_hashes(hashes)?;
    let Some(layout) = Layout::read(reader).await? else { return Ok(None) };
    Ok(Some(selected_entries(reader, &layout, hashes).await?))
}

async fn selected_entries<R: SqlServerSession>(
    reader: &mut R,
    layout: &Layout,
    hashes: &[String],
) -> Result<SelectedGrants> {
    let hashes = hashes
        .iter()
        .map(|hash| format!("0x{}", hash[2..].to_ascii_uppercase()))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let (mut entries, mut unread_counts) = (Vec::new(), Vec::new());
    let (mut identities, mut twins) = (std::collections::BTreeSet::new(), Twins::default());
    for batch in hashes.chunks(MAX_HASH_SELECTORS) {
        let limit = MAX_APPLICATION_ENTRIES - entries.len() + 1;
        let mut parameters = vec![SqlParameter::Integer(limit as i64)];
        bind_hashes(&mut parameters, batch.iter().map(String::as_str))?;
        let sql = select_sql(layout, batch.len());
        let rows = reader.query(&sql, parameters, limit).await.map_err(ReadError::into_error)?;
        if entries.len() + rows.len() > MAX_APPLICATION_ENTRIES {
            return Err(CollectionStop::RowLimit.error());
        }
        for mut entry in decode_rows(&rows, &mut unread_counts, |row| decode(row, layout))? {
            if !identities.insert(entry.context.identity.proof()?) {
                return Err(invalid_data());
            }
            twins.number(&mut entry.context.identity)?;
            entries.push(entry);
        }
    }
    Ok(SelectedGrants { entries, unread_counts })
}

pub struct StatementGrants;

impl DeclaredRecipe for StatementGrants {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.statement-grants"),
        version: 3,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[ENGINE_EDITION_AZURE_SQL_DATABASE],
        rights: rights::AZURE_SERVER_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Inclusive(Clone::clone),
        cost: Cost::Unmeasured("only Azure SQL Database answers it"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::Azure(Detail::Authority),
            statements: |_, _| Ok(streams::statement_grants()),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let layout = fixture::layout_row(true, &crate::plan_cache::reads::grants::COLUMNS);
        let row = fixture::with_text(&format!("SELECT '{CUSTOMER_VALUE}'"));
        vec![vec![(&["AS metadata_visibility"], vec![layout]), (&["qs.plan_handle"], vec![row])]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "last_grant_kibibytes": "12", "last_used_kibibytes": "6", "total_grant_kibibytes": "20" })
    }
}

impl DatasetRead for StatementGrants {
    type Row = StatementGrantStatistics;
    const SAVED: Saved = Saved {
        source: read_sources::activity::STATEMENT_GRANTS.id,
        capture: read_sources::activity::STATEMENT_GRANTS.id,
        process: Process::Required,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Read(DatabaseAnalysis::MemoryGrants);
}

impl PagedRead for StatementGrants {
    type Header = CacheHeader;
    type Stream = CacheCapture<Self>;
    fn stream(Opening { budget, host, port, .. }: Opening) -> Self::Stream {
        CacheCapture::new(Self, budget, None, host, port)
    }
    fn is_whole(row: &StatementGrantStatistics) -> bool {
        row.is_complete_scope()
    }
}

#[async_trait::async_trait]
impl CacheRecipe for StatementGrants {
    type Layout = Layout;
    type Row = StatementGrantStatistics;
    const SOURCE: &'static str = Self::SAVED.source;
    const AUTHORITY: CacheAuthority = CacheAuthority::AzureDatabase;
    async fn layout<R: SqlServerSession>(
        &self,
        reader: &mut R,
        _: &CollectionBudget,
        _: Option<&CacheSelection>,
    ) -> Result<Option<Layout>> {
        Layout::read(reader).await
    }
    fn query(&self, layout: &Layout) -> String {
        select_sql(layout, 0)
    }
    fn decode(
        &self,
        row: &NativeRow,
        layout: &Layout,
        _: PlanInputOrigin<'_>,
    ) -> Result<StatementGrantStatistics, RowError> {
        decode(row, layout)
    }
    fn records_role() -> bool {
        false
    }
    fn counted_statement(row: &mut StatementGrantStatistics) -> Option<&mut CachedStatementIdentity> {
        Some(&mut row.context.identity)
    }
}

#[cfg(test)]
mod tests;
