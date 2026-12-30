//! One selected DMV metadata row, never a hash-bucket, allocator or application-row walk.
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::ActivityContext,
    capture_recipes::CaptureLimit,
    dataset::DatabaseAnalysis,
    local_source::Detail,
    operations::table_memory::{
        MSSQL_TABLE_MEMORY_SOURCE, MssqlTableMemory, MssqlTableMemoryMetadata, TableMemoryCoverage,
    },
    reads::{
        Answer, AskedAbout, Captured, Cost, DatasetRead, DeclaredRecipe, OnStandby, Process, ReadId, Recipe, Repeats,
        Saved, SelectedRead, WithoutRights,
    },
    rights::{self, database_right},
    row::{NativeRow, integer, invalid_data, optional_boolean, optional_count, text},
    safety::{Admission, DeclaredSql, snapshot},
    session::{ReadError, SqlServerSession},
    sql_parameter::SqlParameter,
};
use culprit_model::{ObservationBounds, Result, SourceState, derived_diagnosis::EvidenceUse, time::canonical_time};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::{
    CollectionBudget, CollectionStop, NativeReadContext, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse,
};

// The proof 3, the table 1, the load 1, its memory 1, the clock 1, and at the end the table 1 and the proof 3.
const QUERIES: u32 = 11;
const BYTES: u32 = 64 * 1024;

fn limits(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(QUERIES),
        max_snapshot_rows: requested.max_snapshot_rows.min(1),
        page_rows: requested.page_rows.min(1),
        page_bytes: requested.page_bytes.min(BYTES),
        total_bytes: requested.total_bytes.min(BYTES),
        max_pages: requested.max_pages.min(1),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(5_000),
        ..requested.clone()
    }
}

/// What a memory-optimized table and its indexes use.
pub struct TableMemory;

impl DeclaredRecipe for TableMemory {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.table-memory"),
        version: 2,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::STATE_AND_DEFINITION,
        without_rights: WithoutRights::ObjectsHidden,
        parts: &[],
        limit: CaptureLimit::Source(limits),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, _| Ok(snapshot::admitted(templates())),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![vec![(&["is_memory_optimized"], vec![fixture::target_row()])]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "allocated_table_kibibytes": "9007199254740993", "used_indexes_kibibytes": "4" })
    }
}

impl DatasetRead for TableMemory {
    type Row = MssqlTableMemory;
    const SAVED: Saved =
        Saved { source: MSSQL_TABLE_MEMORY_SOURCE, capture: MSSQL_TABLE_MEMORY_SOURCE, process: Process::Required };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Report);
}

#[async_trait::async_trait]
impl SelectedRead for TableMemory {
    type State = TargetPoint;
    type Found = Option<MssqlTableMemory>;

    fn supports(server: &ActivityContext) -> Result<bool> {
        Ok(server.version()?.supports_table_memory())
    }

    async fn look<S: SqlServerSession>(
        io: &mut S,
        asked: &AskedAbout<'_, MssqlObjectIdentity>,
    ) -> Result<(TargetPoint, Option<MssqlTableMemory>)> {
        let server = &asked.owner.activity;
        let permission = permission(server.major);
        let selected = target(io, asked.target, permission).await?;
        if selected.writable != server.writable.ok_or_else(invalid_data)?
            || ObservationBounds::new(&server.at, &selected.metadata.observed_at).is_none()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        if !selected.metadata.available() {
            return Ok((selected, None));
        }
        asked.admit_load(io).await?;
        read(io, asked.target, &selected, permission).await
    }

    async fn look_again<S: SqlServerSession>(
        io: &mut S,
        asked: &AskedAbout<'_, MssqlObjectIdentity>,
        state: &TargetPoint,
    ) -> Result<Option<String>> {
        let again = target(io, asked.target, permission(asked.owner.activity.major)).await?;
        Ok(state.same_object_state(&again).then_some(again.metadata.observed_at))
    }

    fn answer(
        memory: Option<MssqlTableMemory>,
        state: &TargetPoint,
        _: &AskedAbout<'_, MssqlObjectIdentity>,
        _: &NativeReadContext,
    ) -> Result<Answer<Self>> {
        let seen = Box::new(state.metadata.clone());
        let coverage = seen.coverage(u32::from(memory.is_some()));
        Ok(Answer { seen, coverage, rows: memory.into_iter().collect() })
    }

    fn fits_capture(Captured { seen, coverage, bounds, .. }: &Captured<'_, Self>) -> bool {
        seen.is_valid()
            && bounds.contains(&seen.observed_at)
            && coverage.records <= 1
            && (coverage.state != SourceState::NotApplicable || seen.memory_optimized == Some(false))
            && (seen.available()
                || coverage.records == 0 && !matches!(coverage.state, SourceState::Collected | SourceState::Empty))
    }

    fn fits_row(
        memory: &MssqlTableMemory,
        Captured { target, seen, .. }: &Captured<'_, Self>,
        _: &NativeReadContext,
    ) -> bool {
        memory.is_valid() && memory.table == **target && seen.available() && memory.observed_at == seen.observed_at
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded_target() -> MssqlObjectIdentity {
        fixture::selection()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetPoint {
    metadata: MssqlTableMemoryMetadata,
    modified: String,
    writable: bool,
}
impl TargetPoint {
    fn same_object_state(&self, other: &Self) -> bool {
        self.modified == other.modified
            && self.writable == other.writable
            && self.metadata.schema == other.metadata.schema
            && self.metadata.name == other.metadata.name
            && self.metadata.memory_optimized == other.metadata.memory_optimized
            && self.metadata.xtp_supported == other.metadata.xtp_supported
            && self.metadata.dmv_permission == other.metadata.dmv_permission
            && self.metadata.metadata_visible == other.metadata.metadata_visible
            && self.metadata.layout_available == other.metadata.layout_available
    }
}

pub fn query(permission: &'static str, memory: bool) -> String {
    let (fields, join) = if memory {
        (
            "CASE WHEN m.object_id IS NULL THEN 0 ELSE 1 END AS row_present,m.memory_allocated_for_table_kb,m.memory_used_by_table_kb,m.memory_allocated_for_indexes_kb,m.memory_used_by_indexes_kb,",
            "LEFT JOIN sys.dm_db_xtp_table_memory_stats m ON m.object_id=t.object_id",
        )
    } else {
        ("", "")
    };
    let has_permission = format!(database_right!("'{}'"), permission);
    format!("DECLARE /* culprit */ @observed_at varchar(40)=CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z';
DECLARE /* culprit */ @updateability nvarchar(60)=CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),N'Updateability'));
SELECT TOP(2) /* culprit */ @observed_at AS observed_at,@updateability AS updateability,DB_ID() AS database_id,
 t.object_id,CONVERT(varchar(40),t.create_date,126) AS created_without_offset,
 CONVERT(varchar(40),t.modify_date,126) AS modified_without_offset,s.name AS schema_name,t.name AS table_name,
 t.is_memory_optimized,CONVERT(int,SERVERPROPERTY('IsXTPSupported')) AS xtp_supported,
 {has_permission} AS dmv_permission,
 HAS_PERMS_BY_NAME(QUOTENAME(s.name)+N'.'+QUOTENAME(t.name),'OBJECT',N'VIEW DEFINITION') AS table_visibility,
 {fields}CASE WHEN (SELECT COUNT(*) FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.dm_db_xtp_table_memory_stats')
  AND ((name=N'object_id' AND system_type_id=56) OR
       (name IN(N'memory_allocated_for_table_kb',N'memory_used_by_table_kb',N'memory_allocated_for_indexes_kb',N'memory_used_by_indexes_kb') AND system_type_id=127)))=5 THEN 1 ELSE 0 END AS layout_available
 FROM sys.tables t JOIN sys.schemas s ON s.schema_id=t.schema_id {join}
 WHERE t.object_id=@P1 AND t.is_ms_shipped=0 AND t.type=N'U' OPTION(MAXDOP 1)")
}
const PERFORMANCE_STATE: &str = "VIEW DATABASE PERFORMANCE STATE";
const STATE: &str = "VIEW DATABASE STATE";

pub fn permission(major: u32) -> &'static str {
    if major >= 16 { PERFORMANCE_STATE } else { STATE }
}

pub(crate) fn templates() -> Vec<String> {
    [PERFORMANCE_STATE, STATE]
        .into_iter()
        .flat_map(|permission| [false, true].map(|memory| query(permission, memory)))
        .collect()
}

async fn target(
    reader: &mut impl SqlServerSession,
    target: &MssqlObjectIdentity,
    permission: &'static str,
) -> Result<TargetPoint> {
    let rows = reader
        .query(&query(permission, false), vec![SqlParameter::Integer(i64::from(target.object_id))], 2)
        .await
        .map_err(ReadError::into_error)?;
    let row = selected_row(&rows)?;
    decode_target(row, target)
}
fn selected_row(rows: &[NativeRow]) -> Result<&NativeRow> {
    match rows {
        [] => Err(CollectionStop::SourceUnavailable.error()),
        [row] => Ok(row),
        _ => Err(invalid_data()),
    }
}
pub fn decode_target(row: &NativeRow, target: &MssqlObjectIdentity) -> Result<TargetPoint> {
    if integer(row, "database_id")? != i64::from(target.database_id)
        || integer(row, "object_id")? != i64::from(target.object_id)
        || crate::sql_time::native_time(&text(row, "created_without_offset")?)?
            != crate::sql_time::native_time(&target.created_without_offset)?
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let metadata = MssqlTableMemoryMetadata {
        observed_at: canonical_time(&text(row, "observed_at")?)?,
        schema: text(row, "schema_name")?,
        name: text(row, "table_name")?,
        memory_optimized: optional_boolean(row, "is_memory_optimized")?,
        xtp_supported: optional_boolean(row, "xtp_supported")?,
        dmv_permission: optional_boolean(row, "dmv_permission")?,
        metadata_visible: optional_boolean(row, "table_visibility")?,
        layout_available: optional_boolean(row, "layout_available")?.ok_or_else(invalid_data)?,
    };
    if !metadata.is_valid() {
        return Err(invalid_data());
    }
    Ok(TargetPoint {
        metadata,
        modified: crate::sql_time::native_time(&text(row, "modified_without_offset")?)?,
        writable: crate::row::database_writable(row)?.ok_or_else(invalid_data)?,
    })
}

async fn read(
    reader: &mut impl SqlServerSession,
    target: &MssqlObjectIdentity,
    original: &TargetPoint,
    permission: &'static str,
) -> Result<(TargetPoint, Option<MssqlTableMemory>)> {
    let rows = reader
        .query(&query(permission, true), vec![SqlParameter::Integer(i64::from(target.object_id))], 2)
        .await
        .map_err(ReadError::into_error)?;
    let row = selected_row(&rows)?;
    let selected = decode_target(row, target)?;
    if !original.same_object_state(&selected)
        || !selected.metadata.available()
        || ObservationBounds::new(&original.metadata.observed_at, &selected.metadata.observed_at).is_none()
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let memory = MssqlTableMemory {
        table: target.clone(),
        observed_at: selected.metadata.observed_at.clone(),
        allocated_table_kibibytes: optional_count(row, "memory_allocated_for_table_kb")?,
        used_table_kibibytes: optional_count(row, "memory_used_by_table_kb")?,
        allocated_indexes_kibibytes: optional_count(row, "memory_allocated_for_indexes_kb")?,
        used_indexes_kibibytes: optional_count(row, "memory_used_by_indexes_kb")?,
    };
    if !memory.is_valid() {
        return Err(invalid_data());
    }
    let present = optional_boolean(row, "row_present")?.ok_or_else(invalid_data)?;
    let point = if present {
        Some(memory)
    } else {
        if [
            memory.allocated_table_kibibytes,
            memory.used_table_kibibytes,
            memory.allocated_indexes_kibibytes,
            memory.used_indexes_kibibytes,
        ]
        .into_iter()
        .any(|value| value.is_some())
        {
            return Err(invalid_data());
        }
        None
    };
    Ok((selected, point))
}

#[cfg(test)]
mod tests;
