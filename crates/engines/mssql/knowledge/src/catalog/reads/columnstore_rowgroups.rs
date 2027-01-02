//! The row groups of one columnstore index, from views of the catalog. A capture says nothing about work inside the server
//! or about the size of the whole index.
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
mod sql;

#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::ActivityContext,
    capture_recipes::CaptureLimit,
    columnstore_rowgroups::{
        ColumnstoreRowgroup, MAX_ROWS, MssqlColumnstoreRowgroup, MssqlColumnstoreTarget, SOURCE, available, coverage,
        is_columnstore_index_type,
    },
    dataset::DatabaseAnalysis,
    local_source::Detail,
    reads::{
        Answer, AskedAbout, Captured, Cost, DatasetRead, DeclaredRecipe, OnStandby, Process, ReadId, Recipe, Repeats,
        Saved, SelectedRead, WithoutRights,
    },
    rights,
    row::{NativeRow, boolean, code, integer, optional_boolean, optional_integer, text},
    safety::{Admission, DeclaredSql, snapshot},
    session::{ReadError, SqlServerSession},
    sql_parameter::SqlParameter,
    sql_time::normalize_native_clock,
};
use culprit_model::{
    Counter, Error, ErrorCode, ObservationBounds, Result, SqlIdent, UtcInstant, derived_diagnosis::EvidenceUse,
    time::canonical_time,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, NativeReadContext, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse,
};
use sql::{ROWGROUPS, TARGET};
use std::collections::BTreeSet;

// The proof 3, the index 1, the load 1, its row groups 1, the clock 1, and at the end the index 1 and the proof 3.
const QUERIES: u32 = 11;

fn limits(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(QUERIES),
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_ROWS),
        page_rows: requested.page_rows.min(32),
        page_bytes: requested.page_bytes.min(64 * 1024),
        total_bytes: requested.total_bytes.min(512 * 1024),
        max_pages: requested.max_pages.min(128),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(5_000),
        ..requested.clone()
    }
}

/// How the rows of a columnstore index lie in their row groups.
pub struct ColumnstoreRowgroups;

impl DeclaredRecipe for ColumnstoreRowgroups {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.columnstore-rowgroups"),
        version: 4,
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
            statements: |_, _| Ok(snapshot::admitted(vec![TARGET.to_owned(), ROWGROUPS.to_owned()])),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![vec![(&[TARGET], vec![fixture::target_row()]), (&[ROWGROUPS], vec![fixture::row()])]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "index_type": 5, "size_bytes": "9007199254740993", "total_rows": "2" })
    }
}

impl DatasetRead for ColumnstoreRowgroups {
    type Row = MssqlColumnstoreRowgroup;
    const SAVED: Saved = Saved { source: SOURCE, capture: SOURCE, process: Process::Required };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Report);
}

#[async_trait::async_trait]
impl SelectedRead for ColumnstoreRowgroups {
    type State = ObservedIndex;
    /// One more than the capture may have, if the index has more.
    type Found = Vec<ColumnstoreRowgroup>;

    fn supports(server: &ActivityContext) -> Result<bool> {
        Ok(available(server.version()?))
    }

    async fn look<S: SqlServerSession>(
        io: &mut S,
        asked: &AskedAbout<'_, MssqlColumnstoreTarget>,
    ) -> Result<(ObservedIndex, Vec<ColumnstoreRowgroup>)> {
        let index = target(io, asked.target).await?;
        if ObservationBounds::new(&asked.owner.activity.at, index.observed_at.as_str()).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        asked.admit_load(io).await?;
        let rowgroups = rowgroups(io, asked, index.index_type).await?;
        Ok((index, rowgroups))
    }

    async fn look_again<S: SqlServerSession>(
        io: &mut S,
        asked: &AskedAbout<'_, MssqlColumnstoreTarget>,
        index: &ObservedIndex,
    ) -> Result<Option<String>> {
        let again = target(io, asked.target).await?;
        let same = again.schema == index.schema && again.index_type == index.index_type;
        Ok(same.then(|| again.observed_at.into()))
    }

    fn answer(
        rowgroups: Vec<ColumnstoreRowgroup>,
        index: &ObservedIndex,
        asked: &AskedAbout<'_, MssqlColumnstoreTarget>,
        context: &NativeReadContext,
    ) -> Result<Answer<Self>> {
        let kept = kept(&rowgroups, index, asked.target, &context.observed_until, asked.limit)?;
        let rows: Vec<_> = kept.iter().map(|rowgroup| rowgroup.in_capture(context, asked.target)).collect();
        let coverage = coverage(rows.len() as u32, rows.len() == rowgroups.len());
        Ok(Answer { seen: index.index_type, coverage, rows })
    }

    fn fits_capture(Captured { seen, coverage, .. }: &Captured<'_, Self>) -> bool {
        is_columnstore_index_type(**seen) && coverage.records <= MAX_ROWS
    }

    fn fits_row(
        rowgroup: &MssqlColumnstoreRowgroup,
        Captured { target, seen, .. }: &Captured<'_, Self>,
        context: &NativeReadContext,
    ) -> bool {
        rowgroup.context == *context
            && rowgroup.target == **target
            && rowgroup.index_type == **seen
            && rowgroup.is_valid()
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded_target() -> MssqlColumnstoreTarget {
        fixture::selection()
    }
}

/// The row groups that the capture has room for. The one after them only shows that there are more, but it has to be about
/// the same index too.
fn kept<'a>(
    rowgroups: &'a [ColumnstoreRowgroup],
    index: &ObservedIndex,
    target: &MssqlColumnstoreTarget,
    until: &str,
    limit: u32,
) -> Result<&'a [ColumnstoreRowgroup]> {
    if !(1..=MAX_ROWS).contains(&limit) || rowgroups.len() > limit as usize + 1 {
        return Err(CollectionStop::RowLimit.error());
    }
    let bounds = ObservationBounds::new(index.observed_at.as_str(), until)
        .ok_or_else(|| CollectionStop::SourceChanged.error())?;
    let mut seen = BTreeSet::new();
    for rowgroup in rowgroups {
        if !bounds.contains(rowgroup.observed_at.as_str()) {
            return Err(CollectionStop::SourceChanged.error());
        }
        if !rowgroup.valid_for(target, index.index_type)
            || !seen.insert((rowgroup.partition_number, rowgroup.row_group_id))
        {
            return Err(CollectionStop::InvalidPage.error());
        }
    }
    Ok(&rowgroups[..rowgroups.len().min(limit as usize)])
}

/// An index that is the one of the request, with what else the catalog says about it.
#[derive(Clone, Debug)]
pub struct ObservedIndex {
    schema: SqlIdent,
    pub index_type: u8,
    observed_at: UtcInstant,
}

pub async fn target(reader: &mut impl SqlServerSession, target: &MssqlColumnstoreTarget) -> Result<ObservedIndex> {
    let parameters = vec![
        SqlParameter::Integer(i64::from(target.table.object_id)),
        SqlParameter::Integer(i64::from(target.index_id)),
        SqlParameter::Integer(i64::from(target.partition_number.unwrap_or(0))),
    ];
    let rows = reader.query(TARGET, parameters, 2).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(CollectionStop::SourceUnavailable.error()) };
    decode_index(row, target)
}

fn decode_index(row: &NativeRow, target: &MssqlColumnstoreTarget) -> Result<ObservedIndex> {
    let clock = |value: &str| normalize_native_clock(value, "1753");
    let schema = SqlIdent::new(text(row, "schema_name")?)?;
    if code::<u32>(row, "database_id")? != target.table.database_id
        || code::<u32>(row, "object_id")? != target.table.object_id
        || code::<u32>(row, "index_id")? != target.index_id
        || clock(&text(row, "created_without_offset")?)? != clock(&target.table.created_without_offset)?
        || clock(&text(row, "modified_without_offset")?)? != clock(&target.table_modified_without_offset)?
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    match optional_boolean(row, "can_view_definition")? {
        Some(true) => {}
        Some(false) => {
            return Err(Error::new(
                ErrorCode::PermissionDenied,
                culprit_model::t!("provider.mssql.columnstore_rowgroups.view_definition"),
            ));
        }
        None => return Err(CollectionStop::SourceUnavailable.error()),
    }
    let index_type = code::<u8>(row, "index_type")?;
    if !is_columnstore_index_type(index_type)
        || boolean(row, "is_memory_optimized")?
        || !boolean(row, "layout_available")?
    {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    if !boolean(row, "partition_present")? {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    let observed_at = UtcInstant::parse(&canonical_time(&text(row, "observed_at")?)?)?;
    Ok(ObservedIndex { schema, index_type, observed_at })
}

async fn rowgroups(
    reader: &mut impl SqlServerSession,
    AskedAbout { target, limit, .. }: &AskedAbout<'_, MssqlColumnstoreTarget>,
    index_type: u8,
) -> Result<Vec<ColumnstoreRowgroup>> {
    let parameters = vec![
        SqlParameter::Integer(i64::from(*limit) + 1),
        SqlParameter::Integer(i64::from(target.table.object_id)),
        SqlParameter::Integer(i64::from(target.index_id)),
        SqlParameter::Integer(i64::from(target.partition_number.unwrap_or(0))),
    ];
    let rows = reader.query(ROWGROUPS, parameters, *limit as usize + 1).await.map_err(ReadError::into_error)?;
    rows.iter().map(|row| decode_rowgroup(row, target, index_type)).collect()
}

fn decode_rowgroup(row: &NativeRow, target: &MssqlColumnstoreTarget, index_type: u8) -> Result<ColumnstoreRowgroup> {
    let narrow = |name| code::<u32>(row, name);
    let database_id = narrow("database_id")?;
    let object_id = narrow("object_id")?;
    let index_id = narrow("index_id")?;
    if database_id != target.table.database_id
        || object_id != target.table.object_id
        || index_id != target.index_id
        || integer(row, "index_type")? != i64::from(index_type)
    {
        return Err(CollectionStop::SourceChanged.error());
    }
    let counter = |name| optional_integer(row, name).map(|value| value.map(|count| Counter::new(count as u64)));
    Ok(ColumnstoreRowgroup {
        database_id,
        object_id,
        index_id,
        observed_at: UtcInstant::try_from(canonical_time(&text(row, "observed_at")?)?)?,
        partition_number: narrow("partition_number")?,
        row_group_id: narrow("row_group_id")?,
        index_type,
        delta_store_hobt_id: counter("delta_store_hobt_id")?,
        state: code::<u8>(row, "state")?,
        total_rows: counter("total_rows")?,
        deleted_rows: counter("deleted_rows")?,
        size_bytes: counter("size_in_bytes")?,
    })
}

#[cfg(test)]
mod tests;
