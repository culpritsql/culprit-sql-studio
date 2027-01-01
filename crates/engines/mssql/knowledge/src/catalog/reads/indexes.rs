//! Catalog indexes retain native column identities and distinguish absent usage rows from unsupported counters.
use super::capture::{CatalogRecipe, ObjectsOf, expression_limit, statements};
use super::optional_columns::{OptionalColumn, OptionalColumns};
use crate::capture_recipes::{CaptureLimit, limits};
use crate::catalog::EDITIONS;
use crate::catalog::indexes::{
    MAX_CURRENT_MSSQL_INDEX_ROWS, MAX_MSSQL_INDEX_COLUMNS, MssqlIndexSnapshot, mssql_index_rows_are_consistent,
};
use crate::catalog::projection::{MssqlIndexPresentation, ProjectedIndex};
use crate::catalog::set_aside;
use crate::catalog::sql::{CatalogWindow, INDEX_USE, IndexFields};
use crate::dataset::DatabaseAnalysis;
use crate::reads::{
    Cost, DatasetRead, DeclaredRecipe, Hidden, Lacking, MaskedText, OnStandby, PartWithRights, Process, ReadId,
    ReadRow, Recipe, Repeats, Saved, Shared, Texts, WithoutRights,
};
use crate::row::{
    NativeRow, RowError, boolean, decode_rows, invalid_data, optional_boolean, optional_count, optional_text,
    optional_text_count, text,
};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use crate::{read_sources, rights};
use culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES;
use culprit_model::dialect::GrammarProfile;
use culprit_model::{ErrorCode, MeasurementScope, ResetMarker, Result, coverage::UnreadCount};
use culprit_mssql_portable::reports::catalog::{MssqlIndexParentKind, MssqlIndexUsage, MssqlIndexUsageCounters};
use culprit_protocol::{
    CollectionBudget, CollectionStop, DefinitionContentKind, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse,
};
#[cfg(any(test, feature = "native-test-support"))]
use {
    super::capture::fixture::{recording, with_text},
    super::optional_columns::fixture::on_each_release,
    crate::reads::{Answers, CUSTOMER_VALUE},
};

mod columnstore;
pub(super) mod configuration;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub use crate::catalog::sql::IndexState;
pub const APPLICATION_INDEXES: usize = MAX_CURRENT_MSSQL_INDEX_ROWS;
pub struct Layout {
    pub state: IndexState,
    pub expression_limit: usize,
    pub columns: OptionalColumns,
}
impl Layout {
    fn columns() -> Vec<OptionalColumn> {
        columnstore::COLUMNS.into_iter().chain(configuration::columns(true)).collect()
    }
    pub async fn read(reader: &mut impl SqlServerSession, state: IndexState, expression_limit: usize) -> Result<Self> {
        let columns = OptionalColumns::read(reader, &Self::columns()).await?;
        Ok(Self { state, expression_limit, columns })
    }
    /// For a login with every right, on each release that needs a statement of its own.
    pub fn of_releases(state: IndexState, expression_limit: usize) -> Vec<Self> {
        let releases = OptionalColumns::of_releases(&Self::columns());
        releases.into_iter().map(|columns| Self { state, expression_limit, columns }).collect()
    }
}
pub fn select_sql(layout: &Layout) -> String {
    window_sql(layout, CatalogWindow::All)
}

pub(crate) fn window_sql(layout: &Layout, window: CatalogWindow) -> String {
    let columns = &layout.columns;
    let asked = IndexFields {
        state: layout.state,
        expression_limit: layout.expression_limit,
        maximum_columns: MAX_MSSQL_INDEX_COLUMNS,
        fields: &[configuration::projection(true, "o", columns), columnstore::projection(columns)].join(",\n "),
        ordinals: &columnstore::ordinals(columns),
    };
    [
        set_aside::objects(ObjectsOf::TABLES_AND_VIEWS.types, window),
        configuration::partitions(true, window, columns),
        crate::catalog::sql::indexes(window, &asked, crate::sql_time::utc_local_iso),
    ]
    .concat()
}
pub struct NativeIndex {
    pub snapshot: MssqlIndexSnapshot,
    raw_filter: Option<String>,
    display_last_read: Option<String>,
    counted_since: Option<String>,
}
pub fn decode_in(row: &NativeRow, layout: &Layout, grammar: &GrammarProfile) -> Result<NativeIndex, RowError> {
    let narrow = |field| crate::row::code(row, field);
    let type_code = narrow("type")?;
    let parent_kind = match text(row, "parent_native_type")?.as_str() {
        "U" => MssqlIndexParentKind::Table,
        "V" => MssqlIndexParentKind::IndexedView,
        _ => return Err(invalid_data().into()),
    };
    let parent_memory_optimized = optional_boolean(row, "parent_memory_optimized")?;
    let counted_since = optional_text(row, "counted_since")?;
    // The DMV excludes spatial and memory-optimized indexes. Their missing rows cannot establish zero use.
    // https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-db-index-usage-stats-transact-sql
    let usage = if layout.state != IndexState::Use {
        MssqlIndexUsage::NotCollected
    } else if parent_memory_optimized == Some(true) || type_code == 4 {
        MssqlIndexUsage::NotApplicable
    } else {
        MssqlIndexUsage::Observed(Box::new(MssqlIndexUsageCounters {
            row_present: optional_boolean(row, "usage_row_present")?.ok_or_else(invalid_data)?,
            user_seeks: optional_count(row, "user_seeks")?,
            user_scans: optional_count(row, "user_scans")?,
            user_lookups: optional_count(row, "user_lookups")?,
            user_updates: optional_count(row, "user_updates")?,
            last_user_seek_without_offset: optional_text(row, "last_user_seek")?,
            last_user_scan_without_offset: optional_text(row, "last_user_scan")?,
            last_user_lookup_without_offset: optional_text(row, "last_user_lookup")?,
            last_user_update_without_offset: optional_text(row, "last_user_update")?,
            reset: counted_since.clone().map_or(ResetMarker::Unknown, ResetMarker::At),
        }))
    };
    let columns = columnstore::columns(&text(row, "index_columns")?)?;
    let mut snapshot = MssqlIndexSnapshot {
        parent_kind,
        parent_object: crate::catalog::object_identity(row, "object_id", "created_without_offset")?,
        parent_schema: text(row, "schema_name")?,
        parent_name: text(row, "parent_name")?,
        index_id: narrow("index_id")?,
        name: text(row, "index_name")?,
        parent_modified_without_offset: text(row, "modified_without_offset")?,
        type_code,
        native_type: text(row, "type_desc")?,
        parent_memory_optimized,
        unique: boolean(row, "is_unique")?,
        primary_key: boolean(row, "is_primary_key")?,
        disabled: boolean(row, "is_disabled")?,
        columns: columns.native,
        columnstore: None,
        configuration: None,
        filter: crate::catalog::expression::decode(
            row,
            boolean(row, "has_filter")?,
            "filter",
            layout.expression_limit,
            grammar,
        )?,
        reserved_bytes: optional_text_count(row, "reserved_bytes")?,
        usage,
    };
    // Without a row in either table it came after both, and nobody asked how often it was used.
    if snapshot.came_after_the_sizes()
        && matches!(&snapshot.usage, MssqlIndexUsage::Observed(usage) if !usage.row_present)
    {
        snapshot.usage = MssqlIndexUsage::NotCollected;
    }
    snapshot.columnstore = columnstore::configuration(row, &snapshot, columns.columnstore)?;
    snapshot.configuration = Some(configuration::index(row, &snapshot)?);
    if !snapshot.is_valid() {
        return Err(invalid_data().into());
    }
    Ok(NativeIndex {
        snapshot,
        raw_filter: optional_text(row, "filter_value")?,
        display_last_read: optional_text(row, "display_last_read")?,
        counted_since,
    })
}
pub struct IndexRead {
    pub table_indexes: Vec<ProjectedIndex>,
    pub indexed_views: Vec<MssqlIndexSnapshot>,
    pub retained_index_rows: usize,
    pub unread_counts: Vec<UnreadCount>,
    pub parent_prefix_complete: bool,
    /// What the server said about them beside their definitions.
    pub state: IndexState,
    /// Every counter has counted since then at least (UTC). `None` when no index shows any use.
    pub counted_since: Option<String>,
}
/// The state that the server shows this login. A capture has to know it before its first row.
pub(crate) async fn shown_state(reader: &mut impl SqlServerSession) -> Result<IndexState> {
    match reader.query(INDEX_USE, vec![], 1).await {
        Ok(_) => Ok(IndexState::Use),
        Err(ReadError::Source(error)) if error.code == ErrorCode::PermissionDenied => Ok(IndexState::Size),
        Err(error) => Err(error.into_error()),
    }
}

/// Asks for `state` first, and for less if the server refuses that.
pub async fn application<R: SqlServerSession>(reader: &mut R, state: IndexState) -> Result<IndexRead> {
    let mut layout = Layout::read(reader, state, MAX_CATALOG_EXPRESSION_BYTES).await?;
    let rows = loop {
        let parameters = vec![SqlParameter::Integer((APPLICATION_INDEXES + 1) as i64)];
        let refused = match reader.query(&select_sql(&layout), parameters, APPLICATION_INDEXES + 1).await {
            Ok(rows) => break rows,
            Err(ReadError::Source(error)) if error.code == ErrorCode::PermissionDenied => error,
            Err(error) => return Err(error.into_error()),
        };
        layout.state = layout.state.after_a_refusal().ok_or(refused)?;
    };
    if rows.len() > APPLICATION_INDEXES + 1 {
        return Err(CollectionStop::RowLimit.error());
    }
    let parent_prefix_complete = rows.len() <= APPLICATION_INDEXES;
    // Even the unretained lookahead must satisfy the original kind, identity, value and scope contract.
    let mut unread_counts = Vec::new();
    let grammar = reader.engine().grammar();
    let mut native = decode_rows(&rows, &mut unread_counts, |row| decode_in(row, &layout, grammar))?;
    if !mssql_index_rows_are_consistent(native.iter().map(|index| &index.snapshot)) {
        return Err(CollectionStop::SourceChanged.error());
    }
    // The database loses all its rows at once, so the oldest use of any index dates the counters of each.
    let counted_since = native.iter().filter_map(|index| index.counted_since.clone()).min();
    native.truncate(APPLICATION_INDEXES);
    let retained_index_rows = native.len();
    let mut table_indexes = Vec::new();
    let mut indexed_views = Vec::new();
    for index in native {
        match index.snapshot.parent_kind {
            MssqlIndexParentKind::Table => table_indexes.push(index.project()?),
            MssqlIndexParentKind::IndexedView => indexed_views.push(index.snapshot),
        }
    }
    Ok(IndexRead {
        table_indexes,
        indexed_views,
        retained_index_rows,
        unread_counts,
        parent_prefix_complete,
        state: layout.state,
        counted_since,
    })
}

impl NativeIndex {
    pub fn project(self) -> Result<ProjectedIndex> {
        if self.snapshot.parent_kind != MssqlIndexParentKind::Table {
            return Err(invalid_data());
        }
        if let Some(filter) = &self.snapshot.filter {
            crate::catalog::expression::require_available(filter)?;
        }
        self.snapshot
            .into_index_stat(MssqlIndexPresentation {
                filter: self.raw_filter,
                filter_facts: None,
                last_read: self.display_last_read,
                counters_since: None,
                created_at_latest: None,
            })
            .ok_or_else(invalid_data)
    }
}

/// Every index with its columns, its size and how often it was used.
pub struct Indexes;

impl DeclaredRecipe for Indexes {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.indexes"),
        version: 9,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: EDITIONS,
        rights: rights::STATE_AND_DEFINITION,
        without_rights: WithoutRights::ObjectsHidden,
        parts: &[PartWithRights {
            rights: rights::INDEX_USE,
            hides: &[Hidden::View("sys.dm_db_index_usage_stats")],
            lacks: &[Lacking::Field("usage")],
        }],
        limit: CaptureLimit::List(limits::catalog_list),
        cost: Cost::ApprovedUnmeasured(
            "a read of 10,000 tables took 4.4 seconds of processor time, so it has to become cheaper first",
        ),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabase, Owner::LocalDatabase]),
            statements: |_, budget| Ok(statements::<Self>(budget)),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let filter = format!("([owner]=N'{CUSTOMER_VALUE}')");
        let row = with_text(fixture::row(), "filter_value", "filter_bytes", &filter);
        on_each_release(&Layout::columns(), |release| {
            recording(columnstore::on(&configuration::on(&row, release), release))
        })
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "ix_child", "parent_name": "Child", "type_code": 2 })
    }
}

impl DatasetRead for Indexes {
    type Row = MssqlIndexSnapshot;
    const SAVED: Saved =
        Saved { source: read_sources::catalog::INDEXES.id, capture: "index-state", process: Process::IfKnown };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
}

impl ReadRow for MssqlIndexSnapshot {
    const TEXTS: Texts<Self> = Texts::Masked(&[MaskedText {
        kind: DefinitionContentKind::Expression,
        at: "filter/payload",
        text: |index| index.filter.as_ref().map(|filter| &filter.payload),
        mask: MssqlIndexSnapshot::redact,
    }]);
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        MssqlIndexSnapshot::key(self)
    }
    fn is_valid(&self) -> bool {
        MssqlIndexSnapshot::is_valid(self)
    }
}

#[async_trait::async_trait]
impl CatalogRecipe for Indexes {
    type Layout = Layout;
    type Row = MssqlIndexSnapshot;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::TABLES_AND_VIEWS);
    fn layouts(budget: &CollectionBudget) -> Vec<Layout> {
        let expression_limit = expression_limit(budget);
        [IndexState::Use, IndexState::Size]
            .map(|state| Layout::of_releases(state, expression_limit))
            .into_iter()
            .flatten()
            .collect()
    }
    fn layout_sql() -> Vec<String> {
        vec![OptionalColumns::sql(&Layout::columns()), INDEX_USE.to_owned()]
    }
    async fn layout<R: SqlServerSession>(reader: &mut R, budget: &CollectionBudget) -> Result<Layout> {
        // The answer doesn't depend on what the server shows, and that is the last thing to ask before the rows.
        let layout = Layout::read(reader, IndexState::Use, expression_limit(budget)).await?;
        Ok(Layout { state: shown_state(reader).await?, ..layout })
    }
    fn query(layout: &Layout, window: CatalogWindow) -> String {
        window_sql(layout, window)
    }
    fn decode(row: &NativeRow, layout: &Layout, grammar: &GrammarProfile) -> Result<MssqlIndexSnapshot, RowError> {
        Ok(decode_in(row, layout, grammar)?.snapshot)
    }
    fn usage_withheld(index: &MssqlIndexSnapshot) -> bool {
        index.usage == MssqlIndexUsage::NotCollected && !index.came_after_the_sizes()
    }
    fn is_whole(row: &MssqlIndexSnapshot) -> bool {
        row.configuration.as_ref().is_none_or(|configuration| configuration.partitions_complete)
    }
}

#[cfg(test)]
mod columnstore_tests;

#[cfg(test)]
mod configuration_tests;

#[cfg(test)]
mod tests;
