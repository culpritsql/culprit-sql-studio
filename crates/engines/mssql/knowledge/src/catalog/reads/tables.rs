//! Table metadata and partition accounting share one native relation for scans and streamed capture.
use super::capture::{CatalogRecipe, ObjectsOf, statements};
use crate::capture_recipes::{CaptureLimit, limits};
use crate::catalog::EDITIONS;
use crate::catalog::projection::ProjectedTable;
use crate::catalog::sql::CatalogWindow;
use crate::catalog::tables::{MssqlTableSizeSource, MssqlTableSnapshot, MssqlTableStorageConfiguration};
use crate::dataset::DatabaseAnalysis;
use crate::reads::{
    Cost, DatasetRead, DeclaredRecipe, OnStandby, Process, ReadId, ReadRow, Recipe, Repeats, Saved, Shared, Texts,
    WithoutRights,
};
use crate::row::{
    NativeRow, RowError, decode_rows, invalid_data, optional_boolean, optional_text, optional_text_count, text,
};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::session::SqlServerSession;
use crate::{read_sources, rights};
use culprit_model::{GrammarProfile, MeasurementScope, Result, coverage::UnreadCount};
use culprit_protocol::{CollectionBudget, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};
#[cfg(any(test, feature = "native-test-support"))]
use {super::capture::fixture::recording, crate::reads::Answers};

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod full_text;
pub mod index_operations;
pub mod temporal;

pub const MAX_APPLICATION_TABLES: usize = 10_000;
pub struct Layout {
    with_partition_statistics: bool,
}
impl Layout {
    pub fn new(with_partition_statistics: bool) -> Self {
        Self { with_partition_statistics }
    }
}

pub fn select_sql(layout: &Layout) -> String {
    window_sql(layout, CatalogWindow::All)
}

pub(crate) fn window_sql(layout: &Layout, window: CatalogWindow) -> String {
    full_text::query(window, |columns, join| table_query(layout, window, columns, join))
}

fn table_query(
    layout: &Layout,
    window: CatalogWindow,
    full_text_columns: &str,
    full_text_join: &str,
) -> temporal::QueryParts {
    let (before_temporal, after_temporal) =
        crate::catalog::sql::tables(window, layout.with_partition_statistics, full_text_columns, full_text_join);
    temporal::QueryParts {
        before_temporal,
        companion_expression: crate::catalog::reads::indexes::configuration::columns_expression(false, "t"),
        companion_rows: crate::catalog::reads::indexes::configuration::partitions(false, window),
        after_temporal,
    }
}

pub fn decode(row: &NativeRow, layout: &Layout) -> Result<MssqlTableSnapshot, RowError> {
    let count = |name| optional_text_count(row, name);
    let sizes_available = optional_boolean(row, "sizes_available")?.ok_or_else(invalid_data)?;
    let size_source = if !sizes_available {
        MssqlTableSizeSource::Unavailable
    } else if layout.with_partition_statistics {
        MssqlTableSizeSource::PartitionStatistics
    } else {
        MssqlTableSizeSource::CatalogAllocations
    };
    let identity = crate::catalog::object_identity(row, "object_id", "created_without_offset")?;
    let full_text = full_text::decode(row, identity.object_id)?;
    let mut value = MssqlTableSnapshot {
        identity,
        full_text,
        heap_configuration: None,
        storage_configuration: storage_configuration(row)?,
        temporal_configuration: temporal::decode(row)?,
        tracked_by_cdc: optional_boolean(row, "is_tracked_by_cdc")?,
        index_operation: index_operations::decode(row)?,
        schema: text(row, "schema_name")?,
        name: text(row, "table_name")?,
        modified_without_offset: text(row, "modified_without_offset")?,
        estimated_rows: count("row_count")?,
        reserved_bytes: count("reserved_bytes")?,
        data_bytes: count("data_bytes")?,
        index_bytes: count("index_bytes")?,
        in_row_bytes: count("in_row_bytes")?,
        lob_bytes: count("lob_bytes")?,
        row_overflow_bytes: count("overflow_bytes")?,
        has_primary_key: optional_boolean(row, "has_primary_key")?,
        is_heap: optional_boolean(row, "is_heap")?,
        size_source,
    };
    value.heap_configuration = crate::catalog::reads::indexes::configuration::heap(row, &value)?;
    if !value.is_valid() {
        return Err(invalid_data().into());
    }
    Ok(value)
}

pub struct TableRead {
    pub tables: Vec<ProjectedTable>,
    pub unread_counts: Vec<UnreadCount>,
}
pub async fn application<R: SqlServerSession>(reader: &mut R, with_partition_statistics: bool) -> Result<TableRead> {
    let layout = Layout::new(with_partition_statistics);
    let rows = super::bounded_rows(reader, &select_sql(&layout), MAX_APPLICATION_TABLES).await?;
    let mut unread_counts = Vec::new();
    let tables = decode_rows(&rows, &mut unread_counts, |row| Ok(project(decode(row, &layout)?)?))?;
    Ok(TableRead { tables, unread_counts })
}
pub fn storage_configuration(row: &NativeRow) -> Result<MssqlTableStorageConfiguration> {
    let value = MssqlTableStorageConfiguration {
        memory_optimized: optional_boolean(row, "is_memory_optimized")?,
        durability: crate::row::optional_code::<u8>(row, "durability")?,
        durability_desc: optional_text(row, "durability_desc")?,
    };
    value.is_valid().then_some(value).ok_or_else(invalid_data)
}

pub fn project(value: MssqlTableSnapshot) -> Result<ProjectedTable> {
    value.into_table_stat().ok_or_else(crate::catalog::visibility::unavailable)
}

/// Every table with its size, its options, its partitions and its full-text index.
pub struct Tables;

impl DeclaredRecipe for Tables {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.tables"),
        version: 11,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: EDITIONS,
        rights: rights::STATE_AND_DEFINITION,
        without_rights: WithoutRights::ObjectsHidden,
        parts: &[],
        limit: CaptureLimit::List(limits::catalog_list),
        cost: Cost::ApprovedUnmeasured(
            "a read of 10,000 tables took 6.1 seconds of processor time, so it has to become cheaper first",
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
        vec![recording(fixture::row())]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "Orders", "data_bytes": "65536", "index_bytes": "16384" })
    }
}

impl DatasetRead for Tables {
    type Row = MssqlTableSnapshot;
    const SAVED: Saved =
        Saved { source: read_sources::catalog::TABLES.id, capture: "table-state", process: Process::IfKnown };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
}

impl ReadRow for MssqlTableSnapshot {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        self.identity.key()
    }
    fn is_valid(&self) -> bool {
        MssqlTableSnapshot::is_valid(self)
    }
}

impl CatalogRecipe for Tables {
    type Layout = Layout;
    type Row = MssqlTableSnapshot;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::TABLES);
    fn layouts(_: &CollectionBudget) -> Vec<Layout> {
        vec![Layout::new(true)]
    }
    fn query(layout: &Layout, window: CatalogWindow) -> String {
        window_sql(layout, window)
    }
    fn decode(row: &NativeRow, layout: &Layout, _: &GrammarProfile) -> Result<MssqlTableSnapshot, RowError> {
        decode(row, layout)
    }
    fn is_whole(row: &MssqlTableSnapshot) -> bool {
        row.heap_configuration.as_ref().is_none_or(|configuration| configuration.partitions_complete)
    }
}

#[cfg(test)]
mod tests;
