//! Catalog indexes retain native column identities and distinguish absent usage rows from unsupported counters.
use crate::{
    read::{
        NativeRead, Parameter, ReadError, boolean, integer, invalid_data, optional_boolean, optional_counter,
        optional_text, text,
    },
    value::Rec,
};
use culprit_model::{ErrorCode, ResetMarker, Result, catalog::MAX_CATALOG_EXPRESSION_BYTES, dialect::GrammarProfile};
use culprit_mssql_knowledge::catalog::{
    indexes::{
        MAX_CURRENT_MSSQL_INDEX_ROWS, MAX_MSSQL_INDEX_COLUMNS, MssqlIndexParentKind, MssqlIndexSnapshot,
        MssqlIndexUsage, MssqlIndexUsageCounters, mssql_index_rows_are_consistent,
    },
    projection::{MssqlIndexPresentation, ProjectedIndex},
};
use culprit_protocol::CollectionStop;

mod columnstore;
pub(crate) mod configuration;
const APPLICATION_INDEXES: usize = MAX_CURRENT_MSSQL_INDEX_ROWS;
pub(crate) struct Layout {
    pub with_dmvs: bool,
    pub expression_limit: usize,
}
pub(crate) fn select_sql(layout: &Layout) -> String {
    let (before_configuration, before_ordinals, after_ordinals) = culprit_mssql_knowledge::catalog::sql::indexes(
        layout.with_dmvs,
        layout.expression_limit,
        MAX_MSSQL_INDEX_COLUMNS,
        crate::sql_time::utc_local_iso,
    );
    columnstore::query(columnstore::QueryParts { before_configuration, before_ordinals, after_ordinals })
}
pub(crate) struct NativeIndex {
    pub snapshot: MssqlIndexSnapshot,
    raw_filter: Option<String>,
    display_last_read: Option<String>,
}
#[cfg(test)]
pub(crate) fn decode(row: &Rec, layout: &Layout) -> Result<NativeIndex> {
    decode_in(row, layout, crate::conn::standalone_owner().grammar())
}

pub(crate) fn decode_in(row: &Rec, layout: &Layout, grammar: &GrammarProfile) -> Result<NativeIndex> {
    let narrow = |field| integer(row, field)?.try_into().map_err(|_| invalid_data());
    let type_code = narrow("type")?;
    let parent_kind = match text(row, "parent_native_type")?.as_str() {
        "U" => MssqlIndexParentKind::Table,
        "V" => MssqlIndexParentKind::IndexedView,
        _ => return Err(invalid_data()),
    };
    let parent_memory_optimized = optional_boolean(row, "parent_memory_optimized")?;
    // The DMV excludes spatial and memory-optimized indexes. Their missing rows cannot establish zero use.
    // https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-db-index-usage-stats-transact-sql
    let usage = if !layout.with_dmvs {
        MssqlIndexUsage::NotCollected
    } else if parent_memory_optimized == Some(true) || type_code == 4 {
        MssqlIndexUsage::NotApplicable
    } else {
        MssqlIndexUsage::Observed(Box::new(MssqlIndexUsageCounters {
            row_present: optional_boolean(row, "usage_row_present")?.ok_or_else(invalid_data)?,
            user_seeks: optional_counter(row, "user_seeks")?,
            user_scans: optional_counter(row, "user_scans")?,
            user_lookups: optional_counter(row, "user_lookups")?,
            user_updates: optional_counter(row, "user_updates")?,
            last_user_seek_without_offset: optional_text(row, "last_user_seek")?,
            last_user_scan_without_offset: optional_text(row, "last_user_scan")?,
            last_user_lookup_without_offset: optional_text(row, "last_user_lookup")?,
            last_user_update_without_offset: optional_text(row, "last_user_update")?,
            reset: ResetMarker::Unknown,
        }))
    };
    let columns = columnstore::columns(&text(row, "index_columns")?)?;
    let mut snapshot = MssqlIndexSnapshot {
        parent_kind,
        parent_object: culprit_mssql_knowledge::catalog::object_identity(row, "object_id", "created_without_offset")?,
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
        filter: culprit_mssql_knowledge::catalog::expression::decode(
            row,
            boolean(row, "has_filter")?,
            "filter",
            layout.expression_limit,
            grammar,
        )?,
        reserved_bytes: optional_text(row, "reserved_bytes")?,
        usage,
    };
    snapshot.columnstore = columnstore::configuration(row, &snapshot, columns.columnstore)?;
    snapshot.configuration = Some(configuration::index(row, &snapshot)?);
    if !snapshot.is_valid() {
        return Err(invalid_data());
    }
    Ok(NativeIndex {
        snapshot,
        raw_filter: optional_text(row, "filter_value")?,
        display_last_read: optional_text(row, "display_last_read")?,
    })
}
pub(crate) struct IndexRead {
    pub table_indexes: Vec<ProjectedIndex>,
    pub indexed_views: Vec<MssqlIndexSnapshot>,
    pub retained_index_rows: usize,
    pub parent_prefix_complete: bool,
    pub with_usage: bool,
}
pub(crate) async fn application<R: NativeRead>(reader: &mut R, with_dmvs: bool) -> Result<IndexRead> {
    let mut layout = Layout { with_dmvs, expression_limit: MAX_CATALOG_EXPRESSION_BYTES };
    let read = |layout: &Layout| (select_sql(layout), vec![Parameter::Integer((APPLICATION_INDEXES + 1) as i64)]);
    let (sql, parameters) = read(&layout);
    let rows = match reader.query(&sql, parameters, APPLICATION_INDEXES + 1).await {
        Ok(rows) => rows,
        Err(ReadError::Source(error)) if with_dmvs && error.code == ErrorCode::PermissionDenied => {
            layout.with_dmvs = false;
            let (sql, parameters) = read(&layout);
            reader.query(&sql, parameters, APPLICATION_INDEXES + 1).await.map_err(ReadError::into_error)?
        }
        Err(error) => return Err(error.into_error()),
    };
    if rows.len() > APPLICATION_INDEXES + 1 {
        return Err(CollectionStop::RowLimit.error());
    }
    let parent_prefix_complete = rows.len() <= APPLICATION_INDEXES;
    // Even the unretained lookahead must satisfy the original kind, identity, value and scope contract.
    let mut native =
        rows.iter().map(|row| decode_in(row, &layout, reader.engine().grammar())).collect::<Result<Vec<_>>>()?;
    if !mssql_index_rows_are_consistent(native.iter().map(|index| &index.snapshot)) {
        return Err(CollectionStop::SourceChanged.error());
    }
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
        parent_prefix_complete,
        with_usage: layout.with_dmvs,
    })
}

impl NativeIndex {
    fn project(self) -> Result<ProjectedIndex> {
        if self.snapshot.parent_kind != MssqlIndexParentKind::Table {
            return Err(invalid_data());
        }
        if let Some(filter) = &self.snapshot.filter {
            culprit_mssql_knowledge::catalog::expression::require_available(filter)?;
        }
        self.snapshot
            .into_index_stat(MssqlIndexPresentation {
                filter: self.raw_filter,
                filter_facts: None,
                last_read: self.display_last_read,
            })
            .ok_or_else(invalid_data)
    }
}

#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;
#[cfg(test)]
pub(crate) mod tests;

#[cfg(any(test, feature = "native-test-support"))]
mod native_tests;
#[cfg(feature = "native-test-support")]
pub use native_tests::{RowgroupFixture, with_rowgroup_fixture};
