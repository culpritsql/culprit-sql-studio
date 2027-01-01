use crate::catalog::{
    index_operations::MssqlIndexCounter,
    set_aside,
    sql::{BY_NUMBER, CatalogWindow},
};
use crate::rights::HAS_DEFINITION;
use crate::row::{NativeRow, integer, invalid_data, optional_boolean};
use crate::session::{ReadError, SqlServerSession};
use MssqlIndexCounter::*;
use culprit_model::Result;
use std::collections::BTreeSet;
const RELATION: &str = "sys.dm_db_index_operational_stats";
pub const COUNTERS: &[(MssqlIndexCounter, &str)] = &[
    (LeafGhosts, "leaf_ghost_count"),
    (NonleafInserts, "nonleaf_insert_count"),
    (NonleafDeletes, "nonleaf_delete_count"),
    (NonleafUpdates, "nonleaf_update_count"),
    (LeafPageMerges, "leaf_page_merge_count"),
    (NonleafPageMerges, "nonleaf_page_merge_count"),
    (LobFetchPages, "lob_fetch_in_pages"),
    (LobFetchBytes, "lob_fetch_in_bytes"),
    (LobOrphansCreated, "lob_orphan_create_count"),
    (LobOrphansInserted, "lob_orphan_insert_count"),
    (RowOverflowFetchPages, "row_overflow_fetch_in_pages"),
    (RowOverflowFetchBytes, "row_overflow_fetch_in_bytes"),
    (ValuesPushedOffRow, "column_value_push_off_row_count"),
    (ValuesPulledInRow, "column_value_pull_in_row_count"),
    (RowLocks, "row_lock_count"),
    (PageLocks, "page_lock_count"),
    (PageCompressionAttempts, "page_compression_attempt_count"),
    (PageCompressions, "page_compression_success_count"),
    (VersionsGeneratedInRow, "version_generated_inrow"),
    (VersionsGeneratedOffRow, "version_generated_offrow"),
    (GhostVersionsInRow, "ghost_version_inrow"),
    (GhostVersionsOffRow, "ghost_version_offrow"),
    (InsertOverGhostVersionsInRow, "insert_over_ghost_version_inrow"),
    (InsertOverGhostVersionsOffRow, "insert_over_ghost_version_offrow"),
    (CompactionAttempts, "compaction_attempt_count"),
    (CompactionsCompleted, "compaction_complete_count"),
    (CompactionsSkipped, "compaction_skip_count"),
    (CompactionsIneligible, "compaction_ineligible_count"),
    (CompactionFailures, "compaction_failure_count"),
    (CompactionRowsMoved, "compaction_row_move_count"),
    (CompactionPagesDeallocated, "compaction_page_deallocation_count"),
    (LeafInserts, "leaf_insert_count"),
    (LeafUpdates, "leaf_update_count"),
    (LeafDeletes, "leaf_delete_count"),
    (LeafAllocations, "leaf_allocation_count"),
    (NonleafAllocations, "nonleaf_allocation_count"),
    (RangeScans, "range_scan_count"),
    (SingletonLookups, "singleton_lookup_count"),
    (ForwardedFetches, "forwarded_fetch_count"),
    (RowLockWaits, "row_lock_wait_count"),
    (RowLockWaitMs, "row_lock_wait_in_ms"),
    (PageLockWaits, "page_lock_wait_count"),
    (PageLockWaitMs, "page_lock_wait_in_ms"),
    (PageLatchWaits, "page_latch_wait_count"),
    (PageLatchWaitMs, "page_latch_wait_in_ms"),
    (PageIoLatchWaits, "page_io_latch_wait_count"),
    (PageIoLatchWaitMs, "page_io_latch_wait_in_ms"),
    (TreePageLatchWaits, "tree_page_latch_wait_count"),
    (TreePageLatchWaitMs, "tree_page_latch_wait_in_ms"),
    (TreePageIoLatchWaits, "tree_page_io_latch_wait_count"),
    (TreePageIoLatchWaitMs, "tree_page_io_latch_wait_in_ms"),
    (LockEscalations, "index_lock_promotion_count"),
    (LockEscalationAttempts, "index_lock_promotion_attempt_count"),
];
#[derive(Clone)]
pub struct Layout {
    columns: BTreeSet<String>,
    sequential_option: bool,
}
impl Layout {
    pub async fn read<R: SqlServerSession>(reader: &mut R) -> Result<Self> {
        let sql = Self::inventory_sql();
        let rows = reader.query(&sql, vec![], 2).await.map_err(ReadError::into_error)?;
        let [row] = rows.as_slice() else { return Err(invalid_data()) };
        Self::decode(row)
    }
    pub(crate) fn inventory_sql() -> String {
        let presence = Self::column_names()
            .map(|column| format!("COALESCE(MAX(CASE WHEN c.object_id=@operational_id AND c.name=N'{column}' THEN 1 ELSE 0 END),0) AS {column}"))
            .collect::<Vec<_>>()
            .join(",");
        // The questions about a full tempdb ask this too, and SQL Server would sort a list of two objects there.
        let columns_of = "SELECT object_id,name FROM sys.system_columns WHERE object_id=";
        format!(
            "DECLARE @operational_id int=OBJECT_ID(N'{RELATION}'), @indexes_id int=OBJECT_ID(N'sys.indexes');
 SELECT /* culprit */ {HAS_DEFINITION} AS metadata_visibility,
 COALESCE(MAX(CASE WHEN c.object_id=@indexes_id AND c.name=N'optimize_for_sequential_key' THEN 1 ELSE 0 END),0) AS sequential_option,{presence}
 FROM ({columns_of}@operational_id UNION ALL {columns_of}@indexes_id) c OPTION(MAXDOP 1)"
        )
    }

    /// With the option for sequential keys and without it, as on a server before 2019.
    pub(crate) fn declared_layouts() -> [Self; 2] {
        let columns: BTreeSet<_> = Self::column_names().map(str::to_owned).collect();
        [true, false].map(|sequential_option| Self { columns: columns.clone(), sequential_option })
    }

    fn column_names() -> impl Iterator<Item = &'static str> {
        COUNTERS.iter().map(|(_, column)| *column).chain([
            "database_id",
            "object_id",
            "index_id",
            "partition_number",
            "hobt_id",
        ])
    }
    fn decode(row: &NativeRow) -> Result<Self> {
        let mut columns = BTreeSet::new();
        for column in Self::column_names() {
            match integer(row, column)? {
                1 => {
                    columns.insert(column.into());
                }
                0 => {}
                _ => return Err(invalid_data()),
            }
        }
        if !["database_id", "object_id", "index_id", "partition_number"]
            .into_iter()
            .all(|column| columns.contains(column))
        {
            if optional_boolean(row, "metadata_visibility")? != Some(true) {
                return Err(culprit_model::Error::new(
                    culprit_model::ErrorCode::PermissionDenied,
                    culprit_model::t!("provider.mssql.index_operations.metadata_unavailable"),
                )
                .with_hint("GRANT VIEW DEFINITION TO [<user>];"));
            }
            return Err(invalid_data());
        }
        Ok(Self { columns, sequential_option: optional_boolean(row, "sequential_option")?.ok_or_else(invalid_data)? })
    }
    pub fn for_application(mut self) -> Self {
        self.columns.retain(|column| {
            matches!(
                column.as_str(),
                "database_id"
                    | "object_id"
                    | "index_id"
                    | "partition_number"
                    | "hobt_id"
                    | "forwarded_fetch_count"
                    | "leaf_insert_count"
                    | "row_lock_wait_count"
                    | "row_lock_wait_in_ms"
                    | "page_lock_wait_count"
                    | "page_lock_wait_in_ms"
                    | "page_latch_wait_count"
                    | "page_latch_wait_in_ms"
                    | "index_lock_promotion_count"
                    | "index_lock_promotion_attempt_count"
            )
        });
        self
    }
    pub fn counters(&self) -> impl Iterator<Item = (MssqlIndexCounter, &'static str)> + '_ {
        COUNTERS.iter().copied().filter(|(_, column)| self.columns.contains(*column))
    }
}
/// The server gives a row as soon as it has found its names, so it stops at the limit and sets nothing aside.
pub fn select_sql(layout: &Layout) -> String {
    let joins = catalog_joins()
        .replace("sys.default_constraints d ON ", "sys.default_constraints d ON c.default_object_id<>0 AND ");
    format!(
        "SELECT TOP(@P1) {} FROM sys.dm_db_index_operational_stats(DB_ID(),NULL,NULL,NULL) s {joins} WHERE s.database_id=DB_ID() OPTION(MAXDOP 1,LOOP JOIN,NO_PERFORMANCE_SPOOL,FORCE ORDER)",
        projection(layout),
    )
}
/// The counters of these tables and views, in the order of their numbers. The function has no order and no key, so they are
/// set aside first. While an index is built, a partition can be there twice.
pub(crate) fn window_sql(layout: &Layout, window: CatalogWindow) -> String {
    let optional = ["hobt_id"].into_iter().filter(|column| layout.columns.contains(*column));
    let counted: Vec<_> = optional.chain(layout.counters().map(|(_, column)| column)).collect();
    let declared: String = counted.iter().map(|column| format!(",{column} bigint NULL")).collect();
    let given: String = counted.iter().map(|column| format!(",s.{column}")).collect();
    // Only those that the list names.
    let joins =
        catalog_joins().replacen("LEFT JOIN sys.objects o ON ", "JOIN sys.objects o ON o.is_ms_shipped=0 AND ", 1);
    format!(
        "{}DECLARE @counted TABLE(database_id int NOT NULL,object_id int NOT NULL,index_id int NOT NULL,partition_number int NOT NULL,
 place int IDENTITY NOT NULL{declared},PRIMARY KEY(object_id,index_id,partition_number,place));
INSERT @counted SELECT TOP (@every) s.database_id,s.object_id,s.index_id,s.partition_number{given}
 FROM sys.dm_db_index_operational_stats(DB_ID(),NULL,NULL,NULL) s WHERE s.database_id=DB_ID(){} {};
SELECT TOP(@P1) {} FROM @counted s {joins} WHERE o.type IN({}) ORDER BY s.object_id,s.index_id,s.partition_number {}",
        set_aside::EVERY,
        window.objects("AND", "s.object_id"),
        set_aside::SMALL_INSERT,
        projection(layout),
        super::OBJECTS.types,
        BY_NUMBER,
    )
}
pub(super) fn projection(layout: &Layout) -> String {
    let fields = layout.counters().map(|(_, column)| format!("s.{column}")).collect::<Vec<_>>();
    let hobt = if layout.columns.contains("hobt_id") { "s.hobt_id" } else { "CAST(NULL AS bigint)" };
    let sequential =
        if layout.sequential_option { "CONVERT(int,i.optimize_for_sequential_key)" } else { "CAST(NULL AS int)" };
    let counters = if fields.is_empty() { String::new() } else { format!(",{}", fields.join(",")) };
    format!(
        r#"s.database_id,s.object_id,s.index_id,s.partition_number,{hobt} AS hobt_id,
 sch.name AS schema_name,o.name AS object_name,i.name AS index_name,RTRIM(o.type) AS object_type,
 CONVERT(int,o.is_ms_shipped) AS engine_internal,CONVERT(int,c.is_identity) AS leading_identity,
 CASE WHEN DATALENGTH(d.definition)<=8192 THEN d.definition ELSE NULL END AS leading_default,
 {sequential} AS optimize_sequential{counters}"#
    )
}
pub(super) fn catalog_joins() -> &'static str {
    r#"LEFT JOIN sys.objects o ON o.object_id=s.object_id
 LEFT JOIN sys.schemas sch ON sch.schema_id=o.schema_id
 LEFT JOIN sys.indexes i ON i.object_id=s.object_id AND i.index_id=s.index_id
 LEFT JOIN sys.index_columns ic ON ic.object_id=s.object_id AND ic.index_id=s.index_id AND ic.key_ordinal=1
 LEFT JOIN sys.columns c ON c.object_id=ic.object_id AND c.column_id=ic.column_id
 LEFT JOIN sys.default_constraints d ON d.object_id=c.default_object_id"#
}
