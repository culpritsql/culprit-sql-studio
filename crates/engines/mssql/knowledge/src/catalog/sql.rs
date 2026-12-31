//! Shared SQL for scan and retained catalog readers.

use crate::rights::HAS_DEFINITION;
use crate::{row::invalid_data, sql_time::utc_local_iso};
use culprit_model::Result;
use culprit_protocol::list_parts::NEW_PART;

/// Which objects a statement is about, by their numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogWindow {
    /// All of them. Whoever asks says how many rows it takes.
    All,
    /// The two objects in `@P2` and `@P3`, and all between them.
    Between,
    /// The objects in the parameters from `@P2` on. If there are fewer, the last one is there several times, so that the
    /// statement is the same for any number of them.
    These,
}

impl CatalogWindow {
    /// Both kinds of a statement that a list in parts sends.
    pub(crate) const PARTS: [Self; 2] = [Self::Between, Self::These];

    fn numbers(self) -> impl Iterator<Item = String> {
        let numbers = match self {
            Self::All => 0,
            Self::Between => 2,
            Self::These => NEW_PART,
        };
        (0..numbers).map(|at| format!("@P{}", at + 2))
    }

    /// The parameters and the arguments that a nested statement needs for [`Self::objects`].
    pub(crate) fn range(self) -> (String, String) {
        (
            self.numbers().map(|number| format!(",{number} int")).collect(),
            self.numbers().map(|number| format!(",{number}={number}")).collect(),
        )
    }

    /// Without its own limit, a view about all objects of the database is read for each part. A number that has to be
    /// converted to the type of the parameter isn't looked up in an index.
    pub(crate) fn objects(self, keyword: &str, object: &str) -> String {
        let numbers = self.numbers().map(|number| format!("CONVERT(int,{number})")).collect::<Vec<_>>();
        match self {
            Self::All => String::new(),
            Self::Between => format!(" {keyword} {object} BETWEEN {}", numbers.join(" AND ")),
            Self::These => format!(" {keyword} {object} IN({})", numbers.join(",")),
        }
    }
}

/// Which objects of these types there are, behind the one in `@P2`. `sys.objects` answers in two thirds of the time that
/// `sys.tables` needs. Every row of a catalog says which database it's from, these too.
pub(crate) fn object_numbers(types: &str) -> String {
    format!(
        "SELECT TOP (@P1) DB_ID() AS database_id,o.object_id FROM sys.objects o
WHERE o.is_ms_shipped=0 AND o.type IN({types}) AND o.object_id>CONVERT(int,@P2)
ORDER BY o.object_id OPTION(MAXDOP 1)"
    )
}

const INDEX_SCOPE: &str = "o.is_ms_shipped=0 AND o.type IN('U','V') AND i.type>0 AND i.is_hypothetical=0";

pub fn foreign_keys() -> String {
    foreign_key_window(CatalogWindow::All)
}

pub(crate) fn foreign_key_window(window: CatalogWindow) -> String {
    let predicate = window.objects("AND", "fk.parent_object_id");
    format!(
        r#"
SELECT TOP (@P1) DB_ID() AS database_id,fk.object_id,fk.name,ks.name AS constraint_schema,
 CONVERT(varchar(40),fk.create_date,126) AS created_without_offset,
 CONVERT(varchar(40),fk.modify_date,126) AS modified_without_offset,
 t.object_id AS parent_id,s.name AS parent_schema,t.name AS parent_table,
 CONVERT(varchar(40),t.create_date,126) AS parent_created_without_offset,
 rt.object_id AS referenced_id,rs.name AS referenced_schema,rt.name AS referenced_table,
 CONVERT(varchar(40),rt.create_date,126) AS referenced_created_without_offset,
 fk.delete_referential_action AS delete_action,fk.update_referential_action AS update_action,
 fk.is_disabled,fk.is_not_trusted,fk.is_not_for_replication,fk.is_system_named,
 (SELECT fkc.constraint_column_id AS ordinal,c.column_id AS parent_column_id,c.name AS parent_column,
         rc.column_id AS referenced_column_id,rc.name AS referenced_column
  FROM sys.foreign_key_columns fkc
  JOIN sys.columns c ON c.object_id=fkc.parent_object_id AND c.column_id=fkc.parent_column_id
  JOIN sys.columns rc ON rc.object_id=fkc.referenced_object_id AND rc.column_id=fkc.referenced_column_id
  WHERE fkc.constraint_object_id=fk.object_id ORDER BY fkc.constraint_column_id FOR JSON PATH) AS column_pairs
{FOREIGN_KEY_RELATION}
JOIN sys.schemas ks ON ks.schema_id=fk.schema_id
JOIN sys.tables rt ON rt.object_id=fk.referenced_object_id
JOIN sys.schemas rs ON rs.schema_id=rt.schema_id
WHERE fk.is_ms_shipped=0 AND t.is_ms_shipped=0 {predicate}
ORDER BY fk.parent_object_id,fk.object_id OPTION(MAXDOP 1)
"#
    )
}
pub const CATALOG_CHANGED: &str = "culprit_statistics_catalog_changed";
// Limit the statistics themselves. A table may have no statistics or many of them.
/// A readable replica makes temporary statistics when it needs newer ones. SQL Server keeps them itself, a restart
/// removes them, and nobody can update them, so they aren't in the list.
/// https://learn.microsoft.com/sql/relational-databases/statistics/statistics#statistics-options
fn statistics_metadata(window: CatalogWindow) -> String {
    let predicate = window.objects("AND", "t.object_id") + &window.objects("AND", "st.object_id");
    format!(
        r#"
SELECT TOP (@P1) t.object_id,t.create_date,t.name AS table_name,s.name AS schema_name,t.is_memory_optimized,
 st.stats_id,st.name AS stats_name,st.auto_created,st.user_created,st.no_recompute
FROM sys.tables t JOIN sys.schemas s ON s.schema_id=t.schema_id
JOIN sys.stats st ON st.object_id=t.object_id
WHERE t.is_ms_shipped=0 AND st.is_temporary=0 {predicate} ORDER BY t.object_id,st.stats_id"#
    )
}

pub(crate) fn statistics(display_updated: &str, window: CatalogWindow) -> String {
    let metadata = statistics_metadata(window);
    format!(
        r#"
SELECT object_id,create_date,table_name,schema_name,is_memory_optimized,
 stats_id,stats_name,auto_created,user_created,no_recompute
INTO #culprit_stats FROM ({metadata}) visible OPTION(MAXDOP 1);

SELECT DB_ID() AS database_id,t.object_id,
 CONVERT(varchar(40),t.create_date,126) AS created_without_offset,
 t.schema_name,t.table_name,t.stats_id,t.stats_name,
 t.auto_created,t.user_created,t.no_recompute,t.is_memory_optimized,
 CASE WHEN sp.stats_id IS NULL THEN 0 ELSE 1 END AS properties_available,
 CONVERT(varchar(40),sp.last_updated,126) AS last_updated_without_offset,
 {display_updated} AS display_updated_at,
 sp.rows,sp.rows_sampled,sp.steps,sp.unfiltered_rows,sp.modification_counter
FROM #culprit_stats t
OUTER APPLY sys.dm_db_stats_properties(t.object_id,t.stats_id) sp
ORDER BY t.object_id,t.stats_id OPTION(MAXDOP 1);

IF EXISTS(SELECT 1 FROM #culprit_stats staged FULL JOIN ({metadata}) live
 ON live.object_id=staged.object_id AND live.stats_id=staged.stats_id
 WHERE live.object_id IS NULL OR staged.object_id IS NULL OR live.create_date<>staged.create_date
 OR CONVERT(varbinary(256),live.table_name)<>CONVERT(varbinary(256),staged.table_name)
 OR CONVERT(varbinary(256),live.schema_name)<>CONVERT(varbinary(256),staged.schema_name)
 OR CONVERT(varbinary(256),live.stats_name)<>CONVERT(varbinary(256),staged.stats_name)
 OR live.auto_created<>staged.auto_created OR live.user_created<>staged.user_created
 OR live.no_recompute<>staged.no_recompute OR live.is_memory_optimized<>staged.is_memory_optimized)
 THROW 51000,N'{CATALOG_CHANGED}',1;
DROP TABLE #culprit_stats;
"#
    )
}

pub fn triggers(selection: TriggerSelection) -> String {
    let predicate = match selection {
        TriggerSelection::ActiveTables => "AND tr.is_disabled=0 AND parent.type='U'".into(),
        TriggerSelection::AllDml(window) => window.objects("AND", "tr.parent_id"),
    };
    format!(
        r#"SELECT TOP (@P1) DB_ID() AS database_id,tr.object_id,tr.parent_id,
 CONVERT(varchar(40),tr.create_date,126) AS created_without_offset,
 CONVERT(varchar(40),tr.modify_date,126) AS modified_without_offset,
 CONVERT(varchar(40),parent.create_date,126) AS parent_created_without_offset,
 ts.name AS schema_name,tr.name,ps.name AS parent_schema,parent.name AS parent_name,
 RTRIM(parent.type) AS parent_type,RTRIM(tr.type) AS native_type,
 tr.is_disabled,tr.is_instead_of_trigger,tr.is_not_for_replication,
 CAST(OBJECTPROPERTY(tr.object_id,'ExecIsInsertTrigger') AS int) AS insert_event,
 CAST(OBJECTPROPERTY(tr.object_id,'ExecIsDeleteTrigger') AS int) AS delete_event,
 CAST(OBJECTPROPERTY(tr.object_id,'ExecIsUpdateTrigger') AS int) AS update_event
FROM sys.triggers tr JOIN sys.objects o ON o.object_id=tr.object_id
JOIN sys.schemas ts ON ts.schema_id=o.schema_id
JOIN sys.objects parent ON parent.object_id=tr.parent_id
JOIN sys.schemas ps ON ps.schema_id=parent.schema_id
WHERE tr.is_ms_shipped=0 AND tr.parent_class=1 AND parent.type IN('U','V') {predicate}
ORDER BY tr.parent_id,tr.object_id OPTION(MAXDOP 1)"#
    )
}

pub fn objects(selection: ObjectSelection) -> String {
    let (estimates, predicate, order) = match selection {
        ObjectSelection::ChangedSince => (
            format!(",{} AS created,{} AS modified", utc_local_iso("o.create_date"), utc_local_iso("o.modify_date")),
            "AND DATEADD(minute,DATEDIFF(minute,GETDATE(),GETUTCDATE()),o.modify_date)>CAST(@P2 AS datetime2(0))"
                .into(),
            "o.modify_date DESC,o.object_id",
        ),
        ObjectSelection::All(window) => (String::new(), window.objects("AND", "o.object_id"), "o.object_id"),
    };
    format!(
        r#"SELECT TOP (@P1) DB_ID() AS database_id,o.object_id,
 s.name AS schema_name,o.name,RTRIM(o.type) AS native_type,
 CONVERT(varchar(40),o.create_date,126) AS created_without_offset,
 CONVERT(varchar(40),o.modify_date,126) AS modified_without_offset,
 o.parent_object_id,OBJECT_SCHEMA_NAME(o.parent_object_id) AS parent_schema,OBJECT_NAME(o.parent_object_id) AS parent_name
 {estimates}
FROM sys.objects o JOIN sys.schemas s ON s.schema_id=o.schema_id
WHERE o.is_ms_shipped=0 AND o.type IN({OBJECT_TYPES}) {predicate}
ORDER BY {order} OPTION(MAXDOP 1)"#
    )
}

pub fn columns(limit: usize) -> String {
    column_window(limit, CatalogWindow::All)
}

pub(crate) fn column_window(limit: usize, window: CatalogWindow) -> String {
    let predicate = window.objects("AND", "t.object_id") + &window.objects("AND", "c.object_id");
    let default = expression_projection("dc.definition", "default", limit);
    let computed = expression_projection("cc.definition", "computed", limit);
    format!(
        r#"
SELECT TOP (@P1) DB_ID() AS database_id,t.object_id,
 CONVERT(varchar(40),t.create_date,126) AS created_without_offset,
 CONVERT(varchar(40),t.modify_date,126) AS modified_without_offset,
 s.name AS schema_name,t.name AS table_name,c.name AS column_name,c.column_id,
 c.user_type_id,c.system_type_id,ts.name AS type_schema,ty.name AS type_name,
 c.max_length,c.precision,c.scale,c.is_nullable,c.is_identity,c.is_computed,c.collation_name,
 c.default_object_id,{default},{computed}
FROM sys.columns c JOIN sys.tables t ON t.object_id=c.object_id
JOIN sys.schemas s ON s.schema_id=t.schema_id
JOIN sys.types ty ON ty.user_type_id=c.user_type_id
JOIN sys.schemas ts ON ts.schema_id=ty.schema_id
LEFT JOIN sys.default_constraints dc ON dc.object_id=c.default_object_id
LEFT JOIN sys.computed_columns cc ON cc.object_id=c.object_id AND cc.column_id=c.column_id
WHERE t.is_ms_shipped=0 {predicate} ORDER BY t.object_id,c.column_id OPTION(MAXDOP 1)
"#
    )
}

pub fn partitions(selection: PartitionSelection, maximum_bytes: usize) -> String {
    let predicate = match selection {
        PartitionSelection::BaseStorage => "AND i.index_id IN(0,1)".into(),
        PartitionSelection::AllIndexes(window) => window.objects("AND", "t.object_id"),
    };
    let display = expression_projection("display.value", "boundary", maximum_bytes);
    format!(
        r#"SELECT TOP (@P1) DB_ID() AS database_id,t.object_id,s.name AS schema_name,t.name AS table_name,
 CONVERT(varchar(40),t.create_date,126) AS created_without_offset,
 i.index_id,i.name AS index_name,i.is_disabled AS index_disabled,i.is_hypothetical AS index_hypothetical,
 ps.data_space_id AS scheme_id,ps.name AS scheme_name,pf.function_id,pf.name AS function_name,
 CONVERT(varchar(40),pf.create_date,126) AS function_created_without_offset,
 CONVERT(varchar(40),pf.modify_date,126) AS function_modified_without_offset,
 pf.fanout,pf.boundary_value_on_right,pp.parameter_id,ts.name AS parameter_type_schema,ty.name AS parameter_type,
 pp.system_type_id,pp.user_type_id,pp.max_length,pp.precision,pp.scale,pp.collation_name,
 prv.boundary_id,CASE WHEN prv.boundary_id IS NULL THEN NULL WHEN prv.value IS NULL THEN CAST(1 AS bit) ELSE CAST(0 AS bit) END AS value_is_null,
 CONVERT(nvarchar(128),SQL_VARIANT_PROPERTY(prv.value,'BaseType')) AS native_value_type,
 {display}
FROM sys.tables t JOIN sys.schemas s ON s.schema_id=t.schema_id
JOIN sys.indexes i ON i.object_id=t.object_id
JOIN sys.partition_schemes ps ON ps.data_space_id=i.data_space_id
JOIN sys.partition_functions pf ON pf.function_id=ps.function_id
JOIN sys.partition_parameters pp ON pp.function_id=pf.function_id
JOIN sys.types ty ON ty.user_type_id=pp.user_type_id JOIN sys.schemas ts ON ts.schema_id=ty.schema_id
LEFT JOIN sys.partition_range_values prv ON prv.function_id=pf.function_id AND prv.parameter_id=pp.parameter_id
CROSS APPLY(SELECT CONVERT(varbinary(max),prv.value) AS value) native
CROSS APPLY(SELECT CASE WHEN prv.boundary_id IS NULL THEN NULL WHEN prv.value IS NULL THEN CAST(N'NULL' AS nvarchar(max))
 WHEN CONVERT(nvarchar(128),SQL_VARIANT_PROPERTY(prv.value,'BaseType')) IN(N'binary',N'varbinary') THEN CONVERT(nvarchar(max),native.value,1)
 ELSE CAST(N'N''' AS nvarchar(max))+REPLACE(CONVERT(nvarchar(max),prv.value,126),N'''',N'''''')+N'''' END AS value) display
WHERE t.is_ms_shipped=0 {predicate}
ORDER BY t.object_id,i.index_id,pp.parameter_id,prv.boundary_id OPTION(MAXDOP 1)"#
    )
}

pub fn check_constraints(limit: usize, window: CatalogWindow) -> String {
    let predicate = window.objects("AND", "cc.parent_object_id");
    let definition = expression_projection("cc.definition", "definition", limit);
    format!(
        r#"
SELECT TOP (@P1) DB_ID() AS database_id,cc.object_id,ks.name AS constraint_schema,cc.name,
 CONVERT(varchar(40),cc.create_date,126) AS created_without_offset,
 CONVERT(varchar(40),cc.modify_date,126) AS modified_without_offset,
 t.object_id AS parent_id,s.name AS parent_schema,t.name AS parent_table,
 CONVERT(varchar(40),t.create_date,126) AS parent_created_without_offset,
 cc.parent_column_id,cc.is_disabled,cc.is_not_trusted,cc.is_not_for_replication,
 cc.is_system_named,cc.uses_database_collation,{definition}
{CHECK_CONSTRAINT_RELATION} JOIN sys.schemas ks ON ks.schema_id=cc.schema_id
WHERE cc.is_ms_shipped=0 AND t.is_ms_shipped=0{predicate}
ORDER BY cc.parent_object_id,cc.object_id OPTION(MAXDOP 1)
"#
    )
}

pub const CHECK_CONSTRAINT_RELATION: &str = "FROM sys.check_constraints cc JOIN sys.tables t ON t.object_id=cc.parent_object_id JOIN sys.schemas s ON s.schema_id=t.schema_id";
pub fn check_constraint_relation_issues() -> String {
    format!(
        "SELECT s.name AS schema_name,t.name AS table_name,cc.name,1 AS kind,CAST(cc.is_disabled AS int) AS disabled {CHECK_CONSTRAINT_RELATION} WHERE (cc.is_not_trusted=1 OR cc.is_disabled=1) AND cc.is_not_for_replication=0 AND cc.is_ms_shipped=0 AND t.is_ms_shipped=0"
    )
}

pub const FOREIGN_KEY_RELATION: &str = "FROM sys.foreign_keys fk JOIN sys.tables t ON t.object_id=fk.parent_object_id JOIN sys.schemas s ON s.schema_id=t.schema_id";
pub fn foreign_key_relation_issues() -> String {
    format!(
        "SELECT s.name AS schema_name,t.name AS table_name,fk.name,0 AS kind,CAST(fk.is_disabled AS int) AS disabled {FOREIGN_KEY_RELATION} WHERE (fk.is_not_trusted=1 OR fk.is_disabled=1) AND fk.is_not_for_replication=0 AND fk.is_ms_shipped=0"
    )
}

#[derive(Clone, Copy)]
pub enum TriggerSelection {
    ActiveTables,
    AllDml(CatalogWindow),
}

/// The types that the catalog of objects has.
pub(crate) const OBJECT_TYPES: &str = "'U','V','P','FN','IF','TF','TR'";
#[derive(Clone, Copy)]
pub enum ObjectSelection {
    /// Those that changed after the time in `@P2`.
    ChangedSince,
    All(CatalogWindow),
}

#[derive(Clone, Copy)]
pub enum PartitionSelection {
    BaseStorage,
    AllIndexes(CatalogWindow),
}

pub fn expression_projection(expression: &str, prefix: &str, limit: usize) -> String {
    format!(
        "DATALENGTH({expression}) AS {prefix}_bytes, CASE WHEN DATALENGTH({expression})<={limit} THEN {expression} END AS {prefix}_value"
    )
}

// Partition row counts and allocation pages are native statistics, never reads of application contents.
pub const PAGE_BYTES: u64 = 8192;
pub fn partition_storage(with_statistics: bool) -> &'static str {
    if with_statistics { PARTITION_STATISTICS } else { CATALOG_PARTITIONS }
}

const PARTITION_STATISTICS: &str = r#"
SELECT object_id,index_id,partition_id,CONVERT(decimal(38,0),row_count) AS row_count,
 CONVERT(decimal(38,0),reserved_page_count) AS reserved_pages,
 CONVERT(decimal(38,0),in_row_reserved_page_count) AS in_row_pages,
 CONVERT(decimal(38,0),lob_reserved_page_count) AS lob_pages,
 CONVERT(decimal(38,0),row_overflow_reserved_page_count) AS overflow_pages
FROM sys.dm_db_partition_stats"#;
// Allocation type 1/3 belongs to a rowstore HoBT; type 2 belongs to the partition.
// Columnstore delta-store HoBTs need different accounting, so the catalog-only projection leaves their sizes unknown.
// https://learn.microsoft.com/en-us/sql/relational-databases/system-catalog-views/sys-allocation-units-transact-sql
const CATALOG_PARTITIONS: &str = r#"
SELECT p.object_id,p.index_id,p.partition_id,CONVERT(decimal(38,0),p.rows) AS row_count,
 SUM(CONVERT(decimal(38,0),COALESCE(au.total_pages,0))) AS reserved_pages,
 SUM(CASE WHEN au.type=1 THEN CONVERT(decimal(38,0),au.total_pages) ELSE 0 END) AS in_row_pages,
 SUM(CASE WHEN au.type=2 THEN CONVERT(decimal(38,0),au.total_pages) ELSE 0 END) AS lob_pages,
 SUM(CASE WHEN au.type=3 THEN CONVERT(decimal(38,0),au.total_pages) ELSE 0 END) AS overflow_pages
FROM sys.partitions p
LEFT JOIN sys.allocation_units au
 ON (au.type IN (1,3) AND au.container_id=p.hobt_id)
 OR (au.type=2 AND au.container_id=p.partition_id)
GROUP BY p.object_id,p.index_id,p.partition_id,p.rows"#;

pub(crate) fn tables(
    window: CatalogWindow,
    with_partition_statistics: bool,
    full_text_columns: &str,
    full_text_join: &str,
) -> (String, String) {
    let (summed, listed) = (window.objects("WHERE", "object_id"), window.objects("AND", "t.object_id"));
    let relation = partition_storage(with_partition_statistics);
    let page_bytes = PAGE_BYTES;
    let measurable = if with_partition_statistics {
        "t.is_memory_optimized=0"
    } else {
        "t.is_memory_optimized=0 AND NOT EXISTS(SELECT 1 FROM sys.indexes ci WHERE ci.object_id=t.object_id AND ci.type IN (5,6))"
    };
    (
        format!(
            r#"
WITH partitions AS ({relation}), totals AS (
 SELECT object_id,
  SUM(CASE WHEN index_id IN (0,1) THEN row_count ELSE 0 END) AS row_count,
  SUM(reserved_pages)*{page_bytes} AS reserved_bytes,
  SUM(CASE WHEN index_id IN (0,1) THEN reserved_pages ELSE 0 END)*{page_bytes} AS data_bytes,
  SUM(CASE WHEN index_id>1 THEN reserved_pages ELSE 0 END)*{page_bytes} AS index_bytes,
  SUM(CASE WHEN index_id IN (0,1) THEN in_row_pages ELSE 0 END)*{page_bytes} AS in_row_bytes,
  SUM(CASE WHEN index_id IN (0,1) THEN lob_pages ELSE 0 END)*{page_bytes} AS lob_bytes,
  SUM(CASE WHEN index_id IN (0,1) THEN overflow_pages ELSE 0 END)*{page_bytes} AS overflow_bytes
 FROM partitions{summed} GROUP BY object_id
)
SELECT TOP (@P1) DB_ID() AS database_id,t.object_id,s.name AS schema_name,t.name AS table_name,
 CONVERT(varchar(40),t.create_date,126) AS created_without_offset,
 CONVERT(varchar(40),t.modify_date,126) AS modified_without_offset,
 t.is_memory_optimized,t.durability,t.durability_desc,t.is_tracked_by_cdc,
 CASE WHEN t.is_memory_optimized=0 THEN CONVERT(varchar(40),p.row_count) END AS row_count,
 CASE WHEN {measurable} THEN CONVERT(varchar(40),p.reserved_bytes) END AS reserved_bytes,
 CASE WHEN {measurable} THEN CONVERT(varchar(40),p.data_bytes) END AS data_bytes,
 CASE WHEN {measurable} THEN CONVERT(varchar(40),p.index_bytes) END AS index_bytes,
 CASE WHEN {measurable} THEN CONVERT(varchar(40),p.in_row_bytes) END AS in_row_bytes,
 CASE WHEN {measurable} THEN CONVERT(varchar(40),p.lob_bytes) END AS lob_bytes,
 CASE WHEN {measurable} THEN CONVERT(varchar(40),p.overflow_bytes) END AS overflow_bytes,
 CASE WHEN {measurable} THEN 1 ELSE 0 END AS sizes_available,
"#
        ),
        format!(
            r#",
 {full_text_columns},
 CAST(OBJECTPROPERTY(t.object_id,'TableHasPrimaryKey') AS int) AS has_primary_key,
 CASE WHEN {HAS_DEFINITION}=1
  THEN CASE WHEN EXISTS(SELECT 1 FROM sys.indexes i WHERE i.object_id=t.object_id AND i.index_id=0) THEN 1 ELSE 0 END END AS is_heap
FROM sys.tables t JOIN sys.schemas s ON s.schema_id=t.schema_id
LEFT MERGE JOIN totals p ON p.object_id=t.object_id
{full_text_join}
WHERE t.is_ms_shipped=0{listed}
ORDER BY t.object_id OPTION(MAXDOP 1)
"#
        ),
    )
}

/// What the server says about an index beside its definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexState {
    /// How often it was used since the server started, and its size.
    Use,
    /// Its size, for a login with rights on its database only. The use of an index wants a right on the whole server.
    Size,
    /// The size in the catalog, which a login without any of these rights sees too. A columnstore index has none there.
    CatalogSize,
}

impl IndexState {
    /// What to ask for after the server refused this.
    pub(crate) fn after_a_refusal(self) -> Option<Self> {
        match self {
            Self::Use => Some(Self::Size),
            Self::Size => Some(Self::CatalogSize),
            Self::CatalogSize => None,
        }
    }
}

/// Whether the server shows this login how often an index was used. It refuses the whole statement otherwise.
pub(crate) const INDEX_USE: &str = "SELECT TOP (1) /* culprit */ 1 AS is_shown FROM sys.dm_db_index_usage_stats WHERE database_id=DB_ID() OPTION(MAXDOP 1)";

pub(crate) fn indexes(
    window: CatalogWindow,
    state: IndexState,
    expression_limit: usize,
    maximum_columns: usize,
    display_utc: impl Fn(&str) -> String,
) -> (String, String, String) {
    let predicate = window.objects("AND", "i.object_id");
    let summed = window.objects("WHERE", "object_id");
    // The server often takes a part for a few indexes, and then it would read all its tables again for each of them.
    let (parents, native_tables) =
        (window.objects("AND", "o.object_id"), window.objects("AND", "native_table.object_id"));
    let relation = partition_storage(state != IndexState::CatalogSize);
    let page_bytes = PAGE_BYTES;
    let measurable = if state != IndexState::CatalogSize {
        "(o.type='V' OR native_table.is_memory_optimized=0)"
    } else {
        "(o.type='V' OR native_table.is_memory_optimized=0) AND i.type NOT IN (5,6)"
    };
    let filter = expression_projection("i.filter_definition", "filter", expression_limit);
    let usage_fields = if state == IndexState::Use {
        let display = display_utc(
            "(SELECT MAX(v) FROM (VALUES (us.last_user_seek),(us.last_user_scan),(us.last_user_lookup)) AS x(v))",
        );
        // SQL Server removes the row when the instance starts and when the database shuts down or is detached, so it
        // has counted since the oldest time in it at least. The instance's own start is earlier and needs more rights.
        let counted = display_utc(
            "(SELECT MIN(v) FROM (VALUES (us.last_user_seek),(us.last_user_scan),(us.last_user_lookup),(us.last_user_update),(us.last_system_seek),(us.last_system_scan),(us.last_system_lookup),(us.last_system_update)) AS x(v))",
        );
        format!(
            "CASE WHEN us.object_id IS NULL THEN 0 ELSE 1 END AS usage_row_present,us.user_seeks,us.user_scans,us.user_lookups,us.user_updates,CONVERT(varchar(40),us.last_user_seek,126) AS last_user_seek,CONVERT(varchar(40),us.last_user_scan,126) AS last_user_scan,CONVERT(varchar(40),us.last_user_lookup,126) AS last_user_lookup,CONVERT(varchar(40),us.last_user_update,126) AS last_user_update,{display} AS display_last_read,{counted} AS counted_since"
        )
    } else {
        "CAST(NULL AS int) AS usage_row_present,CAST(NULL AS bigint) AS user_seeks,CAST(NULL AS bigint) AS user_scans,CAST(NULL AS bigint) AS user_lookups,CAST(NULL AS bigint) AS user_updates,CAST(NULL AS varchar(40)) AS last_user_seek,CAST(NULL AS varchar(40)) AS last_user_scan,CAST(NULL AS varchar(40)) AS last_user_lookup,CAST(NULL AS varchar(40)) AS last_user_update,CAST(NULL AS varchar(40)) AS display_last_read,CAST(NULL AS varchar(40)) AS counted_since".into()
    };
    let usage_join = if state == IndexState::Use {
        "LEFT MERGE JOIN sys.dm_db_index_usage_stats us ON us.database_id=DB_ID() AND us.object_id=i.object_id AND us.index_id=i.index_id".to_owned()
            + &window.objects("AND", "us.object_id")
    } else {
        String::new()
    };
    (
        format!(
            r#"
WITH native_partitions AS ({relation}), totals AS (
 SELECT object_id,index_id,SUM(reserved_pages)*{page_bytes} AS reserved_bytes
 FROM native_partitions{summed} GROUP BY object_id,index_id
)
SELECT TOP (@P1) DB_ID() AS database_id,o.object_id,
 CONVERT(varchar(40),o.create_date,126) AS created_without_offset,
 CONVERT(varchar(40),o.modify_date,126) AS modified_without_offset,
 s.name AS schema_name,o.name AS parent_name,i.name AS index_name,i.index_id,i.type,i.type_desc,
 RTRIM(o.type) AS parent_native_type,native_table.is_memory_optimized AS parent_memory_optimized,i.is_unique,i.is_primary_key,i.is_disabled,i.has_filter,{filter},"#
        ),
        format!(
            " ISNULL((SELECT TOP({}) ic.index_column_id,c.column_id,c.name,ic.key_ordinal,
         ic.is_descending_key AS descending,ic.is_included_column AS included,",
            maximum_columns + 1
        ),
        format!(
            r#"
  FROM sys.index_columns ic JOIN sys.columns c ON c.object_id=ic.object_id AND c.column_id=ic.column_id
  WHERE ic.object_id=i.object_id AND ic.index_id=i.index_id ORDER BY ic.index_column_id FOR JSON PATH,INCLUDE_NULL_VALUES),N'[]') AS index_columns,
 CASE WHEN {measurable} THEN CONVERT(varchar(40),p.reserved_bytes) END AS reserved_bytes,
 {usage_fields}
FROM sys.indexes i INNER MERGE JOIN sys.objects o ON o.object_id=i.object_id{parents}
LEFT MERGE JOIN sys.tables native_table ON native_table.object_id=i.object_id{native_tables}
JOIN sys.schemas s ON s.schema_id=o.schema_id {usage_join}
LEFT MERGE JOIN totals p ON p.object_id=i.object_id AND p.index_id=i.index_id
WHERE {INDEX_SCOPE} {predicate}
ORDER BY i.object_id,i.index_id OPTION(MAXDOP 1)
"#
        ),
    )
}

/// The suggestions of the connected database, and the groups through which the server counts them. A statement that starts
/// with this joins `@groups` and `@suggested` by their keys. The views have none, so with them the server hashes and waits for
/// query memory, or it reads a whole view again for each row: 480 suggestions once took 7.8 seconds of processor time.
macro_rules! database_missing_index_groups {
    () => {
        r#"DECLARE /* culprit */ @every bigint=9223372036854775807;
DECLARE @suggested TABLE(index_handle int NOT NULL PRIMARY KEY,object_id int NOT NULL,equality_columns nvarchar(4000) NULL,
 inequality_columns nvarchar(4000) NULL,included_columns nvarchar(4000) NULL);
DECLARE @groups TABLE(group_handle int NOT NULL,index_handle int NOT NULL,PRIMARY KEY(group_handle,index_handle));
INSERT @suggested SELECT TOP (@every) index_handle,object_id,equality_columns,inequality_columns,included_columns
 FROM sys.dm_db_missing_index_details WHERE database_id=DB_ID() OPTION(MAXDOP 1,OPTIMIZE FOR(@every=1));
INSERT @groups SELECT TOP (@every) mig.index_group_handle,mig.index_handle FROM sys.dm_db_missing_index_groups mig
 JOIN @suggested mid ON mid.index_handle=mig.index_handle OPTION(FORCE ORDER,LOOP JOIN,MAXDOP 1,OPTIMIZE FOR(@every=1));
"#
    };
}
pub(crate) use database_missing_index_groups;

/// SQL Server 2019 is the first one with this view. An older one answers with a row that names nothing.
pub const MISSING_INDEX_QUERIES_SQL: &str = concat!(
    database_missing_index_groups!(),
    "IF OBJECT_ID(N'sys.dm_db_missing_index_group_stats_query') IS NULL
 SELECT CAST(NULL AS int) AS group_handle,CAST(NULL AS varchar(20)) AS query_hash
ELSE SELECT TOP (@P1) q.group_handle, CONVERT(varchar(20), q.query_hash, 1) AS query_hash
FROM sys.dm_db_missing_index_group_stats_query q JOIN @groups mig ON mig.group_handle=q.group_handle
OPTION(FORCE ORDER,LOOP JOIN,MAXDOP 1)"
);

/// The DMV returns delimited identifiers. The shared lexer owns bracket escaping and quote boundaries.
pub fn bracket_list(value: Option<String>) -> Result<Vec<String>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let mut remaining = value.trim();
    let mut names = Vec::new();
    loop {
        if !remaining.starts_with('[') {
            return Err(invalid_data());
        }
        let end = culprit_model::dialect::lexical::quoted_end(remaining.as_bytes(), 0, b']', false)
            .map_err(|_| invalid_data())?;
        let name = culprit_model::dialect::lexical::unquote_identifier(&remaining[..end]);
        if name.is_empty() {
            return Err(invalid_data());
        }
        names.push(name);
        remaining = remaining[end..].trim_start();
        if remaining.is_empty() {
            return Ok(names);
        }
        remaining = remaining.strip_prefix(',').ok_or_else(invalid_data)?.trim_start();
    }
}

const SEQUENCES_SQL: &str = "SELECT CONCAT('sequence:',q.object_id) AS native_id,s.name + '.' + q.name AS name, CAST(NULL AS nvarchar(512)) AS table_name,
 CONVERT(nvarchar(40), q.current_value) AS current_value, CONVERT(nvarchar(40), q.increment) AS step,
 CONVERT(nvarchar(40), q.minimum_value) AS min_value, CONVERT(nvarchar(40), q.maximum_value) AS max_value,
 CAST(q.is_cycling AS int) AS cycles, 1 AS allocated
 FROM sys.sequences q JOIN sys.schemas s ON s.schema_id = q.schema_id
 WHERE q.current_value IS NOT NULL
 UNION ALL
 SELECT CONCAT('identity:',c.object_id,':',c.column_id),s.name + '.' + t.name + '.' + c.name, s.name + '.' + t.name,
 CONVERT(nvarchar(40), c.last_value), CONVERT(nvarchar(40), c.increment_value),
 CASE TYPE_NAME(c.system_type_id) WHEN 'tinyint' THEN '0' WHEN 'smallint' THEN '-32768' WHEN 'int' THEN '-2147483648' WHEN 'bigint' THEN '-9223372036854775808' WHEN 'numeric' THEN '-' + REPLICATE('9', c.precision) WHEN 'decimal' THEN '-' + REPLICATE('9', c.precision) END,
 CASE TYPE_NAME(c.system_type_id) WHEN 'tinyint' THEN '255' WHEN 'smallint' THEN '32767' WHEN 'int' THEN '2147483647' WHEN 'bigint' THEN '9223372036854775807' WHEN 'numeric' THEN REPLICATE('9', c.precision) WHEN 'decimal' THEN REPLICATE('9', c.precision) END,
 0, 1 FROM sys.identity_columns c JOIN sys.tables t ON t.object_id = c.object_id
 JOIN sys.schemas s ON s.schema_id = t.schema_id WHERE t.is_ms_shipped = 0 AND c.last_value IS NOT NULL";

/// All sequences and identity columns, or as many as one read may bring, and how many there are. Those with the smallest part
/// of their range left come first, as `SequenceCapacity::remaining` measures it. One that starts over by itself has no end.
///
/// A small table keeps them in that order, so the server neither sorts nor hashes: that would take query memory, for which
/// this read would have to wait while memory is short.
pub fn sequences_sql() -> String {
    let columns = "native_id,name,table_name,current_value,step,min_value,max_value,cycles,allocated";
    format!(
        "DECLARE /* culprit */ @every bigint=9223372036854775807;
DECLARE @sequences TABLE(part_left float NOT NULL,place int IDENTITY,native_id nvarchar(60) NOT NULL,name nvarchar(400) NOT NULL,
 table_name nvarchar(400) NULL,current_value nvarchar(40) NULL,step nvarchar(40) NULL,min_value nvarchar(40) NULL,max_value nvarchar(40) NULL,
 cycles int NOT NULL,allocated int NOT NULL,PRIMARY KEY(part_left,place));
INSERT @sequences(part_left,{columns})
SELECT TOP (@every) ISNULL(CASE WHEN cycles=1 THEN NULL WHEN LEFT(step,1)='-' THEN CONVERT(float,current_value)-CONVERT(float,min_value)
 ELSE CONVERT(float,max_value)-CONVERT(float,current_value) END/NULLIF(CONVERT(float,max_value)-CONVERT(float,min_value),0),2),{columns}
FROM ({SEQUENCES_SQL}) AS listed OPTION(LOOP JOIN,MAXDOP 1,OPTIMIZE FOR(@every=1));
DECLARE @all bigint=(SELECT COUNT_BIG(*) FROM @sequences);
SELECT TOP (@P1) {columns},@all AS {ALL_SEQUENCES} FROM @sequences ORDER BY part_left,place OPTION(MAXDOP 1)"
    )
}
pub const ALL_SEQUENCES: &str = "all_sequences";
