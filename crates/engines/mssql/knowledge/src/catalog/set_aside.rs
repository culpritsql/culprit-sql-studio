//! What a statement about many tables sets aside before its rows: which objects it is about, their sizes and their use.
//!
//! The views about sizes and use have no key. If a statement joins them to the catalog, the server sorts both sides, and for
//! the wide rows of the indexes of 500 tables SQL Server 2022 asked for 15 GB of query memory. While memory is short, such a
//! statement waits until its limit ends it. A small table with a key needs none: the server finds each row by its number, in
//! the order of the numbers, and with the same plan on every release.
use super::sql::CatalogWindow;

const PARTITION_STATISTICS: &str = "SELECT object_id,index_id,partition_id,row_count,reserved_page_count AS reserved_pages,
 in_row_reserved_page_count AS in_row_pages,lob_reserved_page_count AS lob_pages,row_overflow_reserved_page_count AS overflow_pages
 FROM sys.dm_db_partition_stats";
// Allocation type 1/3 belongs to a rowstore HoBT; type 2 belongs to the partition.
// Columnstore delta-store HoBTs need different accounting, so the catalog-only projection leaves their sizes unknown.
// https://learn.microsoft.com/en-us/sql/relational-databases/system-catalog-views/sys-allocation-units-transact-sql
const CATALOG_PARTITIONS: &str = "SELECT p.object_id,p.index_id,p.partition_id,p.rows AS row_count,
 SUM(COALESCE(au.total_pages,0)) AS reserved_pages,
 SUM(CASE WHEN au.type=1 THEN au.total_pages ELSE 0 END) AS in_row_pages,
 SUM(CASE WHEN au.type=2 THEN au.total_pages ELSE 0 END) AS lob_pages,
 SUM(CASE WHEN au.type=3 THEN au.total_pages ELSE 0 END) AS overflow_pages
 FROM sys.partitions p LEFT JOIN sys.allocation_units au
  ON (au.type IN (1,3) AND au.container_id=p.hobt_id) OR (au.type=2 AND au.container_id=p.partition_id)
 GROUP BY p.object_id,p.index_id,p.partition_id,p.rows";

/// For a statement that fills a small table with rows of a view: no query memory, so it doesn't wait for any.
pub(crate) const SMALL_INSERT: &str = "OPTION(MAXDOP 1,LOOP JOIN,OPTIMIZE FOR(@every=1))";

pub(crate) const EVERY: &str = "DECLARE @every bigint=9223372036854775807;\n";

/// The objects of these types, as `@listed`. Every later part of the batch is about them, so one that appears meanwhile has
/// no row yet instead of one without its sizes.
pub(crate) fn objects(types: &str, window: CatalogWindow) -> String {
    format!(
        "{EVERY}DECLARE @listed TABLE(object_id int NOT NULL PRIMARY KEY);
INSERT @listed SELECT TOP (@every) o.object_id FROM sys.objects o WHERE o.is_ms_shipped=0 AND o.type IN({types}){} {SMALL_INSERT};
",
        window.objects("AND", "o.object_id")
    )
}

/// The objects of these types with their names, as `@listed`. A statement about the indexes or the statistics of each table
/// reads the names again for every row if it joins them itself: with 10,000 tables on SQL Server 2022 that was 1.3 million
/// pages for the statistics of 200 tables, and 32,000 without it.
pub(crate) fn named_objects(types: &str, window: CatalogWindow) -> String {
    format!(
        "{EVERY}DECLARE @listed TABLE(object_id int NOT NULL PRIMARY KEY,create_date datetime NOT NULL,modify_date datetime NOT NULL,
 schema_name sysname NOT NULL,name sysname NOT NULL,type char(2) NOT NULL,is_memory_optimized bit NULL);
INSERT @listed SELECT TOP (@every) o.object_id,o.create_date,o.modify_date,s.name,o.name,o.type,t.is_memory_optimized
 FROM sys.objects o JOIN sys.schemas s ON s.schema_id=o.schema_id LEFT JOIN sys.tables t ON t.object_id=o.object_id
 WHERE o.is_ms_shipped=0 AND o.type IN({types}){} {SMALL_INSERT};
",
        window.objects("AND", "o.object_id")
    )
}

/// The size of each index, as `@size`. An index with thousands of partitions gets one row too, because a statement reads the
/// whole table for each index. The catalog shows the sizes to a login without the right to the statistics too.
pub(crate) fn sizes(window: CatalogWindow, with_statistics: bool) -> String {
    // The catalog adds up the parts of each partition, so it needs some memory.
    let (relation, options) =
        if with_statistics { (PARTITION_STATISTICS, SMALL_INSERT) } else { (CATALOG_PARTITIONS, "OPTION(MAXDOP 1)") };
    let counts = ["row_count", "reserved_pages", "in_row_pages", "lob_pages", "overflow_pages"];
    let sums = counts.map(|count| format!("SUM(p.{count})")).join(",");
    format!(
        "DECLARE @size TABLE(object_id int NOT NULL,index_id int NOT NULL,row_count bigint NULL,
 reserved_pages bigint NULL,in_row_pages bigint NULL,lob_pages bigint NULL,overflow_pages bigint NULL,PRIMARY KEY(object_id,index_id));
INSERT @size SELECT TOP (@every) p.object_id,p.index_id,{sums}
 FROM ({relation}) p{} GROUP BY p.object_id,p.index_id {options};
",
        window.objects("WHERE", "p.object_id")
    )
}

/// How often each index was used, as `@usage`.
///
/// SQL Server removes the row when the instance starts and when the database shuts down or is detached, so it has counted
/// since the oldest time in it at least. The instance's own start is earlier and needs more rights.
pub(crate) fn usage(window: CatalogWindow) -> String {
    format!(
        "DECLARE @usage TABLE(object_id int NOT NULL,index_id int NOT NULL,user_seeks bigint NULL,user_scans bigint NULL,user_lookups bigint NULL,
 user_updates bigint NULL,last_user_seek datetime NULL,last_user_scan datetime NULL,last_user_lookup datetime NULL,last_user_update datetime NULL,
 counted_since datetime NULL,PRIMARY KEY(object_id,index_id));
INSERT @usage SELECT TOP (@every) us.object_id,us.index_id,us.user_seeks,us.user_scans,us.user_lookups,us.user_updates,
 us.last_user_seek,us.last_user_scan,us.last_user_lookup,us.last_user_update,
 (SELECT MIN(v) FROM (VALUES (us.last_user_seek),(us.last_user_scan),(us.last_user_lookup),(us.last_user_update),(us.last_system_seek),(us.last_system_scan),(us.last_system_lookup),(us.last_system_update)) AS x(v))
 FROM sys.dm_db_index_usage_stats us WHERE us.database_id=DB_ID(){} {SMALL_INSERT};
",
        window.objects("AND", "us.object_id")
    )
}

/// The few indexes with a partition scheme, as `@partitioned`. Without `FORCE ORDER` the server reads every index again for
/// each scheme. `only` names some of the indexes.
pub(crate) fn partitioned(window: CatalogWindow, only: &str) -> String {
    format!(
        "{EVERY}DECLARE @partitioned TABLE(object_id int NOT NULL,index_id int NOT NULL,scheme_id int NOT NULL,PRIMARY KEY(object_id,index_id));
INSERT @partitioned SELECT TOP (@every) i.object_id,i.index_id,ps.data_space_id
 FROM sys.indexes i JOIN sys.partition_schemes ps ON ps.data_space_id=i.data_space_id WHERE i.index_id>=0{only}{} OPTION(MAXDOP 1,LOOP JOIN,FORCE ORDER,OPTIMIZE FOR(@every=1));
",
        window.objects("AND", "i.object_id")
    )
}
