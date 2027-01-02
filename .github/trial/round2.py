"""Statements with little to compile and without query memory."""
import re
EVERY = 100001
SAME_AS = {}
# These also run while somebody else has changed one of the tables and hasn't committed yet.
BESIDE_A_CHANGE = []
W = "BETWEEN CONVERT(int,@P2) AND CONVERT(int,@P3)"

def parts(numbers):
    return [(numbers[0], numbers[49]), (numbers[50], numbers[549]), (numbers[550], numbers[1049])]

def call(sql, values):
    quoted = "N'" + sql.replace("'", "''") + "'"
    names = [f"@P{at + 1}" for at in range(len(values))]
    return f"EXEC sys.sp_executesql {quoted}, N'{','.join(name + ' bigint' for name in names)}', {','.join(f'{name}={value}' for name, value in zip(names, values))}"

def variants(numbers, year, base, columns):
    found = {}
    def add(name, sql, same=None, windows=None, beside=False):
        found[name] = [call(sql, (EVERY, first, last)) for first, last in windows or parts(numbers)]
        if same: SAME_AS[name] = same
        if beside: BESIDE_A_CHANGE.append(name)
    def one(name, sql, values=(EVERY,), same=None):
        found[name] = [call(sql, values)]
        if same: SAME_AS[name] = same
    last = lambda text, old, new: new.join(text.rsplit(old, 1))
    option = lambda sql, hints: last(sql, "OPTION(MAXDOP 1)", f"OPTION(MAXDOP 1,{hints})")
    of_objects = lambda sql: sql.replace("sys.tables t ", "sys.objects t ").replace("t.is_ms_shipped=0", "t.is_ms_shipped=0 AND t.type='U'")
    LOOP, FORCED = "LOOP JOIN", "LOOP JOIN,FORCE ORDER"
    SOON = "OPTIMIZE FOR(@P1=100)"

    # ---- tables, with the columns that this release has
    of_tables, of_partitions, of_indexes, of_index_columns = columns("sys.tables"), columns("sys.partitions"), columns("sys.indexes"), columns("sys.index_columns")
    has = lambda there, name, kind, prefix: f"{prefix}.{name}" if name in there else f"CAST(NULL AS {kind})"
    def heaps(which):
        return ("DECLARE /* culprit */ @every bigint=9223372036854775807; DECLARE @culprit_partition TABLE(object_id int NOT NULL,index_id int NOT NULL,partition_number int NOT NULL,partition_id bigint NOT NULL,hobt_id bigint NULL,"
                "data_compression tinyint NULL,data_compression_description nvarchar(60) NULL,xml_compression bit NULL,xml_compression_description varchar(3) NULL,PRIMARY KEY(object_id,index_id,partition_number,partition_id));\n"
                "INSERT @culprit_partition SELECT TOP (@every) cp.object_id,cp.index_id,cp.partition_number,cp.partition_id,cp.hobt_id,cp.data_compression,cp.data_compression_desc,"
                f"{has(of_partitions, 'xml_compression', 'bit', 'cp')},{has(of_partitions, 'xml_compression_desc', 'varchar(3)', 'cp')}"
                f" FROM sys.partitions cp WHERE cp.index_id{which} AND cp.partition_number<=65 AND cp.object_id {W} OPTION(MAXDOP 1,LOOP JOIN,OPTIMIZE FOR(@every=1));\n")
    def partition_list(parent, index):
        return ("ISNULL((SELECT TOP(65) cp.object_id,cp.index_id,CONVERT(varchar(20),cp.partition_id) AS partition_id,cp.partition_number,CONVERT(varchar(20),cp.hobt_id) AS hobt_id,cp.data_compression,cp.data_compression_description,"
                f"cp.xml_compression,cp.xml_compression_description FROM @culprit_partition cp WHERE cp.object_id={parent} AND cp.index_id={index} ORDER BY cp.partition_number FOR JSON PATH,INCLUDE_NULL_VALUES),N'[]')")
    sizes = f"""LEFT MERGE JOIN (SELECT object_id,SUM(CASE WHEN index_id IN (0,1) THEN row_count ELSE 0 END) AS row_count,SUM(reserved_page_count)*8192 AS reserved_bytes,
  SUM(CASE WHEN index_id IN (0,1) THEN reserved_page_count ELSE 0 END)*8192 AS data_bytes,SUM(CASE WHEN index_id>1 THEN reserved_page_count ELSE 0 END)*8192 AS index_bytes,
  SUM(CASE WHEN index_id IN (0,1) THEN in_row_reserved_page_count ELSE 0 END)*8192 AS in_row_bytes,SUM(CASE WHEN index_id IN (0,1) THEN lob_reserved_page_count ELSE 0 END)*8192 AS lob_bytes,
  SUM(CASE WHEN index_id IN (0,1) THEN row_overflow_reserved_page_count ELSE 0 END)*8192 AS overflow_bytes
 FROM sys.dm_db_partition_stats WHERE object_id {W} GROUP BY object_id) p ON p.object_id=t.object_id"""
    size = lambda name: f"CASE WHEN t.is_memory_optimized=0 THEN CONVERT(varchar(40),p.{name}) END AS {name}"
    temporal = [("temporal_type", "tinyint"), ("temporal_type_desc", "nvarchar(60)"), ("history_table_id", "int"), ("history_retention_period", "int"), ("history_retention_period_unit", "int"), ("history_retention_period_unit_desc", "nvarchar(10)")]
    def tables(attributes=True, sized=True, lists=True, hints="MAXDOP 1"):
        named = ["DB_ID() AS database_id", "t.object_id", "s.name AS schema_name", "t.name AS table_name", "CONVERT(varchar(40),t.create_date,126) AS created_without_offset",
                 "CONVERT(varchar(40),t.modify_date,126) AS modified_without_offset", "t.is_memory_optimized"]
        if attributes: named += ["t.durability", "t.durability_desc", "t.is_tracked_by_cdc", *(f"{has(of_tables, name, kind, 't')} AS {name}" for name, kind in temporal),
                                 "ft.object_id AS full_text_object_id", "ft.unique_index_id AS full_text_unique_index_id", "ft.fulltext_catalog_id AS full_text_catalog_id", "ft.is_enabled AS full_text_enabled",
                                 "ft.change_tracking_state AS full_text_change_tracking", "ft.has_crawl_completed AS full_text_last_crawl_completed",
                                 "CAST(OBJECTPROPERTY(t.object_id,'TableHasPrimaryKey') AS int) AS has_primary_key", "CASE WHEN EXISTS(SELECT 1 FROM sys.indexes i WHERE i.object_id=t.object_id AND i.index_id=0) THEN 1 ELSE 0 END AS is_heap"]
        if sized: named += [size(name) for name in ("row_count", "reserved_bytes", "data_bytes", "index_bytes", "in_row_bytes", "lob_bytes", "overflow_bytes")]
        if lists: named += [f"{partition_list('t.object_id', '0')} AS configuration_partitions"]
        return (heaps("=0") if lists else "") + f"SELECT TOP (@P1) /* culprit */ {','.join(named)}\nFROM sys.tables t JOIN sys.schemas s ON s.schema_id=t.schema_id\n{sizes if sized else ''}\n" \
            + ("LEFT JOIN sys.fulltext_indexes ft ON ft.object_id=t.object_id\n" if attributes else "") + f"WHERE t.is_ms_shipped=0 AND t.object_id {W} ORDER BY t.object_id OPTION({hints})"
    add("tables-plain", tables(), beside=True)
    add("tables-plain-soon", tables(hints=f"MAXDOP 1,{SOON}"), "tables-plain")
    add("tables-plain-nohash", tables(hints="MAXDOP 1,LOOP JOIN,MERGE JOIN,NO_PERFORMANCE_SPOOL"), "tables-plain")
    add("tables-plain-legacy", tables(hints="MAXDOP 1,USE HINT('FORCE_LEGACY_CARDINALITY_ESTIMATION')"), "tables-plain")
    add("tables-names", tables(sized=False, lists=False), beside=True)
    add("tables-names-loop", tables(sized=False, lists=False, hints="MAXDOP 1,LOOP JOIN"), "tables-names")
    add("tables-names-forced", tables(sized=False, lists=False, hints="MAXDOP 1,LOOP JOIN,FORCE ORDER"), "tables-names")
    add("tables-sizes", tables(attributes=False, lists=False))
    add("tables-sizes-alone", f"SELECT TOP (@P1) /* culprit */ object_id,index_id,partition_id,row_count,reserved_page_count,in_row_reserved_page_count,lob_reserved_page_count,row_overflow_reserved_page_count FROM sys.dm_db_partition_stats WHERE object_id {W} ORDER BY object_id,index_id OPTION(MAXDOP 1)", beside=True)
    add("tables-heaps", heaps("=0") + "SELECT /* culprit */ COUNT(*) FROM @culprit_partition")

    # ---- indexes
    ordinal = lambda name: has(of_index_columns, name, "tinyint", "ic")
    json_columns = f"""ISNULL((SELECT TOP(1025) ic.index_column_id,c.column_id,c.name,ic.key_ordinal,ic.is_descending_key AS descending,ic.is_included_column AS included,
  {ordinal('column_store_order_ordinal')} AS column_store_order_ordinal,{ordinal('data_clustering_ordinal')} AS data_clustering_ordinal
  FROM sys.index_columns ic JOIN sys.columns c ON c.object_id=ic.object_id AND c.column_id=ic.column_id
  WHERE ic.object_id=i.object_id AND ic.index_id=i.index_id ORDER BY ic.index_column_id FOR JSON PATH,INCLUDE_NULL_VALUES),N'[]') AS index_columns"""
    bit = lambda name: f"CASE {name} WHEN 1 THEN N'true' ELSE N'false' END"
    written = f"""LEFT JOIN (SELECT ic.object_id,ic.index_id,STRING_AGG(CONVERT(nvarchar(max),CONCAT(N'{{"index_column_id":',ic.index_column_id,N',"column_id":',c.column_id,N',"name":"',STRING_ESCAPE(c.name,'json'),N'","key_ordinal":',ic.key_ordinal,
   N',"descending":',{bit('ic.is_descending_key')},N',"included":',{bit('ic.is_included_column')},N',"column_store_order_ordinal":',ISNULL(CONVERT(nvarchar(10),{ordinal('column_store_order_ordinal')}),N'null'),
   N',"data_clustering_ordinal":',ISNULL(CONVERT(nvarchar(10),{ordinal('data_clustering_ordinal')}),N'null'),N'}}')),N',') WITHIN GROUP (ORDER BY ic.index_column_id) AS listed
  FROM sys.index_columns ic JOIN sys.columns c ON c.object_id=ic.object_id AND c.column_id=ic.column_id WHERE ic.object_id {W} AND c.object_id {W} GROUP BY ic.object_id,ic.index_id) k ON k.object_id=i.object_id AND k.index_id=i.index_id"""
    day = "DATEADD(minute,DATEDIFF(minute,GETDATE(),GETUTCDATE()),{})"
    used = ("CASE WHEN us.object_id IS NULL THEN 0 ELSE 1 END AS usage_row_present,us.user_seeks,us.user_scans,us.user_lookups,us.user_updates,CONVERT(varchar(40),us.last_user_seek,126) AS last_user_seek,CONVERT(varchar(40),us.last_user_scan,126) AS last_user_scan,"
            "CONVERT(varchar(40),us.last_user_lookup,126) AS last_user_lookup,CONVERT(varchar(40),us.last_user_update,126) AS last_user_update,CONVERT(varchar(19),CAST("
            + day.format("(SELECT MAX(v) FROM (VALUES (us.last_user_seek),(us.last_user_scan),(us.last_user_lookup)) AS x(v))") + " AS datetime2(0)),126)+'Z' AS display_last_read,CONVERT(varchar(19),CAST("
            + day.format("(SELECT MIN(v) FROM (VALUES (us.last_user_seek),(us.last_user_scan),(us.last_user_lookup),(us.last_user_update),(us.last_system_seek),(us.last_system_scan),(us.last_system_lookup),(us.last_system_update)) AS x(v))") + " AS datetime2(0)),126)+'Z' AS counted_since")
    def indexes(columns="json", usage=True, sized=True, lists=True, hints="MAXDOP 1", joins="MERGE "):
        named = ["DB_ID() AS database_id", "o.object_id", "CONVERT(varchar(40),o.create_date,126) AS created_without_offset", "CONVERT(varchar(40),o.modify_date,126) AS modified_without_offset", "s.name AS schema_name", "o.name AS parent_name", "i.name AS index_name",
                 "i.index_id", "i.type", "i.type_desc", "RTRIM(o.type) AS parent_native_type", "native_table.is_memory_optimized AS parent_memory_optimized", "i.is_unique", "i.is_primary_key", "i.is_disabled", "i.has_filter",
                 "DATALENGTH(i.filter_definition) AS filter_bytes", "CASE WHEN DATALENGTH(i.filter_definition)<=16384 THEN i.filter_definition END AS filter_value", "i.fill_factor", "i.is_padded", "i.ignore_dup_key", "i.allow_row_locks", "i.allow_page_locks",
                 f"{has(of_indexes, 'compression_delay', 'int', 'i')} AS compression_delay"]
        if columns == "json": named.append(json_columns)
        if columns == "text": named.append("ISNULL(N'['+k.listed+N']',N'[]') AS index_columns")
        if sized: named.append("CASE WHEN (o.type='V' OR native_table.is_memory_optimized=0) THEN CONVERT(varchar(40),p.reserved_bytes) END AS reserved_bytes")
        if usage: named.append(used)
        if lists: named.append(f"{partition_list('o.object_id', 'i.index_id')} AS configuration_partitions")
        inner = "INNER MERGE " if joins else ""
        return (heaps(">0") if lists else "") + f"SELECT TOP (@P1) /* culprit */ {','.join(named)}\nFROM sys.indexes i {inner}JOIN sys.objects o ON o.object_id=i.object_id AND o.object_id {W}\n" \
            f"LEFT {joins}JOIN sys.tables native_table ON native_table.object_id=i.object_id AND native_table.object_id {W}\nJOIN sys.schemas s ON s.schema_id=o.schema_id\n" \
            + (f"LEFT MERGE JOIN sys.dm_db_index_usage_stats us ON us.database_id=DB_ID() AND us.object_id=i.object_id AND us.index_id=i.index_id AND us.object_id {W}\n" if usage else "") \
            + (f"LEFT MERGE JOIN (SELECT object_id,index_id,SUM(reserved_page_count)*8192 AS reserved_bytes FROM sys.dm_db_partition_stats WHERE object_id {W} GROUP BY object_id,index_id) p ON p.object_id=i.object_id AND p.index_id=i.index_id\n" if sized else "") \
            + (written + "\n" if columns == "text" else "") \
            + f"WHERE o.is_ms_shipped=0 AND o.type IN('U','V') AND i.type>0 AND i.is_hypothetical=0 AND i.object_id {W} ORDER BY i.object_id,i.index_id OPTION({hints})"
    add("indexes-plain", indexes())
    add("indexes-plain-spool", indexes(hints="MAXDOP 1,NO_PERFORMANCE_SPOOL"), "indexes-plain")
    add("indexes-plain-soon", indexes(hints=f"MAXDOP 1,NO_PERFORMANCE_SPOOL,{SOON}"), "indexes-plain", beside=True)
    add("indexes-plain-nohash", indexes(hints=f"MAXDOP 1,NO_PERFORMANCE_SPOOL,LOOP JOIN,MERGE JOIN,{SOON}"), "indexes-plain")
    add("indexes-text", indexes(columns="text", hints=f"MAXDOP 1,NO_PERFORMANCE_SPOOL,{SOON}"), "indexes-plain")
    small = dict(usage=False, sized=False, lists=False)
    add("indexes-names", indexes(columns="", **small, hints=f"MAXDOP 1,NO_PERFORMANCE_SPOOL,{SOON}"))
    add("indexes-names-loop", indexes(columns="", **small, joins="", hints=f"MAXDOP 1,LOOP JOIN,NO_PERFORMANCE_SPOOL,{SOON}"), "indexes-names")
    add("indexes-names-json", indexes(**small, hints=f"MAXDOP 1,NO_PERFORMANCE_SPOOL,{SOON}"))
    add("indexes-names-json-loop", indexes(**small, joins="", hints=f"MAXDOP 1,LOOP JOIN,NO_PERFORMANCE_SPOOL,{SOON}"), "indexes-names-json")
    add("indexes-names-text", indexes(columns="text", **small, hints=f"MAXDOP 1,NO_PERFORMANCE_SPOOL,{SOON}"), "indexes-names-json")
    add("indexes-names-usage", indexes(columns="", usage=True, sized=False, lists=False, hints=f"MAXDOP 1,NO_PERFORMANCE_SPOOL,{SOON}"))
    add("indexes-usage-alone", f"SELECT TOP (@P1) /* culprit */ us.object_id,us.index_id,us.user_seeks,us.last_user_seek FROM sys.dm_db_index_usage_stats us WHERE us.database_id=DB_ID() AND us.object_id {W} ORDER BY us.object_id,us.index_id OPTION(MAXDOP 1)", beside=True)
    add("indexes-columns-alone", f"SELECT TOP (@P1) /* culprit */ ic.object_id,ic.index_id,ic.index_column_id,c.column_id,c.name,ic.key_ordinal,ic.is_descending_key,ic.is_included_column FROM sys.index_columns ic JOIN sys.columns c ON c.object_id=ic.object_id AND c.column_id=ic.column_id "
        f"WHERE ic.object_id {W} ORDER BY ic.object_id,ic.index_id,ic.index_column_id OPTION(MAXDOP 1,LOOP JOIN,FORCE ORDER)")
    add("indexes-partitions-alone", heaps(">0") + "SELECT /* culprit */ COUNT(*) FROM @culprit_partition")

    # ---- statistics in one statement
    more = re.search(r"CASE WHEN sp\.stats_id.*?modification_counter", base["statistics"][10], re.S)[0]
    def statistics(start, memory, hints):
        return f"""SELECT TOP (@P1) /* culprit */ DB_ID() AS database_id,t.object_id,CONVERT(varchar(40),t.create_date,126) AS created_without_offset,s.name AS schema_name,t.name AS table_name,st.stats_id,st.name AS stats_name,
 st.auto_created,st.user_created,st.no_recompute,{memory} AS is_memory_optimized,{more}
FROM {start} OUTER APPLY sys.dm_db_stats_properties(t.object_id,st.stats_id) sp
WHERE t.is_ms_shipped=0 AND t.type='U' AND st.is_temporary=0 AND t.object_id {W} AND st.object_id {W} ORDER BY t.object_id,st.stats_id OPTION(MAXDOP 1,{hints})"""
    by_objects = "sys.objects t JOIN sys.schemas s ON s.schema_id=t.schema_id JOIN sys.stats st ON st.object_id=t.object_id"
    by_stats = "sys.stats st JOIN sys.objects t ON t.object_id=st.object_id JOIN sys.schemas s ON s.schema_id=t.schema_id"
    with_tables = "sys.objects t JOIN sys.schemas s ON s.schema_id=t.schema_id JOIN sys.tables m ON m.object_id=t.object_id JOIN sys.stats st ON st.object_id=t.object_id"
    property_ = "CONVERT(bit,OBJECTPROPERTY(t.object_id,'TableIsMemoryOptimized'))"
    add("statistics-loop", statistics(by_objects, property_, LOOP), beside=True)
    add("statistics-loop-forced", statistics(by_objects, property_, FORCED), "statistics-loop")
    add("statistics-stats-first", statistics(by_stats, property_, FORCED), "statistics-loop")
    add("statistics-with-tables", statistics(with_tables, "m.is_memory_optimized", FORCED), "statistics-loop", beside=True)
    add("statistics-with-tables-loop", statistics(with_tables, "m.is_memory_optimized", LOOP), "statistics-loop")

    # ---- columns
    of_columns = of_objects(base["columns"][10])
    add("columns-loop", option(of_columns, LOOP), beside=True)
    add("columns-loop-forced", option(of_columns.replace("FROM sys.columns c JOIN sys.objects t ON t.object_id=c.object_id", "FROM sys.objects t JOIN sys.columns c ON c.object_id=t.object_id"), FORCED), "columns-loop")
    only = of_columns.replace("dc ON dc.object_id=c.default_object_id", "dc ON c.default_object_id<>0 AND dc.object_id=c.default_object_id").replace("cc ON cc.object_id=c.object_id", "cc ON c.is_computed=1 AND cc.object_id=c.object_id")
    assert only.count("<>0") == 1 and only.count("is_computed=1") == 1
    add("columns-only", option(only, LOOP), "columns-loop")
    swapped = only.replace("FROM sys.columns c JOIN sys.objects t ON t.object_id=c.object_id", "FROM sys.objects t JOIN sys.columns c ON c.object_id=t.object_id")
    add("columns-only-forced", option(swapped, FORCED), "columns-loop")
    add("columns-only-soon", option(only, SOON), "columns-loop")

    # ---- foreign keys, checks, triggers, missing indexes
    keys = of_objects(base["foreign-keys"][10]).replace("sys.tables rt", "sys.objects rt")
    add("foreign-keys-loop", option(keys, LOOP), beside=True)
    add("foreign-keys-loop-forced", option(keys, FORCED), "foreign-keys-loop")
    add("foreign-keys-loop-spool", option(keys, LOOP + ",NO_PERFORMANCE_SPOOL"), "foreign-keys-loop")
    checks = of_objects(base["check-constraints"][10])
    add("check-constraints-loop", option(checks, LOOP), beside=True)
    add("check-constraints-loop-forced", option(checks, FORCED), "check-constraints-loop")
    add("triggers-loop", option(base["triggers"][10], LOOP), beside=True)
    add("triggers-loop-forced", option(base["triggers"][10], FORCED), "triggers-loop")
    missing = base["missing-indexes"][9]
    one("missing-today", missing)
    one("missing-objects", of_objects(missing), (EVERY,), "missing-today")

    # ---- partitions: from the indexes to the few that have a scheme
    partitions = base["partitions"][10]
    relation = re.search(r"FROM sys\.tables t JOIN sys\.schemas.*?ts\.schema_id=ty\.schema_id\n", partitions, re.S)[0]
    after = partitions.replace(relation, """FROM sys.indexes i JOIN sys.partition_schemes ps ON ps.data_space_id=i.data_space_id
JOIN sys.objects t ON t.object_id=i.object_id JOIN sys.schemas s ON s.schema_id=t.schema_id
JOIN sys.partition_functions pf ON pf.function_id=ps.function_id
JOIN sys.partition_parameters pp ON pp.function_id=pf.function_id
JOIN sys.types ty ON ty.user_type_id=pp.user_type_id JOIN sys.schemas ts ON ts.schema_id=ty.schema_id
""").replace("t.is_ms_shipped=0", f"t.is_ms_shipped=0 AND t.type='U' AND i.object_id {W}")
    schemes = after.replace("FROM sys.indexes i JOIN sys.partition_schemes ps ON ps.data_space_id=i.data_space_id", "FROM sys.partition_schemes ps JOIN sys.indexes i ON i.data_space_id=ps.data_space_id")
    whole = [(-2147483648, 2147483647)]
    add("partitions-today", partitions, windows=whole)
    add("partitions-indexes-first", option(after, FORCED), "partitions-today", whole)
    add("partitions-schemes-first", option(schemes, FORCED), "partitions-today", whole)
    add("partitions-schemes-free", schemes, "partitions-today", whole)
    add("partitions-loop", option(after, LOOP), "partitions-today", whole)
    add("partitions-in-parts", option(after, FORCED), beside=True)
    add("partitions-schemes-in-parts", option(schemes, FORCED), "partitions-in-parts")

    # ---- the counters of the indexes: the whole function each time, and cheaper names
    operations = base["index-operations"][9 if year > 2017 else 10]
    there = columns("sys.dm_db_index_operational_stats")
    operations = re.sub(r",s\.(\w+)(?=,| FROM|\n FROM)", lambda found: found[0] if found[1] in there else "", operations)
    counters = re.findall(r",(s\.\w+)(?=,| FROM|\n FROM)", operations)
    sequential = "CONVERT(int,i.optimize_for_sequential_key)" if year > 2017 else "CAST(NULL AS int)"
    def by_range(key_columns, hints, window=True):
        few = "s.page_latch_wait_count>0 AND " if key_columns == "waited" else ""
        keys = (f"LEFT JOIN sys.index_columns ic ON {few}ic.object_id=s.object_id AND ic.index_id=s.index_id AND ic.key_ordinal=1\n LEFT JOIN sys.columns c ON c.object_id=ic.object_id AND c.column_id=ic.column_id\n"
                " LEFT JOIN sys.default_constraints d ON c.default_object_id<>0 AND d.object_id=c.default_object_id\n") if key_columns else ""
        named = "CONVERT(int,c.is_identity) AS leading_identity,CASE WHEN DATALENGTH(d.definition)<=8192 THEN d.definition ELSE NULL END AS leading_default," if key_columns else ""
        return f"""SELECT TOP(@P1) /* culprit */ s.database_id,s.object_id,s.index_id,s.partition_number,s.hobt_id,sch.name AS schema_name,o.name AS object_name,i.name AS index_name,RTRIM(o.type) AS object_type,CONVERT(int,o.is_ms_shipped) AS engine_internal,{named}
 {sequential} AS optimize_sequential,{','.join(counters)} FROM sys.dm_db_index_operational_stats(DB_ID(),NULL,NULL,NULL) s JOIN sys.objects o ON o.object_id=s.object_id LEFT JOIN sys.schemas sch ON sch.schema_id=o.schema_id
 LEFT JOIN sys.indexes i ON i.object_id=s.object_id AND i.index_id=s.index_id
 {keys} WHERE s.database_id=DB_ID() AND o.is_ms_shipped=0 AND o.type IN('U','V'){f' AND s.object_id {W}' if window else ''} OPTION({hints})"""
    one("operations-today", operations, (100001,))
    half = [(numbers[0], numbers[len(numbers) // 2 - 1])]; quarter = [(numbers[0], numbers[len(numbers) // 4 - 1])]
    hints = "MAXDOP 1,LOOP JOIN,NO_PERFORMANCE_SPOOL"
    one("operations-loop", by_range("all", hints, False), (100001,))
    one("operations-loop-forced", by_range("all", hints + ",FORCE ORDER", False), (100001,), "operations-loop")
    one("operations-loop-waited", by_range("waited", hints, False), (100001,))
    one("operations-loop-names", by_range("", hints, False), (100001,))
    add("operations-half", by_range("all", hints), windows=half)
    add("operations-quarter", by_range("all", hints), windows=quarter)
    add("operations-parts", by_range("all", hints), beside=True)
    add("operations-free-parts", by_range("all", "MAXDOP 1"), "operations-parts")
    one("operations-objects", "SELECT TOP(@P1) /* culprit */ s.object_id,COUNT(*) AS n FROM sys.dm_db_index_operational_stats(DB_ID(),NULL,NULL,NULL) s GROUP BY s.object_id ORDER BY s.object_id OPTION(MAXDOP 1)")
    return found
