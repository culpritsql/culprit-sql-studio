"""Today's statements, and the first other ways to ask for the same rows."""
import re
EVERY = 100001
SAME_AS = {}

def parts(numbers):
    return [(numbers[0], numbers[49]), (numbers[50], numbers[549]), (numbers[550], numbers[1049])]

def call(sql, values):
    quoted = "N'" + sql.replace("'", "''") + "'"
    names = [f"@P{at + 1}" for at in range(len(values))]
    return f"EXEC sys.sp_executesql {quoted}, N'{','.join(name + ' bigint' for name in names)}', {','.join(f'{name}={value}' for name, value in zip(names, values))}"

def variants(numbers, year, base, columns):
    found = {}
    def add(name, sql, same=None):
        found[name] = [call(sql, (EVERY, first, last)) for first, last in parts(numbers)]
        if same: SAME_AS[name] = same
    def one(name, sql, values=(EVERY,), same=None):
        found[name] = [call(sql, values)]
        if same: SAME_AS[name] = same
    last = lambda text, old, new: new.join(text.rsplit(old, 1))
    of_objects = lambda sql: sql.replace("sys.tables t ", "sys.objects t ").replace("t.is_ms_shipped=0", "t.is_ms_shipped=0 AND t.type='U'")
    for read, at in (("tables", 10), ("indexes", 10), ("statistics", 10), ("columns", 10), ("foreign-keys", 10), ("check-constraints", 10), ("triggers", 10), ("objects", 10)):
        sql = base[read][at]
        add(f"{read}-today", sql)
        add(f"{read}-forced", last(sql, "OPTION(MAXDOP 1)", "OPTION(MAXDOP 1,FORCE ORDER)"), f"{read}-today")
        if read in ("columns", "foreign-keys", "check-constraints"):
            add(f"{read}-objects", of_objects(sql), f"{read}-today")
            add(f"{read}-objects-forced", last(of_objects(sql), "OPTION(MAXDOP 1)", "OPTION(MAXDOP 1,FORCE ORDER)"), f"{read}-today")
    # Statistics: what the names cost, what the function costs, and both in one statement without a second look.
    names = lambda table, memory: f"""SELECT TOP (@P1) DB_ID() AS database_id,t.object_id,
 CONVERT(varchar(40),t.create_date,126) AS created_without_offset,s.name AS schema_name,t.name AS table_name,st.stats_id,st.name AS stats_name,
 st.auto_created,st.user_created,st.no_recompute,{memory} AS is_memory_optimized{{more}}
FROM {table} t JOIN sys.schemas s ON s.schema_id=t.schema_id JOIN sys.stats st ON st.object_id=t.object_id{{join}}
WHERE t.is_ms_shipped=0{" AND t.type='U'" if table == "sys.objects" else ""} AND st.is_temporary=0 AND t.object_id BETWEEN CONVERT(int,@P2) AND CONVERT(int,@P3)
 AND st.object_id BETWEEN CONVERT(int,@P2) AND CONVERT(int,@P3) ORDER BY t.object_id,st.stats_id OPTION(MAXDOP 1{{option}}) /* culprit */"""
    more = re.search(r"CASE WHEN sp\.stats_id.*?modification_counter", base["statistics"][10], re.S)[0]
    join = " OUTER APPLY sys.dm_db_stats_properties(t.object_id,st.stats_id) sp"
    add("statistics-names", names("sys.tables", "t.is_memory_optimized").format(more="", join="", option=""))
    add("statistics-names-objects", names("sys.objects", "CONVERT(bit,OBJECTPROPERTY(t.object_id,'TableIsMemoryOptimized'))").format(more="", join="", option=""), "statistics-names")
    add("statistics-one", names("sys.tables", "t.is_memory_optimized").format(more="," + more, join=join, option=""), "statistics-today")
    add("statistics-one-objects", names("sys.objects", "CONVERT(bit,OBJECTPROPERTY(t.object_id,'TableIsMemoryOptimized'))").format(more="," + more, join=join, option=""), "statistics-today")
    add("statistics-date", names("sys.objects", "CONVERT(bit,0)").format(more=",STATS_DATE(t.object_id,st.stats_id) AS d", join="", option=""))
    # Partitions: all in one statement, and each half of the work.
    partitions = base["partitions"][10]
    one("partitions-today", partitions, (EVERY, -2147483648, 2147483647))
    one("partitions-forced", last(partitions, "OPTION(MAXDOP 1)", "OPTION(MAXDOP 1,FORCE ORDER)"), (EVERY, -2147483648, 2147483647), "partitions-today")
    one("partitions-boundaries", """SELECT TOP (@P1) /* culprit */ prv.function_id,prv.parameter_id,prv.boundary_id,CONVERT(nvarchar(128),SQL_VARIANT_PROPERTY(prv.value,'BaseType')) AS native_value_type,
 CONVERT(nvarchar(4000),prv.value,126) AS value FROM sys.partition_range_values prv ORDER BY prv.function_id,prv.boundary_id OPTION(MAXDOP 1)""")
    one("partitions-indexes", re.sub(r"LEFT JOIN sys\.partition_range_values.*?display\n", "", re.sub(r" prv\.boundary_id,CASE WHEN.*?boundary_value\n", " 1 AS x\n", partitions, flags=re.S), flags=re.S).replace(",prv.boundary_id OPTION", " OPTION"),
        (EVERY, -2147483648, 2147483647))
    # The counters of the indexes: today's whole list, the function alone, and the function for each table.
    operations = base["index-operations"][9 if "optimize_for_sequential_key" in base["index-operations"][9] and year > 2017 else 10]
    there = columns("sys.dm_db_index_operational_stats")
    operations = re.sub(r",s\.(\w+)(?=,| FROM|\n FROM)", lambda found: found[0] if found[1] in there else "", operations)
    one("operations-today", operations, (10001,))
    one("operations-function", "SELECT /* culprit */ COUNT_BIG(*),SUM(s.leaf_insert_count),MAX(s.row_lock_wait_count) FROM sys.dm_db_index_operational_stats(DB_ID(),NULL,NULL,NULL) s OPTION(MAXDOP 1)", (1,))
    one("operations-function-rows", "SELECT TOP(@P1) /* culprit */ s.* FROM sys.dm_db_index_operational_stats(DB_ID(),NULL,NULL,NULL) s OPTION(MAXDOP 1)", (10001,))
    by_table = operations.replace("FROM sys.dm_db_index_operational_stats(DB_ID(),NULL,NULL,NULL) s ", "FROM sys.objects x CROSS APPLY sys.dm_db_index_operational_stats(DB_ID(),x.object_id,NULL,NULL) s ").replace(
        "WHERE s.database_id=DB_ID()", "WHERE x.is_ms_shipped=0 AND x.type IN('U','V') AND x.object_id BETWEEN CONVERT(int,@P2) AND CONVERT(int,@P3)")
    add("operations-by-table", by_table)
    add("operations-by-table-forced", last(by_table, "OPTION(MAXDOP 1)", "OPTION(MAXDOP 1,FORCE ORDER)"), "operations-by-table")
    add("operations-by-table-alone", "SELECT TOP(@P1) /* culprit */ s.* FROM sys.objects x CROSS APPLY sys.dm_db_index_operational_stats(DB_ID(),x.object_id,NULL,NULL) s WHERE x.is_ms_shipped=0 AND x.type IN('U','V') AND x.object_id BETWEEN CONVERT(int,@P2) AND CONVERT(int,@P3) OPTION(MAXDOP 1)")
    one("missing-today", base["missing-indexes"][9], (EVERY,))
    return found
