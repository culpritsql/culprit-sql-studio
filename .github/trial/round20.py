"""The lists that are cut at their limit without an order (top-list.txt, 1 to 5): what it costs SQL Server to begin with the rows that matter most, beside
reading more rows and choosing afterwards. A sort needs query memory, and an overloaded server has none."""
import re
from pathlib import Path
import importlib.util
def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py")); found = importlib.util.module_from_spec(spec); spec.loader.exec_module(found); return found
call = module("round2").call
SAME_AS, BESIDE_A_CHANGE, OVERLOADED_PLANS, KEEPS_THE_CACHE = {}, [], True, False
GROUPS = {"small": 200, "medium": 1_000, "large": 10_000}; TEXTS = {"small": 1_500, "medium": 5_000, "large": 20_000}; TABLES = {"small": 20, "medium": 100, "large": 200}
FOUND = {}
def code(path, name):
    """A statement as the checked out commit has it."""
    text = Path("crates/engines/mssql/knowledge/src", path).read_text(encoding="utf-8")
    return re.search(rf'pub const {name}: &str = r#"(.*?)"#;', text, re.S)[1]
def one(text, old, new):
    assert text.count(old) == 1, (text.count(old), old, text[:300]); return text.replace(old, new)

def prepare(server, size, year):
    groups, texts, tables = GROUPS[size["name"]], TEXTS[size["name"]], TABLES[size["name"]]
    run = lambda sql, **more: server.sql(sql, database="measured", check=False, **more)
    # One partition is one row group at least. Some are compressed and have deleted rows, some are still open.
    run(f"""SET NOCOUNT ON; SET QUOTED_IDENTIFIER ON; DECLARE @edges nvarchar(max) = (SELECT STRING_AGG(CAST(n AS nvarchar(max)), N',') FROM (SELECT TOP ({groups - 1}) ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS n FROM sys.all_columns a CROSS JOIN sys.all_columns b) v);
EXEC(N'CREATE PARTITION FUNCTION culprit_groups(int) AS RANGE RIGHT FOR VALUES (' + @edges + N')'); CREATE PARTITION SCHEME culprit_groups AS PARTITION culprit_groups ALL TO ([PRIMARY]);
CREATE TABLE dbo.culprit_groups(part int NOT NULL, value int NOT NULL, INDEX cc CLUSTERED COLUMNSTORE) ON culprit_groups(part);
INSERT dbo.culprit_groups SELECT p.n, v.n FROM (SELECT TOP ({groups}) ROW_NUMBER() OVER (ORDER BY (SELECT 1)) - 1 AS n FROM sys.all_columns a CROSS JOIN sys.all_columns b) p CROSS JOIN (VALUES(1),(2),(3),(4)) v(n);
ALTER INDEX cc ON dbo.culprit_groups REORGANIZE WITH (COMPRESS_ALL_ROW_GROUPS = ON);
DELETE dbo.culprit_groups WHERE part % 7 = 0 AND value <= part % 4; INSERT dbo.culprit_groups SELECT TOP ({groups // 20}) part, 9 FROM dbo.culprit_groups WHERE value = 1 ORDER BY part DESC;""")
    FOUND["table"] = int(server.value("SELECT OBJECT_ID('dbo.culprit_groups')", database="measured"))
    print("row groups:", server.value("SELECT CONCAT(COUNT(*), ', open ', SUM(CASE WHEN state = 1 THEN 1 ELSE 0 END), ', with deleted rows ', SUM(CASE WHEN deleted_rows > 0 THEN 1 ELSE 0 END)) FROM sys.column_store_row_groups WHERE object_id = OBJECT_ID('dbo.culprit_groups')", database="measured"))
    server.sql("ALTER DATABASE measured SET QUERY_STORE = ON; ALTER DATABASE measured SET QUERY_STORE (QUERY_CAPTURE_MODE = ALL, MAX_STORAGE_SIZE_MB = 2000);", check=False)
    run(f"""SET NOCOUNT ON; SET QUOTED_IDENTIFIER ON; DECLARE @at int = 0, @sql nvarchar(400);
WHILE @at < {texts} BEGIN SET @sql = CONCAT(N'SELECT COUNT(*) AS q', @at, N' FROM sys.objects WHERE object_id = ', @at); EXEC sys.sp_executesql @sql; SET @at += 1; END""")
    print("queries:", server.value("SELECT COUNT(*) FROM sys.query_store_query", database="measured"))
    server.sql("ALTER DATABASE measured ADD FILEGROUP culprit_memory CONTAINS MEMORY_OPTIMIZED_DATA; ALTER DATABASE measured ADD FILE (NAME = culprit_memory, FILENAME = '/var/opt/mssql/data/culprit_memory') TO FILEGROUP culprit_memory;", check=False)
    run(f"""SET NOCOUNT ON; SET QUOTED_IDENTIFIER ON; DECLARE @at int = 0, @sql nvarchar(400);
WHILE @at < {tables} BEGIN SET @sql = CONCAT(N'CREATE TABLE dbo.culprit_memory_', @at, N'(id int NOT NULL PRIMARY KEY NONCLUSTERED, text nvarchar(max) NULL) WITH (MEMORY_OPTIMIZED = ON, DURABILITY = SCHEMA_ONLY)'); EXEC(@sql); SET @at += 1; END""")
    print("consumers:", server.value("SELECT COUNT(*) FROM sys.dm_db_xtp_memory_consumers", database="measured"))

def variants(numbers, year, base, columns):
    found = {}
    def add(name, sql, values): found[name] = [call(sql, values)]
    groups = code("catalog/reads/columnstore_rowgroups/sql.rs", "ROWGROUPS"); asked = lambda limit: (limit, FOUND["table"], 1, 0)
    add("groups today", groups, asked(129)); add("groups, 1,025 rows", groups, asked(1_025))
    add("groups, ordered", one(groups, " OPTION(MAXDOP 1)", " ORDER BY CASE WHEN rg.state=3 THEN 1 ELSE 0 END,rg.deleted_rows DESC,rg.partition_number,rg.row_group_id OPTION(MAXDOP 1)"), asked(129))
    add("groups, ordered with the number", one(one(groups, "TOP(@P1)", "TOP(129)"), " OPTION(MAXDOP 1)", " ORDER BY CASE WHEN rg.state=3 THEN 1 ELSE 0 END,rg.deleted_rows DESC,rg.partition_number,rg.row_group_id OPTION(MAXDOP 1)"), asked(129))
    consumers = one(code("resources/reads/tempdb_metadata_memory.rs", "CONSUMERS"), "d.name=N'tempdb'", "d.name=N'measured'")
    add("consumers today", consumers, (65,)); add("consumers, 1,025 rows", consumers, (1_025,))
    add("consumers, ordered", one(consumers, " OPTION(MAXDOP 1)", " ORDER BY c.allocated_bytes DESC,c.memory_consumer_id OPTION(MAXDOP 1)"), (65,))
    errors = code("operations/reads/cdc/sql.rs", "ERRORS")
    add("errors today", errors, (65,)); add("errors, 1,025 rows", errors, (1_025,)); add("errors, ordered", one(errors, " OPTION(MAXDOP 1)", " ORDER BY entry_time DESC OPTION(MAXDOP 1)"), (65,))
    source = Path("crates/engines/mssql/knowledge/src/query_store/reads/costs.rs").read_text(encoding="utf-8")
    picked = lambda order: f"""SELECT /* culprit */ TOP (257) q.query_id,q.count_compiles,q.last_compile_start_time,q.avg_compile_duration,q.last_compile_memory_kb
FROM sys.query_store_query q
WHERE q.query_id IN(SELECT TOP (257) i.query_id FROM sys.query_store_query i ORDER BY {order})
ORDER BY q.query_id
OPTION(MAXDOP 1,MERGE JOIN,HASH JOIN)"""
    assert "ORDER BY i.query_id)" in source
    found["compilations today"] = [picked("i.query_id")]; found["compilations, most compiled first"] = [picked("i.count_compiles DESC,i.query_id")]
    found["compilations, newest first"] = [picked("i.last_compile_start_time DESC,i.query_id")]
    return found
