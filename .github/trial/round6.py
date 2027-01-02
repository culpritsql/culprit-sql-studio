"""The statements of the code after round 3: keys used, in the order of the table set aside, and the boundaries from it. Beside them what each step brings."""
import json, re
from pathlib import Path
import importlib.util
def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py")); found = importlib.util.module_from_spec(spec); spec.loader.exec_module(found); return found
before = module("round2"); call, parts = before.call, before.parts
SAME_AS, BESIDE_A_CHANGE, OVERLOADED_PLANS = {}, [], True
TOP = 10001
read = lambda file: {name.removeprefix("mssql."): sqls for name, sqls in json.loads(Path(__file__).with_name(file).read_text()).items()}

def ask(server, sql):
    try: print("\n".join(line.strip() for line in server.sql(sql, database="measured").splitlines() if line.startswith(("DATES", "SIZES"))), flush=True)
    except Exception as problem: print("PROBLEM", str(problem)[:1500], flush=True)

def prepare(server, size, year):
    """Two questions beside the cost: what moves the time of a table, and which indexes have no row among the sizes."""
    steps = [("ALTER INDEX nc REBUILD", "ALTER INDEX nc ON dbo.culprit_dates REBUILD"), ("ALTER INDEX nc REBUILD ONLINE", "ALTER INDEX nc ON dbo.culprit_dates REBUILD WITH (ONLINE=ON)"),
             ("ALTER INDEX pk REBUILD", "ALTER INDEX pk ON dbo.culprit_dates REBUILD"), ("ALTER INDEX ALL REBUILD", "ALTER INDEX ALL ON dbo.culprit_dates REBUILD"),
             ("ALTER INDEX nc REORGANIZE", "ALTER INDEX nc ON dbo.culprit_dates REORGANIZE"), ("ALTER TABLE REBUILD", "ALTER TABLE dbo.culprit_dates REBUILD"),
             ("UPDATE STATISTICS", "UPDATE STATISTICS dbo.culprit_dates WITH FULLSCAN"), ("INSERT", "INSERT dbo.culprit_dates SELECT 100000,1,1"),
             ("ALTER INDEX nc SET", "ALTER INDEX nc ON dbo.culprit_dates SET (ALLOW_PAGE_LOCKS=OFF)"), ("CREATE INDEX", "CREATE INDEX other ON dbo.culprit_dates(b)"), ("DROP INDEX", "DROP INDEX other ON dbo.culprit_dates"),
             ("TRUNCATE", "TRUNCATE TABLE dbo.culprit_dates")]
    moved = lambda name, sql: f"""WAITFOR DELAY '00:00:01.100'; DECLARE @before datetime=(SELECT modify_date FROM sys.objects WHERE object_id=OBJECT_ID('dbo.culprit_dates'));
{sql}; SELECT 'DATES {name}: '+CASE WHEN modify_date=@before THEN 'stays' ELSE 'moves' END FROM sys.objects WHERE object_id=OBJECT_ID('dbo.culprit_dates');
GO
"""
    ask(server, ("""CREATE TABLE dbo.culprit_dates(id int NOT NULL CONSTRAINT pk PRIMARY KEY,a int,b int);
INSERT dbo.culprit_dates SELECT TOP 5000 ROW_NUMBER() OVER(ORDER BY (SELECT 1)),1,2 FROM sys.all_columns; CREATE INDEX nc ON dbo.culprit_dates(a);
GO
""" + "".join(moved(name, sql) for name, sql in steps)))
    ask(server, ("""SET QUOTED_IDENTIFIER ON; CREATE TABLE dbo.culprit_kinds(id int NOT NULL CONSTRAINT kinds_pk PRIMARY KEY,a int,x xml,g geometry,t nvarchar(50));
CREATE INDEX kinds_empty ON dbo.culprit_kinds(a); CREATE INDEX kinds_disabled ON dbo.culprit_kinds(t); ALTER INDEX kinds_disabled ON dbo.culprit_kinds DISABLE;
CREATE PRIMARY XML INDEX kinds_xml ON dbo.culprit_kinds(x); CREATE SPATIAL INDEX kinds_spatial ON dbo.culprit_kinds(g) WITH (BOUNDING_BOX=(0,0,9,9));
CREATE TABLE dbo.culprit_off(id int NOT NULL CONSTRAINT off_pk PRIMARY KEY CLUSTERED,a int); CREATE INDEX off_nc ON dbo.culprit_off(a); ALTER INDEX off_pk ON dbo.culprit_off DISABLE;
CREATE TABLE dbo.culprit_store(id int,a int,INDEX store_cci CLUSTERED COLUMNSTORE); CREATE INDEX store_nc ON dbo.culprit_store(a);
GO
CREATE VIEW dbo.culprit_view WITH SCHEMABINDING AS SELECT id,a FROM dbo.culprit_kinds;
GO
CREATE UNIQUE CLUSTERED INDEX view_ix ON dbo.culprit_view(id);
GO
"""))
    ask(server, ("""SELECT CONCAT('SIZES ',i.type_desc,' of ',RTRIM(o.type),' disabled ',i.is_disabled,' memory-optimized ',ISNULL(CONVERT(varchar(1),t.is_memory_optimized),'-'),': ',COUNT(*),' indexes, ',
 SUM(CASE WHEN p.n>0 THEN 1 ELSE 0 END),' with a row, ',SUM(CASE WHEN c.n>0 THEN 1 ELSE 0 END),' in sys.partitions')
FROM sys.indexes i JOIN sys.objects o ON o.object_id=i.object_id LEFT JOIN sys.tables t ON t.object_id=o.object_id
OUTER APPLY(SELECT COUNT(*) AS n FROM sys.dm_db_partition_stats s WHERE s.object_id=i.object_id AND s.index_id=i.index_id) p
OUTER APPLY(SELECT COUNT(*) AS n FROM sys.partitions s WHERE s.object_id=i.object_id AND s.index_id=i.index_id) c
WHERE o.is_ms_shipped=0 AND i.is_hypothetical=0 GROUP BY i.type_desc,o.type,i.is_disabled,t.is_memory_optimized ORDER BY 1;"""))

def variants(numbers, year, base, columns):
    new, old = read("new-statements.json"), read("statements-before-seek.json")
    found = {}
    def add(name, sql, same=None, windows=None, beside=False):
        found[name] = [call(sql, (TOP, first, last)) for first, last in windows or parts(numbers)]
        if same: SAME_AS[name] = same
        if beside: BESIDE_A_CHANGE.append(name)
    between = lambda name, where=new: [sql for sql in where[name] if " BETWEEN CONVERT(int,@P2)" in sql]
    free = lambda sql: sql.replace("FORCE ORDER,NO_PERFORMANCE_SPOOL", "NO_PERFORMANCE_SPOOL")
    later = {2017: 0, 2019: 0, 2022: 1, 2025: 1}[year]; last = {2017: 0, 2019: 0, 2022: 1, 2025: 2}[year]
    add("tables-before", between("tables", old)[later])
    add("tables", between("tables")[later], "tables-before", beside=True)
    add("tables-free", free(between("tables")[later]), "tables-before")
    add("indexes-before", between("indexes", old)[:3][last])
    add("indexes", between("indexes")[:3][last], "indexes-before", beside=True)
    add("indexes-free", free(between("indexes")[:3][last]), "indexes-before")
    add("indexes-without-use", between("indexes")[3:][last])
    add("statistics-free", free(between("statistics")[0]))
    add("statistics", between("statistics")[0], "statistics-free", beside=True)
    add("columns-today", base["columns"][10], beside=True)
    add("columns", between("columns")[0], "columns-today")
    add("columns-forced", between("columns")[0].replace("LOOP JOIN,", "LOOP JOIN,FORCE ORDER,"), "columns-today")
    for name in ("foreign-keys", "check-constraints", "triggers"):
        add(f"{name}-today", base[name][10]); add(name, between(name)[0], f"{name}-today")
    # What today's statements do while somebody changes a table.
    add("indexes-today", base["indexes"][10], beside=True)
    add("statistics-today", base["statistics"][10], beside=True)
    whole = [(-2147483648, 2147483647)]
    boundaries = between("partitions")[0]
    add("partitions", boundaries, windows=whole)
    add("partitions-free", free(boundaries), "partitions", whole)
    add("partitions-aside-free", boundaries.replace("LOOP JOIN,FORCE ORDER,OPTIMIZE FOR(@every=1)", "LOOP JOIN,OPTIMIZE FOR(@every=1)"), "partitions", whole)
    add("partitions-in-parts", boundaries, beside=True)
    text = re.search(r"CASE WHEN pp\.system_type_id IN\(165,173\) THEN .*? END AS boundary_value", boundaries)[0]
    short = ("CASE WHEN DATALENGTH(prv.value)<=1000 THEN CASE WHEN pp.system_type_id IN(165,173) THEN CONVERT(nvarchar(4000),CONVERT(varbinary(1000),prv.value),1) ELSE CONVERT(nvarchar(1000),prv.value,126) END END AS short_value,\n"
             " CASE WHEN DATALENGTH(prv.value)>1000 THEN " + text.replace(" AS boundary_value", "") + " END AS boundary_value")
    add("partitions-short", boundaries.replace(text, short), windows=whole)
    kind = "CONVERT(nvarchar(128),SQL_VARIANT_PROPERTY(prv.value,'BaseType')) AS native_value_type"
    assert kind in boundaries
    add("partitions-type", boundaries.replace(kind, "CASE WHEN prv.value IS NOT NULL THEN ty.name END AS native_value_type"), "partitions", whole)
    add("partitions-short-type", boundaries.replace(text, short).replace(kind, "CASE WHEN prv.value IS NOT NULL THEN ty.name END AS native_value_type"), windows=whole)
    add("partitions-before", between("partitions", old)[0], windows=whole)
    operations = [sql for sql in new["index-operations"] if "dm_db_index_operational_stats" in sql]
    found["operations"] = [call(operations[0 if year > 2017 else 1], (TOP,))]
    return found
