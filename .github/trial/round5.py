"""What each statement of the page waits, the compiler's queue and the operational reads costs by itself, and shorter ways to ask the slow ones."""
import json, re
from pathlib import Path
import importlib.util
spec = importlib.util.spec_from_file_location("round2", Path(__file__).with_name("round2.py")); before = importlib.util.module_from_spec(spec); spec.loader.exec_module(before)
SAME_AS = {}; OVERLOADED_PLANS = True; FOUND = {}

def prepare(server, size, year):
    row = server.value("SELECT TOP (1) CONCAT(DB_ID(),' ',p.object_id,' ',p.index_id,' ',p.partition_number,' ',p.partition_id) FROM sys.partitions p JOIN sys.tables t ON t.object_id=p.object_id WHERE p.index_id=1 ORDER BY p.rows DESC", database="measured").split()
    FOUND["index"] = [int(n) for n in row]
    print("identity columns", server.value("SELECT CONCAT(COUNT(*),' with a value ',COUNT(last_value)) FROM sys.identity_columns", database="measured"), flush=True)

def asked(sql, values=()):
    """As the driver sends it. A number is a bigint and a text a varchar."""
    quoted = "N'" + sql.replace("'", "''") + "'"
    if not values: return f"EXEC sys.sp_executesql {quoted}"
    named = [(f"@P{at + 1}", value) for at, value in enumerate(values)]
    return (f"EXEC sys.sp_executesql {quoted}, N'" + ",".join(f"{name} {'varchar(8000)' if isinstance(value, str) else 'bigint'}" for name, value in named) + "', "
            + ",".join(f"{name}=" + ("'" + value.replace("'", "''") + "'" if isinstance(value, str) else str(value)) for name, value in named))

COMPATIBLE = "(SELECT compatibility_level FROM sys.databases WHERE name=@culprit_catalog_current_name) AS compatibility_level"
RECOVERY = "LEFT JOIN sys.database_recovery_status recovery ON recovery.database_id=sd.database_id"
ONCE = """DECLARE @level tinyint,@id int,@name sysname,@created datetime;
SELECT @level=compatibility_level,@id=database_id,@name=name,@created=create_date FROM sys.databases WHERE name=@culprit_catalog_current_name OPTION(MAXDOP 1);
"""
def once(sql):
    """Looks the database up first, by itself."""
    found = sql.replace(COMPATIBLE, "@level AS compatibility_level").replace("FROM sys.databases sd LEFT JOIN", "FROM (SELECT @id AS database_id,@name AS name,@created AS create_date WHERE @id IS NOT NULL) sd LEFT JOIN").replace("WHERE sd.name=@culprit_catalog_current_name", "")
    assert found != sql
    at = found.index("DECLARE /* culprit */ @at datetime2"); return found[:at] + ONCE + found[at:]
APART = """DECLARE @file_guid uniqueidentifier,@create_lsn numeric(25,0),@database_guid uniqueidentifier,@fork uniqueidentifier;
SELECT @file_guid=file_guid,@create_lsn=create_lsn FROM sys.database_files WHERE file_id=1 AND type=0 OPTION(MAXDOP 1);
SELECT @database_guid=database_guid,@fork=recovery_fork_guid FROM sys.database_recovery_status WHERE database_id=@id OPTION(MAXDOP 1);
"""
def apart(sql):
    found = once(sql).replace("LEFT JOIN sys.database_files df ON df.file_id=1 AND df.type=0", "").replace(RECOVERY, "")
    found = found.replace("df.file_guid", "@file_guid").replace("df.create_lsn", "@create_lsn").replace("recovery.database_guid", "@database_guid").replace("recovery.recovery_fork_guid", "@fork")
    at = found.index("DECLARE /* culprit */ @at datetime2"); return found[:at] + APART + found[at:]
LATE_NAMES = """DECLARE /* culprit */ @every bigint=9223372036854775807;
DECLARE @sequences TABLE(part_left float NOT NULL,place int IDENTITY,object_id int NOT NULL,column_id int NOT NULL,current_value nvarchar(40) NULL,step nvarchar(40) NULL,min_value nvarchar(40) NULL,max_value nvarchar(40) NULL,
 cycles int NOT NULL,PRIMARY KEY(part_left,place));
INSERT @sequences(part_left,object_id,column_id,current_value,step,min_value,max_value,cycles)
SELECT TOP (@every) ISNULL(CASE WHEN cycles=1 THEN NULL WHEN LEFT(step,1)='-' THEN CONVERT(float,current_value)-CONVERT(float,min_value)
 ELSE CONVERT(float,max_value)-CONVERT(float,current_value) END/NULLIF(CONVERT(float,max_value)-CONVERT(float,min_value),0),2),object_id,column_id,current_value,step,min_value,max_value,cycles
FROM (SELECT q.object_id,0 AS column_id,CONVERT(nvarchar(40), q.current_value) AS current_value, CONVERT(nvarchar(40), q.increment) AS step,
 CONVERT(nvarchar(40), q.minimum_value) AS min_value, CONVERT(nvarchar(40), q.maximum_value) AS max_value,CAST(q.is_cycling AS int) AS cycles
 FROM sys.sequences q WHERE q.current_value IS NOT NULL
 UNION ALL
 SELECT c.object_id,c.column_id,CONVERT(nvarchar(40), c.last_value), CONVERT(nvarchar(40), c.increment_value),
 CASE TYPE_NAME(c.system_type_id) WHEN 'tinyint' THEN '0' WHEN 'smallint' THEN '-32768' WHEN 'int' THEN '-2147483648' WHEN 'bigint' THEN '-9223372036854775808' WHEN 'numeric' THEN '-' + REPLICATE('9', c.precision) WHEN 'decimal' THEN '-' + REPLICATE('9', c.precision) END,
 CASE TYPE_NAME(c.system_type_id) WHEN 'tinyint' THEN '255' WHEN 'smallint' THEN '32767' WHEN 'int' THEN '2147483647' WHEN 'bigint' THEN '9223372036854775807' WHEN 'numeric' THEN REPLICATE('9', c.precision) WHEN 'decimal' THEN REPLICATE('9', c.precision) END,
 0 FROM sys.identity_columns c JOIN sys.objects t ON t.object_id = c.object_id AND t.type='U' AND t.is_ms_shipped = 0 WHERE c.last_value IS NOT NULL) AS listed OPTION(LOOP JOIN,MAXDOP 1,OPTIMIZE FOR(@every=1));
DECLARE @all bigint=(SELECT COUNT_BIG(*) FROM @sequences);
SELECT TOP (@P1) CASE WHEN v.column_id=0 THEN CONCAT('sequence:',v.object_id) ELSE CONCAT('identity:',v.object_id,':',v.column_id) END AS native_id,
 CASE WHEN v.column_id=0 THEN s.name+'.'+o.name ELSE s.name+'.'+o.name+'.'+c.name END AS name,CASE WHEN v.column_id>0 THEN s.name+'.'+o.name END AS table_name,
 current_value,step,min_value,max_value,cycles,1 AS allocated,@all AS all_sequences
FROM @sequences v JOIN sys.objects o ON o.object_id=v.object_id JOIN sys.schemas s ON s.schema_id=o.schema_id LEFT JOIN sys.columns c ON c.object_id=v.object_id AND c.column_id=v.column_id
ORDER BY v.part_left,v.place OPTION(MAXDOP 1,LOOP JOIN,NO_PERFORMANCE_SPOOL,OPTIMIZE FOR(@P1=100))"""

def variants(numbers, year, base, columns):
    new = {name.removeprefix("mssql."): sqls for name, sqls in json.loads(Path(__file__).with_name("new-statements.json").read_text()).items()}
    page, tempdb, compiler = new["focused-page-wait"], new["focused-shared-tempdb-page-wait"], new["focused-compiler-admission"]
    found = {}
    def add(name, sql, values=(), same=None):
        found[name] = [asked(sql, values)]
        if same: SAME_AS[name] = same
    PAGES = "    2    1        100"; HERE = f"{FOUND['index'][0]:5d}{1:5d}{100:11d}"
    add("identity", page[0]); add("epoch", page[1])
    proof = page[10]
    add("proof-today", proof, (1,))
    row = proof[proof.index("DECLARE /* culprit */ @culprit_catalog_current_id"):]
    add("proof-row", row, (1,))
    add("proof-once", once(row), (1,))
    add("proof-apart", apart(row), (1,))
    add("proof-without-recovery", row.replace(RECOVERY, "").replace("recovery.database_guid", "NULL").replace("recovery.recovery_fork_guid", "NULL"), (1,))
    add("only-databases", "DECLARE @n sysname=DB_NAME(); SELECT /* culprit */ compatibility_level,database_id,name,create_date FROM sys.databases WHERE name=@n OPTION(MAXDOP 1)")
    add("only-databases-by-number", "DECLARE @n int=DB_ID(); SELECT /* culprit */ compatibility_level,database_id,name,create_date FROM sys.databases WHERE database_id=@n OPTION(MAXDOP 1)")
    add("only-recovery", "DECLARE @n int=DB_ID(); SELECT /* culprit */ database_guid,recovery_fork_guid FROM sys.database_recovery_status WHERE database_id=@n OPTION(MAXDOP 1)")
    add("first-row", page[2], (1,))
    for at in (4, 5, 6, 7): add(f"frame-{at}", page[at], (1, 51, 0, 1))
    def level(sql): return sql.replace(COMPATIBLE, "@level AS compatibility_level").replace("DECLARE /* culprit */ @at datetime2", "DECLARE @level tinyint; SELECT @level=compatibility_level FROM sys.databases WHERE name=@culprit_catalog_current_name OPTION(MAXDOP 1);\nDECLARE /* culprit */ @at datetime2", 1)
    add("frame-5-level", level(page[5]), (1, 51, 0, 1))
    add("frame-5-no-level", page[5].replace(COMPATIBLE, "0 AS compatibility_level"), (1, 51, 0, 1))
    add("checks", page[8], (HERE,))
    add("operations-columns", page[9])
    add("headers", page[11], (HERE,)); add("headers-tempdb", tempdb[7], (PAGES,)); add("headers-any", tempdb[11], (PAGES,))
    add("operations-of-one", page[13], FOUND["index"])
    add("tempdb-tables", tempdb[5], (PAGES,)); add("tempdb-proof", tempdb[6], (1, PAGES))
    add("gateways", compiler[8], (100,))
    for read, skip in (("operational", (0, 1, 2, 5, 7, 8, 15)), ("shared-operational", (0, 1, 2, 3, 11))):
        for at, sql in enumerate(new[read]):
            if at in skip or (at in (14, 15) and read == "shared-operational" and year < 2019): continue
            values = ((20, 20) if "@P2" in sql else (20,)) if "@P1" in sql else ()
            add(f"{read}-{at}", sql, values)
    add("sequences-late-names", LATE_NAMES, (20,), "operational-19")
    return found
