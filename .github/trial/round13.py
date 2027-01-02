"""Which kinds of rebuild keep the row of an index in sys.dm_db_index_usage_stats, and which start a new one. Also of the clustered index and the heap."""
SAME_AS = {}
WRITE = "SET NOCOUNT ON; DECLARE @i int=0; WHILE @i<{n} BEGIN INSERT dbo.{t}(id,part,name) SELECT ISNULL(MAX(id),0)+1, (ISNULL(MAX(id),0)+1)%2+1, 'x' FROM dbo.{t}; SET @i+=1 END"
TABLES = ("grouped", "heaped", "parted")
MAKE = """CREATE PARTITION FUNCTION pf_lab(int) AS RANGE LEFT FOR VALUES (1); CREATE PARTITION SCHEME ps_lab AS PARTITION pf_lab ALL TO ([PRIMARY]);
CREATE TABLE dbo.grouped(id int NOT NULL CONSTRAINT pk_grouped PRIMARY KEY CLUSTERED, part int NOT NULL, name varchar(20)); CREATE INDEX ix ON dbo.grouped(name);
CREATE TABLE dbo.heaped(id int NOT NULL, part int NOT NULL, name varchar(20)); CREATE INDEX ix ON dbo.heaped(name);
CREATE TABLE dbo.parted(id int NOT NULL, part int NOT NULL, name varchar(20), CONSTRAINT pk_parted PRIMARY KEY CLUSTERED(id,part)) ON ps_lab(part); CREATE INDEX ix ON dbo.parted(name) ON ps_lab(part);"""
STEPS = [
    ("the index, offline", "ALTER INDEX ix ON dbo.{t} REBUILD", TABLES),
    ("the index, ONLINE", "ALTER INDEX ix ON dbo.{t} REBUILD WITH (ONLINE=ON)", TABLES),
    ("the index, RESUMABLE", "ALTER INDEX ix ON dbo.{t} REBUILD WITH (ONLINE=ON, RESUMABLE=ON)", ("grouped", "heaped")),
    ("the index, compressed", "ALTER INDEX ix ON dbo.{t} REBUILD WITH (DATA_COMPRESSION=PAGE)", TABLES),
    ("one partition of the index", "ALTER INDEX ix ON dbo.{t} REBUILD PARTITION=1", ("parted",)),
    ("one partition of the index, ONLINE", "ALTER INDEX ix ON dbo.{t} REBUILD PARTITION=1 WITH (ONLINE=ON)", ("parted",)),
    ("one partition of the clustered index", "ALTER INDEX pk_parted ON dbo.{t} REBUILD PARTITION=1", ("parted",)),
    ("all indexes", "ALTER INDEX ALL ON dbo.{t} REBUILD", TABLES),
    ("the clustered index", "ALTER INDEX pk_{t} ON dbo.{t} REBUILD", ("grouped", "parted")),
    ("the clustered index, ONLINE", "ALTER INDEX pk_{t} ON dbo.{t} REBUILD WITH (ONLINE=ON)", ("grouped", "parted")),
    ("the table", "ALTER TABLE dbo.{t} REBUILD", TABLES),
    ("the table, ONLINE", "ALTER TABLE dbo.{t} REBUILD WITH (ONLINE=ON)", TABLES),
    ("one partition of the table", "ALTER TABLE dbo.{t} REBUILD PARTITION=1", ("parted",)),
    ("reorganize", "ALTER INDEX ix ON dbo.{t} REORGANIZE", TABLES),
    ("disable and rebuild", "ALTER INDEX ix ON dbo.{t} DISABLE; ALTER INDEX ix ON dbo.{t} REBUILD", TABLES),
    ("truncate", "TRUNCATE TABLE dbo.{t}", TABLES),
    ("another index comes", "CREATE INDEX ix_other ON dbo.{t}(part)", TABLES),
    ("another index goes", "DROP INDEX ix_other ON dbo.{t}", TABLES),
    ("a wider column", "ALTER TABLE dbo.{t} ALTER COLUMN name varchar(40)", TABLES),
    ("DROP_EXISTING, the same", "CREATE INDEX ix ON dbo.{t}(name) WITH (DROP_EXISTING=ON)", TABLES),
    ("DROP_EXISTING, ONLINE", "CREATE INDEX ix ON dbo.{t}(name) WITH (DROP_EXISTING=ON, ONLINE=ON)", TABLES),
    ("DROP_EXISTING, other columns", "CREATE INDEX ix ON dbo.{t}(name,part) WITH (DROP_EXISTING=ON)", TABLES),
    ("drop and create", "DROP INDEX ix ON dbo.{t}; CREATE INDEX ix ON dbo.{t}(name)", TABLES),
    ("the primary key goes and comes back", "ALTER TABLE dbo.{t} DROP CONSTRAINT pk_{t}; ALTER TABLE dbo.{t} ADD CONSTRAINT pk_{t} PRIMARY KEY CLUSTERED(id)", ("grouped",)),
    ("offline and online again", "", ("grouped",)),
]
SEEN = """SET NOCOUNT ON; SELECT CONCAT('SEEN ',i.index_id,':',ISNULL(CONVERT(varchar(20),us.user_updates),'no row'),'/',us.user_seeks,'/',us.user_scans,' ') FROM sys.indexes i
 LEFT JOIN sys.dm_db_index_usage_stats us ON us.database_id=DB_ID() AND us.object_id=i.object_id AND us.index_id=i.index_id WHERE i.object_id=OBJECT_ID('dbo.{t}') ORDER BY i.index_id;
SELECT CONCAT('SEEN changed ',CONVERT(varchar(30),modify_date,126)) FROM sys.objects WHERE object_id=OBJECT_ID('dbo.{t}')"""

def prepare(server, size, year):
    sql = lambda text: server.sql(text, database="measured")
    seen = lambda t: " ".join(line[5:].strip() for line in sql(SEEN.format(t=t)).splitlines() if line.startswith("SEEN"))
    sql(MAKE)
    for what, step, tables in STEPS:
        for t in tables:
            try:
                sql(WRITE.format(n=7, t=t))
                if t != "parted": sql(f"SELECT COUNT(*) FROM dbo.{t} WITH (INDEX(ix)) WHERE name='none'")
                before = seen(t)
                if step: sql(step.format(t=t))
                else: server.sql("ALTER DATABASE measured SET OFFLINE WITH ROLLBACK IMMEDIATE; ALTER DATABASE measured SET ONLINE", database="master")
                after = seen(t); sql(WRITE.format(n=2, t=t)); print(f"REBUILT {what} | {t}\n   before {before}\n   after  {after}\n   and two writes {seen(t)}", flush=True)
            except Exception as problem: print(f"REBUILT {what} | {t}: PROBLEM {str(problem)[-300:]}", flush=True)

def variants(numbers, year, base, columns): return {"nothing": ["SELECT /* culprit */ 1"]}
