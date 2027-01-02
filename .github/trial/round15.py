"""Statistics and columns in parts of 200 tables, asked in cheaper ways. With 10,000 tables SQL Server 2022 reads 346,000 pages for a part of the
statistics, with 2,000 only 76,000, so the plan depends on the size. Here the names of a table are set aside once instead of being joined to each row."""
import json, re
from pathlib import Path
import importlib.util
def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py")); found = importlib.util.module_from_spec(spec); spec.loader.exec_module(found); return found
call = module("round2").call
SAME_AS, BESIDE_A_CHANGE, OVERLOADED_PLANS = {}, [], True
TOP = 10001
BOUNDS = "BETWEEN CONVERT(int,@P2) AND CONVERT(int,@P3)"
SMALL = "OPTION(MAXDOP 1,LOOP JOIN,OPTIMIZE FOR(@every=1))"
FOUND = {}
def prepare(server, size, year):
    FOUND["partitioned"] = int(server.value("SELECT TOP (1) object_id FROM sys.dm_db_partition_stats WHERE OBJECTPROPERTY(object_id,'IsUserTable') = 1 GROUP BY object_id ORDER BY COUNT(*) DESC", database="measured"))

def one(text, old, new):
    assert text.count(old) == 1, (text.count(old), old[:200])
    return text.replace(old, new)

NAMED = f"""DECLARE @every bigint=9223372036854775807;
DECLARE @listed TABLE(object_id int NOT NULL PRIMARY KEY,create_date datetime NOT NULL,modify_date datetime NOT NULL,schema_name sysname NOT NULL,name sysname NOT NULL,is_memory_optimized bit NULL);
INSERT @listed SELECT TOP (@every) t.object_id,t.create_date,t.modify_date,s.name,t.name,t.is_memory_optimized
 FROM sys.tables t JOIN sys.schemas s ON s.schema_id=t.schema_id WHERE t.is_ms_shipped=0 AND t.object_id {BOUNDS} {SMALL};
"""
TYPES = f"""DECLARE @types TABLE(user_type_id int NOT NULL PRIMARY KEY,schema_name sysname NOT NULL,name sysname NOT NULL);
INSERT @types SELECT TOP (@every) ty.user_type_id,ts.name,ty.name FROM sys.types ty JOIN sys.schemas ts ON ts.schema_id=ty.schema_id {SMALL};
"""
COUNTED = f"""DECLARE @named TABLE(object_id int NOT NULL,stats_id int NOT NULL,name nvarchar(128) NULL,auto_created bit NULL,user_created bit NULL,no_recompute bit NULL,PRIMARY KEY(object_id,stats_id));
INSERT @named SELECT TOP (@every) st.object_id,st.stats_id,st.name,st.auto_created,st.user_created,st.no_recompute
 FROM @listed k JOIN sys.stats st ON st.object_id=k.object_id AND st.is_temporary=0 {SMALL};
"""

def variants(numbers, year, base, columns):
    new = json.loads(Path(__file__).with_name("statements-now.json").read_text())
    between = lambda name: [sql for sql in new["mssql." + name] if BOUNDS in sql][0]
    found = {}
    at = numbers.index(FOUND["partitioned"]); at = max(50, min(len(numbers) - 200, at - 100))
    windows = [(numbers[0], numbers[49])] + [(numbers[50 + more], numbers[249 + more]) for more in (0, 200)] + [(numbers[at], numbers[at + 199])]
    def add(name, sql, same=None):
        found[name] = [call(sql, (TOP, first, last)) for first, last in windows]
        if same: SAME_AS[name] = same
    # Statistics
    today = between("statistics"); add("statistics-today", today)
    final = today[today.rindex("\nSELECT TOP (@P1) DB_ID()") + 1:]
    joins = "FROM @listed k JOIN sys.tables t ON t.object_id=k.object_id JOIN sys.schemas s ON s.schema_id=t.schema_id\n"
    short = one(final, joins, "FROM @listed t\n").replace("st.object_id=k.object_id", "st.object_id=t.object_id").replace("s.name AS schema_name", "t.schema_name").replace("ORDER BY k.object_id", "ORDER BY t.object_id")
    add("statistics-named", NAMED + short, "statistics-today")
    add("statistics-named-ordered", NAMED + one(short, "LOOP JOIN,", "LOOP JOIN,FORCE ORDER,"), "statistics-today")
    # Setting the statistics aside too read 223,000 pages instead of 33,000, and in that order 1.5 million (53185970218). So these are gone.
    # Columns
    today = between("columns"); add("columns-today", today)
    # With the names set aside they read as much as before, and in a forced order 77 million pages. So these are gone.
    # Indexes: the same jump on 2022, from 74,000 pages for 2,300 rows to 294,000.
    at = {2017: 0, 2019: 0, 2022: 1, 2025: 2}[int(year)]
    today = [sql for sql in new["mssql.indexes"] if f" {BOUNDS}" in sql][at]; add("indexes-today", today)
    listed = re.search(r"DECLARE @listed TABLE.*?;\nINSERT @listed .*?;\n", today, re.S)[0]
    its = (f"""DECLARE @listed TABLE(object_id int NOT NULL PRIMARY KEY,create_date datetime NOT NULL,modify_date datetime NOT NULL,schema_name sysname NOT NULL,name sysname NOT NULL,type char(2) NOT NULL,is_memory_optimized bit NULL);
INSERT @listed SELECT TOP (@every) o.object_id,o.create_date,o.modify_date,s.name,o.name,o.type,nt.is_memory_optimized
 FROM sys.objects o JOIN sys.schemas s ON s.schema_id=o.schema_id LEFT JOIN sys.tables nt ON nt.object_id=o.object_id
 WHERE o.is_ms_shipped=0 AND o.type IN('U','V') AND o.object_id {BOUNDS} {SMALL};
""")
    start = today.rindex("\nSELECT TOP (@P1) DB_ID()") + 1
    head, final = one(today[:start], listed, its), today[start:]
    final = one(final, "FROM @listed k JOIN sys.objects o ON o.object_id=k.object_id JOIN sys.schemas s ON s.schema_id=o.schema_id\n", "FROM @listed o\n")
    final = one(final, "LEFT JOIN sys.tables native_table ON native_table.object_id=k.object_id\n", "")
    final = final.replace("native_table.is_memory_optimized", "o.is_memory_optimized").replace("s.name AS schema_name", "o.schema_name").replace("k.object_id", "o.object_id")
    add("indexes-named", head + final, "indexes-today")
    # Their columns in the order of their key, read once for all of them.
    own = re.search(r"ISNULL\(\(SELECT TOP\(1025\) (.*?)\n  FROM sys\.index_columns ic JOIN sys\.columns c .*? FOR JSON PATH,INCLUDE_NULL_VALUES\),N'\[\]'\) AS index_columns", final, re.S)
    sources = [part.strip() for part in re.sub(r"\s+", " ", own[1]).split(",")]
    names = [part.rsplit(" AS ", 1)[1] if " AS " in part else part.split(".")[-1] for part in sources]
    kinds = {"index_column_id": "int NOT NULL", "column_id": "int NULL", "name": "sysname NULL", "key_ordinal": "tinyint NULL", "descending": "bit NULL", "included": "bit NULL"}
    aside = (f"DECLARE @column TABLE(object_id int NOT NULL,index_id int NOT NULL,{','.join(f'{name} ' + kinds.get(name, 'int NULL') for name in names)},PRIMARY KEY(object_id,index_id,index_column_id));\n"
             f"INSERT @column SELECT TOP (@every) ic.object_id,ic.index_id,{','.join(part.rsplit(' AS ', 1)[0] for part in sources)}\n"
             f" FROM @listed k JOIN sys.index_columns ic ON ic.object_id=k.object_id JOIN sys.columns c ON c.object_id=ic.object_id AND c.column_id=ic.column_id {SMALL};\n")
    from_aside = ("ISNULL((SELECT TOP(1025) " + ",".join("ic." + name for name in names) + "\n  FROM @column ic"
                  " WHERE ic.object_id=i.object_id AND ic.index_id=i.index_id ORDER BY ic.index_column_id FOR JSON PATH,INCLUDE_NULL_VALUES),N'[]') AS index_columns")
    add("indexes-columns-aside", head + aside + one(final, own[0], from_aside), "indexes-today")
    add("indexes-without-columns", head + one(final, own[0], "N'[]' AS index_columns"))
    return found
