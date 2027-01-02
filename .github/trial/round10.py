"""How a statement finds its rows in a small table variable without reading all of it each time. FORCESEEK isn't allowed there. Beside it the
counters of the indexes in parts."""
import json, re
from pathlib import Path
import importlib.util
def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py")); found = importlib.util.module_from_spec(spec); spec.loader.exec_module(found); return found
before = module("round2"); call, parts = before.call, before.parts
SAME_AS, BESIDE_A_CHANGE, OVERLOADED_PLANS = {}, [], True
TOP = 10001
read = lambda file: {name.removeprefix("mssql."): sqls for name, sqls in json.loads(Path(__file__).with_name(file).read_text()).items()}
BOUNDS = "BETWEEN CONVERT(int,@P2) AND CONVERT(int,@P3)"
SMALL = "OPTION(MAXDOP 1,LOOP JOIN,OPTIMIZE FOR(@every=1))"
ORDERED = "OPTION(MAXDOP 1,LOOP JOIN,FORCE ORDER,NO_PERFORMANCE_SPOOL,OPTIMIZE FOR(@P1=100))"

def one(text, old, new):
    assert text.count(old) == 1, (text.count(old), old[:200])
    return text.replace(old, new)

def json_of(order="kind,place,id"):
    """The partitions of an index as the text that FOR JSON makes, from the rows of its group."""
    kinds = {"data_compression": "number", "data_compression_description": "text", "xml_compression": "bit", "xml_compression_description": "text"}
    def value(name):
        if kinds[name] == "number": return f"CONVERT(varchar(3),{name})"
        if kinds[name] == "bit": return f"CASE {name} WHEN 1 THEN 'true' WHEN 0 THEN 'false' END"
        return f"'\"'+{name}+'\"'"
    fields = "+".join(f"',\"{name}\":'+ISNULL({value(name)},'null')" for name in kinds)
    return ("STRING_AGG(CASE WHEN kind=3 THEN CONVERT(nvarchar(max),CONCAT('{\"object_id\":',object_id,',\"index_id\":',index_id,',\"partition_id\":\"',id,'\",\"partition_number\":',place,"
            f"',\"hobt_id\":'+ISNULL('\"'+CONVERT(varchar(20),hobt_id)+'\"','null'),{fields},'}}')) END,N',') WITHIN GROUP(ORDER BY " + order + ")")

def grouped(sql, name):
    """Everything about an index in one table, read once in the order of its key."""
    listed = re.search(r"INSERT @listed .*?;\n", sql, re.S)[0]
    partition = re.search(r" FROM sys\.partitions cp WHERE .*?;\n", sql, re.S)[0]
    compression = re.search(r"cp\.hobt_id,(.*?)\n FROM sys\.partitions", sql, re.S)[1]
    start = sql.rindex("\nSELECT TOP (@P1) DB_ID()") + 1; final = sql[start:]
    table = """DECLARE @every bigint=9223372036854775807;
DECLARE @k TABLE(object_id int NOT NULL,index_id int NOT NULL,kind tinyint NOT NULL,place int NOT NULL,id bigint NOT NULL,
 row_count bigint NULL,reserved_pages bigint NULL,in_row_pages bigint NULL,lob_pages bigint NULL,overflow_pages bigint NULL,
 hobt_id bigint NULL,data_compression tinyint NULL,data_compression_description nvarchar(60) NULL,xml_compression bit NULL,xml_compression_description varchar(3) NULL,
 user_seeks bigint NULL,user_scans bigint NULL,user_lookups bigint NULL,user_updates bigint NULL,last_user_seek datetime NULL,last_user_scan datetime NULL,
 last_user_lookup datetime NULL,last_user_update datetime NULL,counted_since datetime NULL,PRIMARY KEY(object_id,index_id,kind,place,id));
"""
    if name == "indexes":
        table += f"""INSERT @k(object_id,index_id,kind,place,id) SELECT TOP (@every) i.object_id,i.index_id,0,0,0 FROM sys.objects o JOIN sys.indexes i ON i.object_id=o.object_id AND i.type>0 AND i.is_hypothetical=0
 WHERE o.is_ms_shipped=0 AND o.type IN('U','V') AND o.object_id {BOUNDS} {SMALL};
"""
    else:
        table += f"""INSERT @k(object_id,index_id,kind,place,id) SELECT TOP (@every) o.object_id,-1,0,0,0 FROM sys.objects o WHERE o.is_ms_shipped=0 AND o.type IN('U') AND o.object_id {BOUNDS} {SMALL};
"""
    table += f"""INSERT @k(object_id,index_id,kind,place,id,row_count,reserved_pages,in_row_pages,lob_pages,overflow_pages)
 SELECT TOP (@every) object_id,index_id,1,partition_number,partition_id,row_count,reserved_page_count,in_row_reserved_page_count,lob_reserved_page_count,row_overflow_reserved_page_count
 FROM sys.dm_db_partition_stats WHERE object_id {BOUNDS} {SMALL};
INSERT @k(object_id,index_id,kind,place,id,hobt_id,data_compression,data_compression_description,xml_compression,xml_compression_description)
 SELECT TOP (@every) cp.object_id,cp.index_id,3,cp.partition_number,cp.partition_id,cp.hobt_id,{compression}
{partition}"""
    if name == "indexes":
        usage = re.search(r"INSERT @usage SELECT TOP \(@every\) us\.object_id,us\.index_id,(.*?;\n)", sql, re.S)[1]
        table += f"""INSERT @k(object_id,index_id,kind,place,id,user_seeks,user_scans,user_lookups,user_updates,last_user_seek,last_user_scan,last_user_lookup,last_user_update,counted_since)
 SELECT TOP (@every) us.object_id,us.index_id,2,0,0,{usage}"""
        counters = ["user_seeks", "user_scans", "user_lookups", "user_updates", "last_user_seek", "last_user_scan", "last_user_lookup", "last_user_update", "counted_since"]
        group = (f"(SELECT object_id,index_id,SUM(CONVERT(decimal(38,0),reserved_pages))*8192 AS reserved_bytes,MAX(CASE WHEN kind=2 THEN 1 ELSE 0 END) AS counted,\n"
                 f" {','.join(f'MAX({c}) AS {c}' for c in counters)},\n {json_of()} AS partitions\n FROM @k GROUP BY object_id,index_id HAVING MIN(kind)=0) k")
        final = re.sub(r"ISNULL\(\(SELECT TOP\(65\) cp\.object_id.*?INCLUDE_NULL_VALUES\),N'\[\]'\) AS configuration_partitions", "N'['+ISNULL(k.partitions,N'')+N']' AS configuration_partitions", final, flags=re.S)
        final = one(final, "CASE WHEN us.object_id IS NULL THEN 0 ELSE 1 END AS usage_row_present", "k.counted AS usage_row_present").replace("us.", "k.")
        final = one(final, "CONVERT(varchar(40),p.reserved_bytes)", "CONVERT(varchar(40),k.reserved_bytes)")
        final = re.sub(r"LEFT JOIN @usage .*?\n", "", final); final = re.sub(r"OUTER APPLY\(SELECT SUM\(CONVERT.*?\) p\n", "", final)
        final = one(final, "JOIN sys.indexes i ON i.object_id=k.object_id AND i.type>0 AND i.is_hypothetical=0", "JOIN sys.indexes i ON i.object_id=k.object_id AND i.index_id=k.index_id AND i.type>0 AND i.is_hypothetical=0")
        final = one(final, "ORDER BY k.object_id ", "ORDER BY k.object_id,k.index_id ")
    else:
        table += "".join(re.findall(r"DECLARE @operation .*?INSERT @operation .*?;\n", sql, re.S))
        sums = re.search(r"OUTER APPLY\(SELECT (SUM\(CASE WHEN index_id IN \(0,1\).*?AS overflow_bytes)\n", final, re.S)[1]
        group = f"(SELECT object_id,{sums},\n {json_of('index_id,kind,place,id')} AS partitions\n FROM @k GROUP BY object_id HAVING MIN(kind)=0) k"
        final = re.sub(r"ISNULL\(\(SELECT TOP\(65\) cp\.object_id.*?INCLUDE_NULL_VALUES\),N'\[\]'\)", "N'['+ISNULL(k.partitions,N'')+N']'", final, flags=re.S)
        final = re.sub(r"OUTER APPLY\(SELECT SUM\(CASE WHEN index_id.*?\) p\n", "", final, flags=re.S).replace(",p.", ",k.")
    final = one(final, "FROM @listed k", f"FROM {group}")
    assert "@size" not in final and "@partition" not in final and "@usage" not in final, final
    return table + final

FOUND = {}
def prepare(server, size, year):
    """The table with the most partitions. The part that has it is the slowest one on a calm server."""
    FOUND["partitioned"] = int(server.value("SELECT TOP (1) object_id FROM sys.dm_db_partition_stats WHERE OBJECTPROPERTY(object_id,'IsUserTable') = 1 GROUP BY object_id ORDER BY COUNT(*) DESC", database="measured"))
    FOUND["size"] = size["name"]
    print("partitioned", FOUND, server.sql("SELECT TOP (8) CONCAT(object_id,' ',OBJECT_NAME(object_id),' ',COUNT(*)) FROM sys.dm_db_partition_stats GROUP BY object_id ORDER BY COUNT(*) DESC", database="measured"), flush=True)

SIZE_COLUMNS = ("row_count", "reserved_pages", "in_row_pages", "lob_pages", "overflow_pages")
def summed(sql, hints):
    """The sizes added up before they're set aside: one row for each index instead of one for each partition."""
    sql = one(sql, "DECLARE @size TABLE(object_id int NOT NULL,index_id int NOT NULL,partition_id bigint NOT NULL,row_count bigint NULL,", "DECLARE @size TABLE(object_id int NOT NULL,index_id int NOT NULL,row_count bigint NULL,")
    sql = one(sql, "overflow_pages bigint NULL,PRIMARY KEY(object_id,index_id,partition_id));", "overflow_pages bigint NULL,PRIMARY KEY(object_id,index_id));")
    sql = one(sql, "INSERT @size SELECT TOP (@every) p.object_id,p.index_id,p.partition_id,p.row_count,p.reserved_pages,p.in_row_pages,p.lob_pages,p.overflow_pages",
              "INSERT @size SELECT TOP (@every) p.object_id,p.index_id," + ",".join(f"SUM(p.{c})" for c in SIZE_COLUMNS))
    sql = one(sql, f" FROM sys.dm_db_partition_stats) p WHERE p.object_id {BOUNDS} {SMALL};", f" FROM sys.dm_db_partition_stats) p WHERE p.object_id {BOUNDS} GROUP BY p.object_id,p.index_id {SMALL[:-1]}{hints});")
    return sql

def variants(numbers, year, base, columns):
    new, old = read("new-statements.json"), read("statements-before-seek.json")
    found = {}
    at = numbers.index(FOUND["partitioned"]); at = max(50, min(len(numbers) - 200, at - 100))
    of_200 = [(numbers[0], numbers[49])] + [(numbers[50 + more], numbers[249 + more]) for more in (0, 200)] + [(numbers[at], numbers[at + 199])]
    def add(name, sql, same=None, windows=None):
        found[name] = [call(sql, (TOP, first, last)) for first, last in windows or of_200]
        if same: SAME_AS[name] = same
    between = lambda name, where=new: [sql for sql in where[name] if f" {BOUNDS}" in sql]
    later = {2017: 0, 2019: 0, 2022: 1, 2025: 1}[year]; last = {2017: 0, 2019: 0, 2022: 1, 2025: 2}[year]
    for name, at in (("tables", later), ("indexes", last)):
        sql = between(name)[at]; plain = sql.replace(" WITH(FORCESEEK)", "")
        def hint(text):
            text = text.replace("FROM @size WHERE object_id=", "FROM @size z WHERE z.object_id=").replace(" AND index_id=i.index_id) p", " AND z.index_id=i.index_id) p")
            aliases = ["z", "cp"] + (["us"] if name == "indexes" else [])
            return one(text, ORDERED, ORDERED[:-1] + "".join(f",TABLE HINT({alias},FORCESEEK)" for alias in aliases) + ")")
        kept = between(name, old)[at]
        add(f"{name}-before", kept)
        add(f"{name}-summed", summed(kept, ""), f"{name}-before")
        add(f"{name}-summed-hash", summed(kept, ",HASH GROUP"), f"{name}-before")
        add(f"{name}-ordered", plain, f"{name}-before")
        add(f"{name}-hinted", hint(plain), f"{name}-ordered")
        add(f"{name}-summed-hinted", hint(summed(plain, "")), f"{name}-ordered")
        add(f"{name}-grouped", grouped(sql, name), f"{name}-ordered")
    if FOUND["size"] == "large": return found
    has = columns("dm_db_index_operational_stats")
    today = [sql for sql in new["index-operations"] if "dm_db_index_operational_stats" in sql][0]
    today = re.sub(r"\bs\.([a-z_]+)", lambda m: m[0] if m[1] in has else f"CAST(NULL AS bigint) AS {m[1]}", today)
    if "optimize_for_sequential_key" not in columns("indexes"): today = today.replace("i.optimize_for_sequential_key", "CAST(NULL AS bit)")
    whole = [(-2147483648, 2147483647)]
    add("operations-today", today, windows=whole)
    counters = [name for name in re.findall(r"\bs\.([a-z_]+)", today[:today.index(" FROM sys.dm_db")]) if name not in ("database_id", "object_id", "index_id", "partition_number", "hobt_id")]
    aside = (f"DECLARE @every bigint=9223372036854775807;\nDECLARE @counted TABLE(database_id int NOT NULL,object_id int NOT NULL,index_id int NOT NULL,partition_number int NOT NULL,hobt_id bigint NOT NULL,"
             + ",".join(f"{name} bigint NULL" for name in counters) + ",PRIMARY KEY(object_id,index_id,partition_number,hobt_id));\n"
             f"INSERT @counted SELECT TOP (@every) DB_ID(),s.object_id,s.index_id,s.partition_number,s.hobt_id,{','.join('s.' + name for name in counters)}\n FROM sys.dm_db_index_operational_stats(DB_ID(),NULL,NULL,NULL) s WHERE s.object_id {BOUNDS} {SMALL};\n")
    rest = one(today, "sys.dm_db_index_operational_stats(DB_ID(),NULL,NULL,NULL) s", "@counted s").replace("FORCE ORDER)", "FORCE ORDER,OPTIMIZE FOR(@P1=100))")
    rest = one(rest, " OPTION(", " ORDER BY s.object_id,s.index_id OPTION(")
    add("operations-in-parts", aside + rest)
    add("operations-aside", aside + rest, "operations-today", whole)
    return found
