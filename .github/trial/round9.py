"""The sequences and identity columns with each value read once, and the facts about tempdb by themselves."""
import json
from pathlib import Path
SAME_AS, OVERLOADED_PLANS = {}, True
read = lambda file: {name.removeprefix("mssql."): sqls for name, sqls in json.loads(Path(__file__).with_name(file).read_text()).items()}
def one(text, old, new):
    assert text.count(old) == 1, (text.count(old), old[:200])
    return text.replace(old, new)
def call(sql, values):
    quoted = "N'" + sql.replace("'", "''") + "'"
    if not values: return f"EXEC sys.sp_executesql {quoted}"
    names = [f"@P{at + 1}" for at in range(len(values))]
    return f"EXEC sys.sp_executesql {quoted}, N'{','.join(name + ' bigint' for name in names)}', {','.join(f'{name}={value}' for name, value in zip(names, values))}"

def variants(numbers, year, base, columns):
    new, found = read("new-statements.json"), {}
    def add(name, sql, same=None, values=()):
        found[name] = [call(sql, values)]
        if same: SAME_AS[name] = same
    today = new["operational"][19]; top = (101,)
    add("sequences-today", today, values=top)
    # The values are set aside as they are. What is left of them is worked out from the small table.
    share = today[today.index("SELECT TOP (@every) ISNULL("):today.index(",native_id,name,table_name,current_value,step,min_value,max_value,cycles,allocated\nFROM (")]
    share = share.removeprefix("SELECT TOP (@every) ")
    once = one(today, "TABLE(part_left float NOT NULL,place int IDENTITY,", "TABLE(place int IDENTITY PRIMARY KEY,")
    once = one(once, "allocated int NOT NULL,PRIMARY KEY(part_left,place));", "allocated int NOT NULL);")
    once = one(once, "INSERT @sequences(part_left,", "INSERT @sequences("); once = one(once, share + ",", "")
    once = one(once, "@all AS all_sequences FROM @sequences ORDER BY part_left,place OPTION(MAXDOP 1)",
               f"@all AS all_sequences FROM (SELECT *,{share} AS part_left FROM @sequences) q ORDER BY part_left,place OPTION(MAXDOP 1,OPTIMIZE FOR(@P1=100))")
    add("sequences-once", once, "sequences-today", top)
    objects = one(once, "JOIN sys.tables t ON t.object_id = c.object_id", "JOIN sys.objects t ON t.object_id = c.object_id AND t.type='U'")
    add("sequences-once-objects", objects, "sequences-today", top)
    add("sequences-objects", one(today, "JOIN sys.tables t ON t.object_id = c.object_id", "JOIN sys.objects t ON t.object_id = c.object_id AND t.type='U'"), "sequences-today", top)
    apart = objects.replace(" UNION ALL\n SELECT CONCAT('identity:'", ") AS listed OPTION(LOOP JOIN,MAXDOP 1,OPTIMIZE FOR(@every=1));\nINSERT @sequences(native_id,name,table_name,current_value,step,min_value,max_value,cycles,allocated)\nSELECT TOP (@every) native_id,name,table_name,current_value,step,min_value,max_value,cycles,allocated FROM (SELECT CONCAT('identity:'")
    apart = one(apart, "SELECT CONCAT('identity:',c.object_id,':',c.column_id),s.name + '.' + t.name + '.' + c.name, s.name + '.' + t.name,\n CONVERT(nvarchar(40), c.last_value), CONVERT(nvarchar(40), c.increment_value),",
                "SELECT CONCAT('identity:',c.object_id,':',c.column_id) AS native_id,s.name + '.' + t.name + '.' + c.name AS name, s.name + '.' + t.name AS table_name,\n CONVERT(nvarchar(40), c.last_value) AS current_value, CONVERT(nvarchar(40), c.increment_value) AS step,")
    apart = one(apart, "REPLICATE('9', c.precision) WHEN 'decimal' THEN '-' + REPLICATE('9', c.precision) END,", "REPLICATE('9', c.precision) WHEN 'decimal' THEN '-' + REPLICATE('9', c.precision) END AS min_value,")
    apart = one(apart, "WHEN 'decimal' THEN REPLICATE('9', c.precision) END,\n 0, 1 FROM", "WHEN 'decimal' THEN REPLICATE('9', c.precision) END AS max_value,\n 0 AS cycles, 1 AS allocated FROM")
    add("sequences-apart", apart, "sequences-today", top)
    # Which part of it is the value, and which the names.
    add("identity-values", "SELECT COUNT(c.last_value) FROM sys.identity_columns c OPTION(MAXDOP 1)")
    add("identity-columns", "SELECT COUNT(c.column_id) FROM sys.identity_columns c OPTION(MAXDOP 1)")
    facts = new["shared-operational"][5]
    add("tempdb-today", facts)
    system = facts.replace("FROM tempdb.sys.all_columns", "FROM sys.system_columns").replace("FROM sys.all_columns", "FROM sys.system_columns").replace("N'tempdb.sys.", "N'sys.")
    add("tempdb-system", system, "tempdb-today")
    at = facts.index(" (SELECT COUNT(*) FROM tempdb.sys.all_columns"); end = facts.index("\n OPTION(")
    names = [("usage_columns", "sys.dm_db_log_space_usage", "N'database_id',N'total_log_size_in_bytes',N'used_log_space_in_bytes'"), ("file_columns", "sys.database_files", "N'type',N'size',N'max_size',N'growth'"), ("reuse_columns", "sys.databases", "N'log_reuse_wait_desc'")]
    aside = "DECLARE @found int;\n".replace("@found int", ",".join(f"@{name} int" for name, _, _ in names))
    aside += "".join(f"SELECT @{name}=COUNT(*) FROM sys.system_columns WHERE object_id=OBJECT_ID(N'{view}') AND name IN({wanted}) OPTION(MAXDOP 1);\n" for name, view, wanted in names)
    add("tempdb-aside", aside + facts[:at] + ",\n".join(f" @{name} AS {name}" for name, _, _ in names) + facts[end:], "tempdb-today")
    return found
