"""The counters of the indexes in parts of 500 tables, as the code sends them, beside one statement about all of them. The function costs the same
for one table as for all, so larger parts ask it less often."""
import json, re
from pathlib import Path
import importlib.util
def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py")); found = importlib.util.module_from_spec(spec); spec.loader.exec_module(found); return found
call = module("round2").call
SAME_AS, BESIDE_A_CHANGE, OVERLOADED_PLANS = {}, [], True
TOP = 10001
BETWEEN = "s.object_id BETWEEN CONVERT(int,@P2) AND CONVERT(int,@P3)"
FOUND = {}
def prepare(server, size, year):
    FOUND["partitioned"] = int(server.value("SELECT TOP (1) object_id FROM sys.dm_db_partition_stats WHERE OBJECTPROPERTY(object_id,'IsUserTable') = 1 GROUP BY object_id ORDER BY COUNT(*) DESC", database="measured"))

def for_this_release(sql, has):
    """Without the counters that this release doesn't have, as the code does it after its question which columns there are."""
    named = set(re.findall(r",([a-z_]+) bigint NULL", sql))
    for name in sorted(named - set(has)):
        sql = re.sub(rf",{name} bigint NULL\b", "", sql); sql = re.sub(rf",s\.{name}\b(?! AS)", "", sql)
        assert not re.search(rf"\b{name}\b", sql), (name, sql)
    return sql

def variants(numbers, year, base, columns):
    statements = json.loads(Path(__file__).with_name("statements-operations.json").read_text())["mssql.index-operations"]
    has = columns("dm_db_index_operational_stats"); sequential = "optimize_for_sequential_key" in columns("indexes")
    parts = [sql for sql in statements if BETWEEN in sql and ("i.optimize_for_sequential_key" in sql) == sequential]
    assert len(parts) == 1, len(parts)
    sql = for_this_release(parts[0], has)
    found = {}
    def add(name, text, windows, same=None):
        found[name] = [call(text, (TOP, first, last)) for first, last in windows]
        if same: SAME_AS[name] = same
    def of(size):
        at = numbers.index(FOUND["partitioned"]); at = max(50, min(len(numbers) - size, at - size // 2))
        return [(numbers[0], numbers[49])] + [(numbers[50 + more], numbers[49 + size + more]) for more in (0, size)] + [(numbers[at], numbers[at + size - 1])]
    add("operations-of-500", sql, of(500))
    add("operations-of-200", sql, of(200))
    add("operations-aside", sql, [(-2147483648, 2147483647)])
    return found
