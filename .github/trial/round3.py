"""The statements of the code as they will run, and other ways for the boundaries and the counters of the indexes."""
import json, re
from pathlib import Path
import importlib.util
spec = importlib.util.spec_from_file_location("round2", Path(__file__).with_name("round2.py")); before = importlib.util.module_from_spec(spec); spec.loader.exec_module(before)
call, parts, W = before.call, before.parts, before.W
SAME_AS, BESIDE_A_CHANGE, OVERLOADED_PLANS = {}, [], True
TOP = 10001

def variants(numbers, year, base, columns):
    new = {name.removeprefix("mssql."): sqls for name, sqls in json.loads(Path(__file__).with_name("new-statements.json").read_text()).items()}
    found = {}
    def add(name, sql, same=None, windows=None, beside=False, before_it=()):
        found[name] = [*before_it, *(call(sql, (TOP, first, last)) for first, last in windows or parts(numbers))]
        if same: SAME_AS[name] = same
        if beside: BESIDE_A_CHANGE.append(name)
    def one(name, sql, values=(TOP,), same=None):
        found[name] = [call(sql, values)]
        if same: SAME_AS[name] = same
    between = lambda name: [sql for sql in new[name] if " BETWEEN CONVERT(int,@P2)" in sql]
    # The layouts stand in the order of the releases that have a column more.
    release = {2017: 0, 2019: 0, 2022: 1, 2025: 1}[year]
    add("tables", between("tables")[release], beside=True)
    one("tables-layout", new["tables"][-1], ())
    release = {2017: 0, 2019: 0, 2022: 1, 2025: 2}[year]
    used, sized = between("indexes")[:3], between("indexes")[3:]
    add("indexes", used[release], beside=True)
    add("indexes-without-use", sized[release])
    one("indexes-layout", new["indexes"][-2], ())
    for name in ("statistics", "columns", "foreign-keys", "check-constraints", "triggers"):
        add(name, between(name)[0], beside=True)
        today = base[name][10]
        SAME = {"columns", "foreign-keys", "check-constraints", "triggers"}
        if name in SAME: add(f"{name}-today", today); SAME_AS[name] = f"{name}-today"
    one("missing-indexes", new["missing-indexes"][0])
    whole = [(-2147483648, 2147483647)]
    boundaries = between("partitions")[0]
    add("partitions-whole-today", base["partitions"][10], windows=whole)
    add("partitions-whole", boundaries, windows=whole)
    short = re.search(r"DATALENGTH\(display\.value\) AS boundary_bytes, CASE WHEN DATALENGTH\(display\.value\)<=(\d+) THEN display\.value END AS boundary_value", boundaries)
    applied = boundaries.replace(short[0], f"""CASE WHEN few.is_short=1 THEN DATALENGTH(few.value) ELSE DATALENGTH(display.value) END AS boundary_bytes,
 CASE WHEN few.is_short=1 THEN few.value WHEN DATALENGTH(display.value)<={short[1]} THEN display.value END AS boundary_value""")
    FEW = """CROSS APPLY(SELECT CASE WHEN DATALENGTH(prv.value)<=1000 THEN 1 ELSE 0 END AS is_short,
 CASE WHEN DATALENGTH(prv.value)>1000 THEN NULL WHEN CONVERT(nvarchar(128),SQL_VARIANT_PROPERTY(prv.value,'BaseType')) IN(N'binary',N'varbinary') THEN CONVERT(nvarchar(4000),CONVERT(varbinary(1000),prv.value),1)
 ELSE CAST(N'N'''+REPLACE(CONVERT(nvarchar(1000),prv.value,126),N'''',N'''''')+N'''' AS nvarchar(4000)) END AS value) few
"""
    at = applied.index("CROSS APPLY(SELECT CONVERT(varbinary(max)")
    add("partitions-short", applied[:at] + FEW + applied[at:], "partitions-whole", whole)
    plain = re.sub(r"DATALENGTH\(display\.value\) AS boundary_bytes, .*? AS boundary_value", "prv.value AS boundary_value", boundaries)
    add("partitions-plain", plain, windows=whole)
    few_names = re.sub(r"CONVERT\(nvarchar\(128\),SQL_VARIANT_PROPERTY\(prv\.value,'BaseType'\)\) AS native_value_type,", "", plain)
    add("partitions-plainer", few_names, windows=whole)
    # The counters, with the limit that the read has.
    from_round2 = before.variants(numbers, year, base, columns)
    for name in ("operations-today", "operations-loop", "operations-loop-forced", "operations-loop-waited", "operations-loop-names"):
        found[name] = [request.replace(f"@P1={before.EVERY}", f"@P1={TOP}") for request in from_round2[name]]
    return found
