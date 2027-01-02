"""What the table's date in UTC costs in the statement about the indexes, at 200 tables a part."""
import json
from pathlib import Path
import importlib.util
spec = importlib.util.spec_from_file_location("round2", Path(__file__).with_name("round2.py")); before = importlib.util.module_from_spec(spec); spec.loader.exec_module(before)
call = before.call; SAME_AS = {}
BOUNDS = "BETWEEN CONVERT(int,@P2) AND CONVERT(int,@P3)"
COLUMN = ",CONVERT(varchar(19), CAST(DATEADD(minute, DATEDIFF(minute, GETDATE(), GETUTCDATE()), o.modify_date) AS datetime2(0)), 126) + 'Z' AS modified_at"
def variants(numbers, year, base, columns):
    texts = [sql for sql in json.loads(Path(__file__).with_name("statements-now.json").read_text())["mssql.indexes"] if f" {BOUNDS}" in sql]
    sql = texts[{2017: 0, 2019: 0, 2022: 1, 2025: 2}[year]]; assert sql.count(COLUMN) == 1
    windows = [(numbers[0], numbers[49])] + [(numbers[at], numbers[at + 199]) for at in range(50, len(numbers) - 200, 200)]
    found = {}
    for turn in (1, 2, 3):
        for name, text in (("without", sql.replace(COLUMN, "")), ("with", sql)): found[f"{name}-{turn}"] = [call(text, (100_000, first, last)) for first, last in windows]
    return found
