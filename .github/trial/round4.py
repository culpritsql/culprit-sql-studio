"""What the hourly history of Query Store costs when the store keeps many hours, and ways to take only the plans with the most work."""
import json, time
from pathlib import Path
import importlib.util
spec = importlib.util.spec_from_file_location("round2", Path(__file__).with_name("round2.py")); before = importlib.util.module_from_spec(spec); spec.loader.exec_module(before)
call = before.call
SAME_AS = {}; FOUND = {}; OVERLOADED_PLANS = True
PLANS = {"small": 1000, "medium": 6000, "large": 6000}; HOURS = {"small": 12, "medium": 30, "large": 30}

def prepare(server, size, year):
    """Many intervals of a minute, each with one run of every plan."""
    plans, hours = PLANS[size["name"]], HOURS[size["name"]]
    server.sql("ALTER DATABASE measured SET QUERY_STORE (INTERVAL_LENGTH_MINUTES = 1, MAX_PLANS_PER_QUERY = 200, SIZE_BASED_CLEANUP_MODE = OFF);", database="measured")
    server.sql("CREATE TABLE dbo.culprit_hours(id int PRIMARY KEY, a int, b int); INSERT dbo.culprit_hours SELECT TOP 200 ROW_NUMBER() OVER (ORDER BY (SELECT 1)), 1, 2 FROM sys.all_columns;", database="measured")
    run = f"""SET NOCOUNT ON; DECLARE @n int = 0, @sql nvarchar(max), @x int;
WHILE @n < {plans} BEGIN SET @sql = N'SELECT @x = COUNT(*) + ' + CONVERT(nvarchar(9), @n) + N' FROM dbo.culprit_hours WHERE id % 50 < ' + CONVERT(nvarchar(9), @n % 47); EXEC sp_executesql @sql, N'@x int OUTPUT', @x OUTPUT; SET @n += 1; END"""
    for at in range(hours):
        began = time.time(); server.sql(run, database="measured"); took = time.time() - began
        if at in (0, 1, hours - 1): print(f"interval {at}: {took:.0f} s for {plans} plans", flush=True)
        time.sleep(max(0, 60 - (time.time() - began)))
    server.sql("EXEC sys.sp_query_store_flush_db;", database="measured")
    told = server.sql("""SELECT 'VIEW ' + name + ' ' + REPLACE(REPLACE(OBJECT_DEFINITION(object_id), CHAR(10), ' '), CHAR(13), '') FROM sys.all_views WHERE name IN ('query_store_runtime_stats','query_store_wait_stats','query_store_plan','query_store_query','query_store_runtime_stats_interval');
SELECT 'INDEX ' + OBJECT_NAME(i.object_id) + ' ' + ISNULL(i.name,'heap') + ' ' + i.type_desc + ' (' + ISNULL((SELECT CONVERT(varchar(200), c.name) + ',' FROM sys.index_columns ic JOIN sys.all_columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id WHERE ic.object_id = i.object_id AND ic.index_id = i.index_id ORDER BY ic.key_ordinal FOR XML PATH('')),'') + ')' FROM sys.indexes i WHERE i.object_id IN (SELECT object_id FROM sys.all_objects WHERE name LIKE 'plan_persist%');
SELECT 'SIZE ' + OBJECT_NAME(object_id) + ' rows ' + CONVERT(varchar(20), SUM(row_count)) + ' pages ' + CONVERT(varchar(20), SUM(used_page_count)) FROM sys.dm_db_partition_stats WHERE index_id < 2 AND object_id IN (SELECT object_id FROM sys.all_objects WHERE name LIKE 'plan_persist%') GROUP BY object_id;
SELECT TOP 40 'HOUR ' + CONVERT(varchar(20), runtime_stats_interval_id) + ' rows ' + CONVERT(varchar(20), COUNT(*)) FROM sys.query_store_runtime_stats GROUP BY runtime_stats_interval_id ORDER BY runtime_stats_interval_id DESC;""", database="measured")
    print(told, flush=True)
    FOUND["interval"] = int(server.value(f"SELECT TOP 1 runtime_stats_interval_id FROM sys.query_store_runtime_stats GROUP BY runtime_stats_interval_id HAVING COUNT(*) >= {plans} ORDER BY runtime_stats_interval_id DESC", database="measured"))
    FOUND["from"] = server.value(f"SELECT CONVERT(varchar(40), start_time, 127) FROM sys.query_store_runtime_stats_interval WHERE runtime_stats_interval_id = {FOUND['interval']}", database="measured").strip()
    FOUND["plans"] = sorted(int(n) for n in server.value(f"SELECT plan_id FROM sys.query_store_runtime_stats WHERE runtime_stats_interval_id = {FOUND['interval']}", database="measured").split())

def variants(numbers, year, base, columns):
    history = base["query-history"]; grouped = year >= 2022
    interval, plans = FOUND["interval"], FOUND["plans"]
    found = {}
    first, more, waits, more_waits = (81, 98, 67, 84) if grouped else (47, 64, 33, 50)
    found["today-first"] = [call(history[first], (501, interval))]
    at = plans[len(plans) // 2]
    found["today-middle"] = [call(history[more], (501, interval, at, 1 << 40) + ((1,) if grouped else ()))]
    found["today-waits"] = [call(history[waits], (501, interval))]
    found["today-waits-middle"] = [call(history[more_waits], (501, interval, at, 1 << 40) + ((1,) if grouped else ()))]
    found["highest-plan"] = [call(history[11], ())] if False else ["SELECT TOP (1) /* culprit */ plan_id FROM sys.query_store_plan ORDER BY plan_id DESC OPTION (MAXDOP 1)"]
    sums = "COUNT(*) AS n,SUM(r.count_executions) AS runs,SUM(r.avg_duration*r.count_executions) AS duration,SUM(r.avg_cpu_time*r.count_executions) AS cpu,SUM(r.avg_logical_io_reads*r.count_executions) AS reads,SUM(CASE WHEN r.execution_type<>0 THEN r.count_executions ELSE 0 END) AS failed"
    for name, hints in (("plain", "MAXDOP 1"), ("loop", "MAXDOP 1,LOOP JOIN"), ("hash", "MAXDOP 1,HASH JOIN"), ("no-order", "MAXDOP 1,HASH GROUP"), ("ordered", "MAXDOP 1,ORDER GROUP")):
        found[f"sums-{name}"] = [call(f"SELECT /* culprit */ r.plan_id,{sums} FROM sys.query_store_runtime_stats r WHERE r.runtime_stats_interval_id=@P1 GROUP BY r.plan_id OPTION({hints})", (interval,))]
    since = FOUND["from"]
    for name, hints in (("plain", "MAXDOP 1"), ("loop", "MAXDOP 1,LOOP JOIN"), ("forced", "MAXDOP 1,LOOP JOIN,FORCE ORDER")):
        found[f"sums-of-recent-{name}"] = [call(f"SELECT /* culprit */ r.plan_id,{sums} FROM sys.query_store_plan p JOIN sys.query_store_runtime_stats r ON r.plan_id=p.plan_id WHERE r.runtime_stats_interval_id=@P1 AND p.last_execution_time>=CONVERT(datetimeoffset,'{since}') GROUP BY r.plan_id OPTION({hints})", (interval,))]
    found["recent-plans"] = [f"SELECT /* culprit */ COUNT(*) FROM sys.query_store_plan p WHERE p.last_execution_time>=CONVERT(datetimeoffset,'{since}') OPTION(MAXDOP 1)"]
    found["plans-of-queries"] = ["SELECT /* culprit */ COUNT(*),COUNT(DISTINCT p.query_id) FROM sys.query_store_plan p OPTION(MAXDOP 1)"]
    found["whole-hour"] = [call("SELECT /* culprit */ r.* FROM sys.query_store_runtime_stats r WHERE r.runtime_stats_interval_id=@P1 OPTION(MAXDOP 1)", (interval,))]
    found["whole-hour-waits"] = [call("SELECT /* culprit */ w.* FROM sys.query_store_wait_stats w WHERE w.runtime_stats_interval_id=@P1 OPTION(MAXDOP 1)", (interval,))]
    found["sums-of-waits"] = [call("SELECT /* culprit */ w.wait_category,SUM(w.total_query_wait_time_ms) AS ms,COUNT(*) AS n FROM sys.query_store_wait_stats w WHERE w.runtime_stats_interval_id=@P1 GROUP BY w.wait_category OPTION(MAXDOP 1)", (interval,))]
    some = plans[:: max(1, len(plans) // 250)][:250]
    ids = "<ids>" + "".join(f'<id id="{n}"/>' for n in some) + "</ids>"
    listed = f"DECLARE @ids xml=N'{ids}'; DECLARE @plans TABLE(plan_id bigint NOT NULL PRIMARY KEY); INSERT @plans SELECT x.value('@id[1]','bigint') FROM @ids.nodes('/ids/id') n(x) OPTION(MAXDOP 1);"
    for name, hints in (("plain", "MAXDOP 1"), ("loop", "MAXDOP 1,LOOP JOIN"), ("forced", "MAXDOP 1,LOOP JOIN,FORCE ORDER"), ("hash", "MAXDOP 1,HASH JOIN")):
        found[f"listed-{name}"] = [f"{listed} SELECT /* culprit */ r.* FROM @plans k JOIN sys.query_store_runtime_stats r ON r.plan_id=k.plan_id WHERE r.runtime_stats_interval_id={interval} OPTION({hints})"]
        found[f"listed-waits-{name}"] = [f"{listed} SELECT /* culprit */ w.* FROM @plans k JOIN sys.query_store_wait_stats w ON w.plan_id=k.plan_id WHERE w.runtime_stats_interval_id={interval} OPTION({hints})"]
    return found
