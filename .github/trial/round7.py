"""What the hourly history of Query Store costs when the store keeps many hours, and ways to take only the plans with the most work."""
import json, time
from pathlib import Path
import importlib.util
spec = importlib.util.spec_from_file_location("round2", Path(__file__).with_name("round2.py")); before = importlib.util.module_from_spec(spec); spec.loader.exec_module(before)
call = before.call
SAME_AS = {}; FOUND = {}; OVERLOADED_PLANS = True
PLANS = {"small": 1000, "medium": 6000, "large": 6000}; HOURS = {"small": 5, "medium": 12, "large": 12}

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
    try: told = server.sql("""SELECT 'VIEW ' + name + ' ' + REPLACE(REPLACE(OBJECT_DEFINITION(object_id), CHAR(10), ' '), CHAR(13), '') FROM sys.all_views WHERE name IN ('query_store_runtime_stats','query_store_wait_stats','query_store_plan','query_store_query','query_store_runtime_stats_interval');
SELECT 'INDEX ' + OBJECT_NAME(i.object_id) + ' ' + ISNULL(i.name,'heap') + ' ' + i.type_desc COLLATE DATABASE_DEFAULT + ' (' + ISNULL((SELECT CONVERT(varchar(200), c.name) + ',' FROM sys.index_columns ic JOIN sys.all_columns c ON c.object_id = ic.object_id AND c.column_id = ic.column_id WHERE ic.object_id = i.object_id AND ic.index_id = i.index_id ORDER BY ic.key_ordinal FOR XML PATH('')),'') + ')' FROM sys.indexes i WHERE i.object_id IN (SELECT object_id FROM sys.all_objects WHERE name LIKE 'plan_persist%');
SELECT 'SIZE ' + OBJECT_NAME(object_id) + ' rows ' + CONVERT(varchar(20), SUM(row_count)) + ' pages ' + CONVERT(varchar(20), SUM(used_page_count)) FROM sys.dm_db_partition_stats WHERE index_id < 2 AND object_id IN (SELECT object_id FROM sys.all_objects WHERE name LIKE 'plan_persist%') GROUP BY object_id;
SELECT TOP 40 'HOUR ' + CONVERT(varchar(20), runtime_stats_interval_id) + ' rows ' + CONVERT(varchar(20), COUNT(*)) FROM sys.query_store_runtime_stats GROUP BY runtime_stats_interval_id ORDER BY runtime_stats_interval_id DESC;""", database="measured")
    except Exception as problem: told = f'PROBLEM {str(problem)[-600:]}'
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
    # One batch that chooses the plans and adds up the rest, for a store with replica groups or without.
    group = "r.replica_group_id" if grouped else "CONVERT(bigint,-1)"
    def columns_of(view): return columns(view)
    there = columns_of("sys.query_store_runtime_stats")
    log = "SUM(r.avg_log_bytes_used*r.count_executions)" if "avg_log_bytes_used" in there else "CONVERT(float,NULL)"
    temp = "SUM(r.avg_tempdb_space_used*r.count_executions)" if "avg_tempdb_space_used" in there else "CONVERT(float,NULL)"
    kinds = ["calls", "failed", "elapsed", "cpu", "logical_reads", "physical_reads", "row_total", "log_bytes", "tempdb_pages"]
    share = lambda prefix: "(SELECT MAX(v) FROM (VALUES " + ",".join(f"({prefix(kind)}/NULLIF(a.{kind},0))" for kind in kinds) + ") x(v))"
    sums_of = ",".join(f"SUM({kind}) AS {kind}" for kind in kinds)
    def choose(filled, hints="MAXDOP 1,LOOP JOIN", waits=True, most=1000):
        source = {"scan": f"FROM sys.query_store_runtime_stats r WHERE r.runtime_stats_interval_id=@P2 GROUP BY r.plan_id,{group}" if grouped else "FROM sys.query_store_runtime_stats r WHERE r.runtime_stats_interval_id=@P2 GROUP BY r.plan_id",
                  "recent": f"FROM sys.query_store_plan p JOIN sys.query_store_runtime_stats r ON r.plan_id=p.plan_id WHERE p.last_execution_time>=CONVERT(datetimeoffset,'{since}') AND r.runtime_stats_interval_id=@P2 GROUP BY r.plan_id" + (f",{group}" if grouped else "")}[filled]
        rest_of_waits = f"""
SELECT /* culprit waits */ {group.replace('r.', 'w.') if grouped else '-1'} AS population,w.wait_category,SUM(w.total_query_wait_time_ms) AS ms,MAX(w.total_query_wait_time_ms) AS highest,COUNT(*) AS n
 FROM sys.query_store_wait_stats w WHERE w.runtime_stats_interval_id=@P2 AND NOT EXISTS(SELECT 1 FROM @chosen c WHERE c.plan_id=w.plan_id) GROUP BY {'w.replica_group_id,' if grouped else ''}w.wait_category OPTION(MAXDOP 1);""" if waits else ""
        return f"""DECLARE /* culprit */ @every bigint=9223372036854775807;
DECLARE @work TABLE(plan_id bigint NOT NULL,population bigint NOT NULL,calls float,failed float,elapsed float,longest float,cpu float,logical_reads float,physical_reads float,row_total float,log_bytes float NULL,tempdb_pages float NULL,PRIMARY KEY(plan_id,population));
INSERT @work SELECT TOP(@every) r.plan_id,{group},SUM(r.count_executions),SUM(CASE WHEN r.execution_type<>0 THEN r.count_executions ELSE 0 END),SUM(r.avg_duration*r.count_executions),MAX(r.max_duration),
 SUM(r.avg_cpu_time*r.count_executions),SUM(r.avg_logical_io_reads*r.count_executions),SUM(r.avg_physical_io_reads*r.count_executions),SUM(r.avg_rowcount*r.count_executions),{log},{temp}
 {source} OPTION({hints},OPTIMIZE FOR(@every=1));
IF @@ROWCOUNT<=@P1 BEGIN SELECT CONVERT(bigint,NULL) AS plan_id; RETURN; END;
DECLARE @named TABLE(plan_id bigint NOT NULL PRIMARY KEY,query_hash binary(8) NULL,is_internal bit NULL);
INSERT @named SELECT TOP(@every) w.plan_id,q.query_hash,q.is_internal_query FROM (SELECT DISTINCT plan_id FROM @work) w LEFT JOIN sys.query_store_plan p ON p.plan_id=w.plan_id LEFT JOIN sys.query_store_query q ON q.query_id=p.query_id
 OPTION(MAXDOP 1,LOOP JOIN,FORCE ORDER,OPTIMIZE FOR(@every=1));
DECLARE @score TABLE(query_hash binary(8) NOT NULL PRIMARY KEY,score float NULL);
INSERT @score SELECT TOP(@every) ISNULL(n.query_hash,0x),{share(lambda kind: f'SUM(w.{kind})')} FROM @work w JOIN @named n ON n.plan_id=w.plan_id CROSS JOIN (SELECT {sums_of} FROM @work) a
 WHERE ISNULL(n.is_internal,0)=0 GROUP BY ISNULL(n.query_hash,0x),{','.join('a.' + kind for kind in kinds)} OPTION(MAXDOP 1);
DECLARE @chosen TABLE(plan_id bigint NOT NULL PRIMARY KEY);
INSERT @chosen SELECT TOP(@P1) n.plan_id FROM @named n JOIN @score s ON s.query_hash=ISNULL(n.query_hash,0x) CROSS APPLY(SELECT SUM(w.elapsed) AS elapsed FROM @work w WHERE w.plan_id=n.plan_id) w
 WHERE ISNULL(n.is_internal,0)=0 ORDER BY s.score DESC,s.query_hash,w.elapsed DESC OPTION(MAXDOP 1);{rest_of_waits}
SELECT CONVERT(bigint,NULL) AS plan_id,w.population,COUNT(*) AS plans,COUNT(DISTINCT n.query_hash) AS statements,MAX(w.longest) AS longest,{','.join(f'SUM(w.{kind}) AS {kind},MAX(w.{kind}) AS most_{kind}' for kind in kinds)}
 FROM @work w JOIN @named n ON n.plan_id=w.plan_id WHERE ISNULL(n.is_internal,0)=0 AND NOT EXISTS(SELECT 1 FROM @chosen c WHERE c.plan_id=w.plan_id) GROUP BY w.population OPTION(MAXDOP 1);
SELECT plan_id FROM @chosen ORDER BY plan_id OPTION(MAXDOP 1);"""
    for name, filled, hints in (("scan-plain", "scan", "MAXDOP 1"), ("scan", "scan", "MAXDOP 1,LOOP JOIN"), ("recent", "recent", "MAXDOP 1,LOOP JOIN,FORCE ORDER"), ("recent-plain", "recent", "MAXDOP 1")):
        found[f"choose-{name}"] = [call(choose(filled, hints), (1000, interval))]
    found["choose-not-needed"] = [call(choose("recent", "MAXDOP 1,LOOP JOIN,FORCE ORDER"), (100000, interval))]
    few = some[:250]; values = ",".join(f"({n})" for n in few)
    for name, hints in (("plain", "MAXDOP 1"), ("loop", "MAXDOP 1,LOOP JOIN"), ("forced", "MAXDOP 1,LOOP JOIN,FORCE ORDER")):
        found[f"page-of-chosen-{name}"] = [f"SELECT /* culprit */ TOP(501) r.* FROM (VALUES {values}) k(plan_id) JOIN sys.query_store_runtime_stats r ON r.plan_id=k.plan_id WHERE r.runtime_stats_interval_id={interval} ORDER BY r.plan_id OPTION({hints})"]
        found[f"page-of-chosen-waits-{name}"] = [f"SELECT /* culprit */ TOP(501) w.* FROM (VALUES {values}) k(plan_id) JOIN sys.query_store_wait_stats w ON w.plan_id=k.plan_id WHERE w.runtime_stats_interval_id={interval} ORDER BY w.plan_id OPTION({hints})"]
    return found
