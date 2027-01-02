"""The plan cache of a whole server with few and with many plans, and the questions about automatic tuning."""
import json, re
from pathlib import Path
import importlib.util
spec = importlib.util.spec_from_file_location("round2", Path(__file__).with_name("round2.py")); before = importlib.util.module_from_spec(spec); spec.loader.exec_module(before)
call = before.call; SAME_AS = {}; KEEPS_THE_CACHE = True
PLANS = {"small": 1_500, "medium": 10_000, "large": 50_000}

def prepare(server, size, year):
    """That many texts of their own, each run once, in two databases. Half of them belong to the database that is asked about."""
    server.sql("ALTER DATABASE measured SET QUERY_STORE = ON; ALTER DATABASE measured SET QUERY_STORE (QUERY_CAPTURE_MODE = ALL);", check=False)
    for database in ("measured", "master"):
        server.sql(f"""SET NOCOUNT ON; DECLARE @at int = 0, @sql nvarchar(400);
WHILE @at < {PLANS[size["name"]] // 2} BEGIN SET @sql = CONCAT(N'SELECT o.name, COUNT(*) AS plans_{database}_', @at, N' FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id WHERE o.object_id = ', @at, N' GROUP BY o.name'); EXEC sys.sp_executesql @sql; SET @at += 1 END""", database=database)
    print("plans in the cache:", server.value("SELECT CONCAT(COUNT(*), ' of ', SUM(CAST(size_in_bytes AS bigint)) / 1048576, ' MB, ', SUM(CASE WHEN objtype = 'Prepared' THEN 1 ELSE 0 END), ' prepared') FROM sys.dm_exec_cached_plans"))

def variants(numbers, year, base, columns):
    found = {}
    def add(name, sql, values=None, same=None):
        found[name] = [call(sql, values) if values else sql]
        if same: SAME_AS[name] = same
    def totals(limit, top=True):
        return f"""WITH candidates AS (
 SELECT {f"TOP ({limit + 1}) " if top else ""}plan_handle,size_in_bytes,usecounts,objtype FROM sys.dm_exec_cached_plans
), bounded AS (
 SELECT plan_handle,size_in_bytes,usecounts,objtype,COUNT_BIG(*) OVER() AS visible_plans FROM candidates
), scoped AS (
 SELECT CASE WHEN db_scope.in_database=1 THEN cp.size_in_bytes END AS size_in_bytes,cp.usecounts,cp.objtype,db_scope.in_database
 FROM bounded cp OUTER APPLY (
   SELECT TOP (1) 1 AS in_database FROM sys.dm_exec_plan_attributes(cp.plan_handle) pa
   WHERE cp.visible_plans<={limit} AND pa.attribute='dbid' AND pa.value=CONVERT(sql_variant,DB_ID())
 ) db_scope
)
SELECT /* culprit */ COUNT_BIG(*) AS visible_plans, COUNT_BIG(in_database) AS total_plans,COUNT_BIG(size_in_bytes) AS known_sizes,
 SUM(CAST(size_in_bytes AS bigint)) AS total_bytes,
 SUM(CASE WHEN in_database=1 AND usecounts=1 AND objtype='Adhoc' THEN CAST(1 AS bigint) ELSE 0 END) AS adhoc_one,
 SUM(CASE WHEN usecounts=1 AND objtype='Adhoc' THEN CAST(size_in_bytes AS bigint) ELSE 0 END) AS adhoc_bytes,
 SUM(CASE WHEN in_database=1 AND usecounts=1 AND objtype='Prepared' THEN CAST(1 AS bigint) ELSE 0 END) AS prepared_one,
 SUM(CASE WHEN usecounts=1 AND objtype='Prepared' THEN CAST(size_in_bytes AS bigint) ELSE 0 END) AS prepared_bytes
FROM scoped OPTION(MAXDOP 1)"""
    def plain(limit, hints="MAXDOP 1"):
        """Without the window, which puts every plan aside first."""
        return f"""SELECT /* culprit */ COUNT_BIG(*) AS visible_plans,COUNT_BIG(d.in_database) AS total_plans,
 SUM(CASE WHEN d.in_database=1 THEN CAST(cp.size_in_bytes AS bigint) END) AS total_bytes,
 SUM(CASE WHEN d.in_database=1 AND cp.usecounts=1 AND cp.objtype='Adhoc' THEN 1 ELSE 0 END) AS adhoc_one,
 SUM(CASE WHEN d.in_database=1 AND cp.usecounts=1 AND cp.objtype='Prepared' THEN 1 ELSE 0 END) AS prepared_one
FROM (SELECT TOP ({limit}) plan_handle,size_in_bytes,usecounts,objtype FROM sys.dm_exec_cached_plans) cp
OUTER APPLY (SELECT TOP (1) 1 AS in_database FROM sys.dm_exec_plan_attributes(cp.plan_handle) pa WHERE pa.attribute='dbid' AND pa.value=CONVERT(sql_variant,DB_ID())) d
OPTION({hints})"""
    count = "SELECT /* culprit */ COUNT_BIG(*) AS plans,SUM(CAST(size_in_bytes AS bigint)) AS bytes,SUM(CASE WHEN usecounts=1 AND objtype='Adhoc' THEN 1 ELSE 0 END) AS once FROM sys.dm_exec_cached_plans OPTION(MAXDOP 1)"
    add("cache-today", totals(2048)); add("cache-10000", totals(10_000)); add("cache-60000", totals(60_000))
    add("cache-plain-2000", plain(2_000)); add("cache-plain-10000", plain(10_000)); add("cache-plain-60000", plain(60_000))
    add("cache-only-the-server", count)
    add("cache-by-the-old-view", "SELECT /* culprit */ dbid,objtype,COUNT_BIG(*) AS plans,SUM(CAST(pagesused AS bigint)) AS pages,SUM(CASE WHEN usecounts=1 THEN 1 ELSE 0 END) AS once FROM sys.syscacheobjects GROUP BY dbid,objtype OPTION(MAXDOP 1)")
    texts = json.loads(Path(__file__).with_name("statements-tuning.json").read_text())
    culprit = lambda sql: sql.replace("SELECT", "SELECT /* culprit */", 1)
    add("tuning-layout-today", culprit(texts["layout"])); add("tuning-layout-one-processor", culprit(texts["layout"]) + " OPTION(MAXDOP 1)", same="tuning-layout-today")
    add("tuning-options", "SELECT TOP (@P1) /* culprit */ name,desired_state_desc,actual_state_desc,reason_desc FROM sys.database_automatic_tuning_options ORDER BY name OPTION(MAXDOP 1)", (128,))
    for name in ("recommendations", "forced"): add(f"tuning-{name}", texts[name].replace("TOP (@P1)", "TOP (@P1) /* culprit */", 1), (128,))
    if year >= 2022:
        add("tuning-hints", "SELECT TOP (@P1) /* culprit */ query_hint_id,query_id,replica_group_id,DATALENGTH(query_hint_text) AS source_bytes,CASE WHEN DATALENGTH(query_hint_text)<=@P2 THEN query_hint_text END AS query_hint_text,query_hint_failure_count,last_query_hint_failure_reason_desc,source AS native_source,source_desc AS native_source_name FROM sys.query_store_query_hints ORDER BY query_hint_id,replica_group_id OPTION(MAXDOP 1)", (128, 262144))
    return found
