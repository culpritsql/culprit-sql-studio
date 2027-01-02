"""How long two lists that are cut at 64 rows can get: the errors of change data capture, and the memory of tempdb's metadata. SQL Server keeps the errors of
the last 32 scans only, and nobody has said how many errors one scan can have."""
import time
SAME_AS = {}
SCAN = "EXEC sys.sp_cdc_scan @maxtrans = 8, @maxscans = 4, @continuous = 0, @pollinginterval = 0"
ERRORS = "SELECT CONCAT('SEEN errors ', COUNT(*), ', scans ', COUNT(DISTINCT session_id), ', most in one scan ', MAX(n), ', oldest ', MIN(entry_time), ', newest ', MAX(entry_time)) FROM (SELECT session_id, entry_time, COUNT(*) OVER (PARTITION BY session_id) AS n FROM sys.dm_cdc_errors) e"
def tell(server, what, sql, database="measured"):
    try: told = [line for line in server.sql(sql, database=database).splitlines() if line.strip()]
    except Exception as problem: told = [f"PROBLEM {str(problem)[-400:]}"]
    print(f"EDGE {what}\n   " + "\n   ".join(line[:300] for line in told[-40:]), flush=True)

def prepare(server, size, year):
    run = lambda sql, **more: server.sql(sql, database="measured", check=False, **more)
    run("EXEC sys.sp_cdc_enable_db"); run("CREATE TABLE dbo.captured(id int PRIMARY KEY, payload bigint NOT NULL); INSERT dbo.captured VALUES (1, 7);")
    run("EXEC sys.sp_cdc_enable_table @source_schema = N'dbo', @source_name = N'captured', @capture_instance = N'captured', @role_name = NULL, @supports_net_changes = 0")
    # The Agent's own capture would hold the log reader, and this way the scans are counted.
    run("EXEC sys.sp_cdc_stop_job @job_type = N'capture'"); time.sleep(5); run("INSERT dbo.captured VALUES (2, 8)"); run(SCAN); tell(server, "after a good scan", ERRORS)
    run("BEGIN TRAN; INSERT dbo.captured VALUES (3, 2147483648); DELETE dbo.captured WHERE id = 3; ALTER TABLE dbo.captured ALTER COLUMN payload int NOT NULL; COMMIT")
    for done in (1, 5, 40, 100):
        tell(server, f"after up to {done} more failed scans", f"SET NOCOUNT ON; DECLARE @at int = 0; WHILE @at < {done} BEGIN BEGIN TRY {SCAN} END TRY BEGIN CATCH SET @at += 0 END CATCH; SET @at += 1 END; {ERRORS}")
    tell(server, "the first five rows of the list as the read cuts it, and the newest five", "SELECT CONCAT('SEEN ', q, ' ', n, ' scan ', session_id, ' at ', entry_time, ' error ', error_number) FROM (SELECT 'as it comes' AS q, ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS n, session_id, entry_time, error_number FROM (SELECT TOP (64) * FROM sys.dm_cdc_errors) a UNION ALL SELECT 'newest', ROW_NUMBER() OVER (ORDER BY entry_time DESC), session_id, entry_time, error_number FROM sys.dm_cdc_errors) v WHERE n <= 5 OR (q = 'as it comes' AND n >= 60) ORDER BY q, n")
    # Error 8180 after sp_prepexec: the driver gets it behind the real one. Does an event of its own have it, and with which text?
    server.sql("CREATE EVENT SESSION edge_errors ON SERVER ADD EVENT sqlserver.error_reported(ACTION(sqlserver.sql_text) WHERE severity >= 11) ADD TARGET package0.ring_buffer; ALTER EVENT SESSION edge_errors ON SERVER STATE = START;", check=False)
    for what in ("SELECT id FROM dbo.captured WHERE payload = Mary", "SELECT id FROM dbo.captured WHERE payload = ''O''Brien''", "INSERT dbo.captured VALUES (9, Smith, Mary)"):
        run(f"DECLARE @h int; EXEC sp_prepexec @h OUTPUT, N'', N'{what}'")
    time.sleep(2)
    tell(server, "errors after sp_prepexec", """SET QUOTED_IDENTIFIER ON; SELECT CONCAT('SEEN ', e.x.value('(data[@name="error_number"]/value)[1]', 'int'), ' severity ', e.x.value('(data[@name="severity"]/value)[1]', 'int'), ' | ', LEFT(e.x.value('(data[@name="message"]/value)[1]', 'nvarchar(200)'), 90), ' | ', REPLACE(LEFT(e.x.value('(action[@name="sql_text"]/value)[1]', 'nvarchar(400)'), 150), CHAR(10), ' '))
FROM (SELECT CAST(t.target_data AS xml) AS x FROM sys.dm_xe_sessions s JOIN sys.dm_xe_session_targets t ON t.event_session_address = s.address WHERE s.name = 'edge_errors') d CROSS APPLY d.x.nodes('//event') e(x)""", "master")
    if year == "2017": return
    server.sql("ALTER SERVER CONFIGURATION SET MEMORY_OPTIMIZED TEMPDB_METADATA = ON", check=False)
    server.restart()
    server.wait_for(lambda: server.sql("SELECT 1", check=False) is not None, "SQL Server"); time.sleep(20)
    COUNT = "SELECT CONCAT('SEEN metadata ', CONVERT(int, SERVERPROPERTY('IsTempDbMetadataMemoryOptimized')), ', consumers ', COUNT(*), ', allocated ', SUM(allocated_bytes), ', largest ', MAX(allocated_bytes)) FROM sys.dm_db_xtp_memory_consumers WHERE memory_consumer_type <> 0"
    tell(server, "tempdb after a restart", COUNT, "tempdb")
    run("SET NOCOUNT ON; DECLARE @at int = 0, @sql nvarchar(200); WHILE @at < 2000 BEGIN SET @sql = CONCAT(N'CREATE TABLE ##edge', @at, N'(a int PRIMARY KEY, b int, c int, INDEX x (b))'); EXEC(@sql); SET @at += 1 END; WAITFOR DELAY '00:00:01'")
    tell(server, "tempdb after 2,000 tables", COUNT, "tempdb")
    tell(server, "the 12 largest, and where they stand in the list as it comes", "SELECT TOP (12) CONCAT('SEEN place ', n, ' allocated ', allocated_bytes, ' used ', used_bytes, ' ', memory_consumer_type_desc, ' ', memory_consumer_desc) FROM (SELECT ROW_NUMBER() OVER (ORDER BY (SELECT 1)) AS n, * FROM sys.dm_db_xtp_memory_consumers WHERE memory_consumer_type <> 0) c ORDER BY allocated_bytes DESC", "tempdb")

def variants(numbers, year, base, columns): return {"nothing": ["SELECT /* culprit */ 1"]}
