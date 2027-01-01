-- Grow the disposable server of dev/measure_investigations.py to one of its sizes. Each step only adds what is missing.
SET NOCOUNT ON;
SET QUOTED_IDENTIFIER ON;
DECLARE @n int, @sql nvarchar(max), @started datetime2 = SYSUTCDATETIME();

IF SCHEMA_ID(N'app') IS NULL EXEC (N'CREATE SCHEMA app');
-- SQL Server 2019 has no GENERATE_SERIES.
IF OBJECT_ID(N'app.series') IS NULL EXEC (N'CREATE FUNCTION app.series(@from bigint, @to bigint) RETURNS TABLE AS RETURN
  WITH ten AS (SELECT n FROM (VALUES (0),(0),(0),(0),(0),(0),(0),(0),(0),(0)) t(n))
  SELECT TOP (IIF(@to < @from, 0, @to - @from + 1)) CONVERT(int, @from - 1 + ROW_NUMBER() OVER (ORDER BY (SELECT NULL))) AS value
  FROM ten a CROSS JOIN ten b CROSS JOIN ten c CROSS JOIN ten d CROSS JOIN ten e CROSS JOIN ten f');
-- Tables with three indexes each. One in five has rows, so its indexes have pages and counters. SQL Server 2017 takes no included
-- column in a CREATE TABLE.
SELECT @n = COUNT(*) FROM sys.tables WHERE schema_id = SCHEMA_ID(N'app') AND name LIKE N'table[_]%';
WHILE @n < $(tables)
BEGIN
    SET @n += 1;
    SET @sql = CONCAT(N'CREATE TABLE app.table_', @n, N'(id int IDENTITY PRIMARY KEY, customer int NOT NULL, state tinyint NOT NULL,
      created datetime2 NOT NULL DEFAULT SYSUTCDATETIME(), note varchar(200) NULL,
      INDEX by_customer(customer, state)); CREATE INDEX by_created ON app.table_', @n, N'(created) INCLUDE (note);',
      IIF(@n % 5 = 0, CONCAT(N'INSERT app.table_', @n, N'(customer, state, note) SELECT value, value % 5, REPLICATE(''n'', 40) FROM app.series(1, 50);
      UPDATE app.table_', @n, N' SET state = 1 WHERE customer = 7;'), N''));
    EXEC (@sql);
END;

-- Every second table has a foreign key to one that has rows, and a check. One in five has a trigger.
SELECT @n = COUNT(*) * 2 FROM sys.foreign_keys WHERE schema_id = SCHEMA_ID(N'app');
WHILE @n < $(tables)
BEGIN
    SET @n += 2;
    SET @sql = CONCAT(N'ALTER TABLE app.table_', @n, N' ADD CONSTRAINT customer_', @n, N' FOREIGN KEY (customer) REFERENCES app.table_',
      IIF(@n < 5, 5, @n - @n % 5), N'(id), CONSTRAINT state_', @n, N' CHECK (state < 10);');
    EXEC (@sql);
END;
SELECT @n = COUNT(*) * 5 FROM sys.triggers WHERE parent_class = 1 AND name LIKE N'audit[_]%';
WHILE @n < $(tables)
BEGIN
    SET @n += 5;
    SET @sql = CONCAT(N'CREATE TRIGGER app.audit_', @n, N' ON app.table_', @n, N' AFTER UPDATE AS SET NOCOUNT ON; IF UPDATE(state) RETURN;');
    EXEC (@sql);
END;
-- No index helps a search in this table. The statements that search it come with those for the plan cache.
IF OBJECT_ID(N'app.searched') IS NULL
BEGIN
    SELECT @sql = CONCAT(N'CREATE TABLE app.searched(id int IDENTITY PRIMARY KEY, ', STRING_AGG(CONCAT(N'c', value, N' int NOT NULL'), N', '),
      N'); INSERT app.searched SELECT ', STRING_AGG(CONCAT(N'(value * ', value, N') % 101'), N', '), N' FROM app.series(1, 50000);')
      FROM app.series(1, 40);
    EXEC (@sql);
END;

-- Each of those tables has an identity column. These sequences stand beside them.
SELECT @n = COUNT(*) FROM sys.sequences WHERE schema_id = SCHEMA_ID(N'app');
WHILE @n < $(tables) / 10
BEGIN
    SET @n += 1;
    SET @sql = CONCAT(N'CREATE SEQUENCE app.sequence_', @n, N' AS int START WITH ', @n, N' CACHE 50;');
    EXEC (@sql);
END;

-- One table with many partitions, one with many columnstore row groups.
IF OBJECT_ID(N'app.partitioned') IS NOT NULL
   AND (SELECT COUNT(*) FROM sys.partitions WHERE object_id = OBJECT_ID(N'app.partitioned') AND index_id = 1) < $(partitions)
BEGIN
    DROP TABLE app.partitioned; DROP PARTITION SCHEME partitioned_scheme; DROP PARTITION FUNCTION partitioned_function;
END;
IF OBJECT_ID(N'app.partitioned') IS NULL
BEGIN
    SELECT @sql = N'CREATE PARTITION FUNCTION partitioned_function(int) AS RANGE RIGHT FOR VALUES ('
      + STRING_AGG(CONVERT(nvarchar(max), value), N',') + N')' FROM app.series(1, $(partitions) - 1);
    EXEC (@sql);
    CREATE PARTITION SCHEME partitioned_scheme AS PARTITION partitioned_function ALL TO ([PRIMARY]);
    CREATE TABLE app.partitioned(part int NOT NULL, id int NOT NULL, note varchar(50) NOT NULL,
      PRIMARY KEY (part, id) ON partitioned_scheme(part), INDEX by_note(note, part) ON partitioned_scheme(part));
    INSERT app.partitioned SELECT value, value, 'row' FROM app.series(0, $(partitions) - 1);
END;
IF OBJECT_ID(N'app.rowgroups') IS NOT NULL
   AND (SELECT COUNT(*) FROM sys.partitions WHERE object_id = OBJECT_ID(N'app.rowgroups')) < $(rowgroups)
BEGIN
    DROP TABLE app.rowgroups; DROP PARTITION SCHEME rowgroups_scheme; DROP PARTITION FUNCTION rowgroups_function;
END;
IF OBJECT_ID(N'app.rowgroups') IS NULL
BEGIN
    SELECT @sql = N'CREATE PARTITION FUNCTION rowgroups_function(int) AS RANGE RIGHT FOR VALUES ('
      + STRING_AGG(CONVERT(nvarchar(max), value), N',') + N')' FROM app.series(1, $(rowgroups) - 1);
    EXEC (@sql);
    CREATE PARTITION SCHEME rowgroups_scheme AS PARTITION rowgroups_function ALL TO ([PRIMARY]);
    CREATE TABLE app.rowgroups(part int NOT NULL, a int, b int, c int, d varchar(20), INDEX store CLUSTERED COLUMNSTORE)
      ON rowgroups_scheme(part);
    INSERT app.rowgroups SELECT parts.value, rows.value, rows.value % 7, rows.value % 11, 'x'
      FROM app.series(0, $(rowgroups) - 1) parts CROSS JOIN app.series(1, 20) rows;
    ALTER INDEX store ON app.rowgroups REORGANIZE WITH (COMPRESS_ALL_ROW_GROUPS = ON);
    DELETE app.rowgroups WHERE a = 3 AND part % 2 = 0;
END;

-- What the workload writes and reads. All rows of the first table are on one page.
IF OBJECT_ID(N'app.hot') IS NULL
BEGIN
    CREATE TABLE app.hot(id int PRIMARY KEY, changes int NOT NULL);
    INSERT app.hot SELECT value, 0 FROM app.series(0, 63);
    CREATE TABLE app.locked(id int PRIMARY KEY, value int NOT NULL);
    INSERT app.locked SELECT value, 0 FROM app.series(1, 1000);
    CREATE TABLE app.big(id int IDENTITY PRIMARY KEY, grp int NOT NULL, filler char(200) NOT NULL DEFAULT 'y');
    INSERT app.big(grp) SELECT value % 1000 FROM app.series(1, 200000);
    -- Culprit reads the plan that SQL Server kept only of a statement that it knows to be the application's own, and it
    -- knows that of one in a procedure of this database. The whole work takes hours, and leaves half of the processors to others.
    EXEC (N'CREATE PROCEDURE app.parallel_work @upto int AS
SELECT COUNT_BIG(*) FROM app.big a JOIN app.big b ON a.grp = b.grp JOIN app.big c ON c.grp = a.grp JOIN app.big d ON d.grp = a.grp
WHERE a.id + b.id <> c.id + d.id AND a.id <= @upto
OPTION (MAXDOP 2, OPTIMIZE FOR (@upto = 2147483647), USE HINT (''ENABLE_PARALLEL_PLAN_PREFERENCE''))');
END;

-- Tables that live in memory. SQL Server compiles each into a library of its own.
IF NOT EXISTS (SELECT 1 FROM sys.filegroups WHERE type = 'FX')
BEGIN
    ALTER DATABASE CURRENT ADD FILEGROUP in_memory CONTAINS MEMORY_OPTIMIZED_DATA;
    SET @sql = CONCAT(N'ALTER DATABASE CURRENT ADD FILE (NAME = in_memory, FILENAME = ',
      QUOTENAME(CONCAT(CONVERT(nvarchar(260), SERVERPROPERTY('InstanceDefaultDataPath')), DB_NAME(), N'_in_memory'), ''''), N') TO FILEGROUP in_memory');
    EXEC (@sql);
END;
SELECT @n = COUNT(*) FROM sys.tables WHERE is_memory_optimized = 1;
WHILE @n < $(in_memory)
BEGIN
    SET @n += 1;
    SET @sql = CONCAT(N'CREATE TABLE app.in_memory_', @n, N'(id int NOT NULL PRIMARY KEY NONCLUSTERED, customer int NOT NULL, note char(100) NOT NULL,
      INDEX by_customer HASH (customer) WITH (BUCKET_COUNT = 4096)) WITH (MEMORY_OPTIMIZED = ON, DURABILITY = SCHEMA_ONLY);
      INSERT app.in_memory_', @n, N' SELECT value, value % 100, ''n'' FROM app.series(1, 1000);');
    EXEC (@sql);
END;

-- Change data capture, one instance per table.
IF (SELECT is_cdc_enabled FROM sys.databases WHERE database_id = DB_ID()) = 0 EXEC sys.sp_cdc_enable_db;
SELECT @n = COUNT(*) FROM cdc.change_tables;
WHILE @n < $(captured)
BEGIN
    SET @n += 1;
    SET @sql = CONCAT(N'table_', @n * 5);
    EXEC sys.sp_cdc_enable_table @source_schema = N'app', @source_name = @sql, @role_name = NULL;
END;
IF NOT EXISTS (SELECT 1 FROM sys.change_tracking_databases WHERE database_id = DB_ID())
    ALTER DATABASE CURRENT SET CHANGE_TRACKING = ON (CHANGE_RETENTION = 2 DAYS, AUTO_CLEANUP = ON);
SELECT @n = COUNT(*) FROM sys.change_tracking_tables;
WHILE @n < $(captured)
BEGIN
    SET @n += 1;
    SET @sql = CONCAT(N'ALTER TABLE app.table_', @n, N' ENABLE CHANGE_TRACKING');
    EXEC (@sql);
END;

-- Full-text indexes, where the image has the search service. The one of Microsoft hasn't.
IF FULLTEXTSERVICEPROPERTY(N'IsFullTextInstalled') = 1
BEGIN
    IF NOT EXISTS (SELECT 1 FROM sys.fulltext_catalogs) EXEC (N'CREATE FULLTEXT CATALOG measured');
    SELECT @n = COUNT(*) FROM sys.fulltext_indexes;
    WHILE @n < $(searched)
    BEGIN
        SET @n += 1;
        SELECT @sql = CONCAT(N'CREATE FULLTEXT INDEX ON app.table_', @n * 5, N'(note) KEY INDEX ', QUOTENAME(name), N' ON measured')
          FROM sys.indexes WHERE object_id = OBJECT_ID(CONCAT(N'app.table_', @n * 5)) AND is_primary_key = 1;
        EXEC (@sql);
    END;
END;

-- The histories in msdb: jobs, their outcomes, backups and pages that failed a check.
SELECT @n = COUNT(*) FROM msdb.dbo.sysjobs WHERE name LIKE N'measured %';
WHILE @n < $(jobs)
BEGIN
    SET @n += 1;
    DECLARE @job uniqueidentifier = NULL, @name sysname = CONCAT(N'measured ', @n), @db sysname = DB_NAME();
    EXEC msdb.dbo.sp_add_job @job_name = @name, @enabled = 0, @job_id = @job OUTPUT;
    EXEC msdb.dbo.sp_add_jobstep @job_id = @job, @step_name = N'one', @command = N'SELECT 1', @database_name = @db;
    EXEC msdb.dbo.sp_add_jobschedule @job_id = @job, @name = N'daily', @freq_type = 4, @freq_interval = 1;
    EXEC msdb.dbo.sp_add_jobserver @job_id = @job;
END;
SELECT @n = COUNT(*) FROM msdb.dbo.sysjobhistory;
WITH measured AS (SELECT job_id, ROW_NUMBER() OVER (ORDER BY name) - 1 AS ordinal FROM msdb.dbo.sysjobs WHERE name LIKE N'measured %')
INSERT msdb.dbo.sysjobhistory(job_id, step_id, step_name, sql_message_id, sql_severity, message, run_status, run_date, run_time,
    run_duration, operator_id_emailed, operator_id_netsent, operator_id_paged, retries_attempted, server)
SELECT job_id, value % 2, IIF(value % 2 = 0, N'(Job outcome)', N'one'), 0, 0, REPLICATE(N'The step ran. ', 20), IIF(value % 97 = 0, 0, 1),
    CONVERT(int, CONVERT(char(8), DATEADD(minute, -value, GETDATE()), 112)), DATEPART(hour, DATEADD(minute, -value, GETDATE())) * 10000,
    5, 0, 0, 0, 0, @@SERVERNAME
FROM app.series(@n + 1, $(outcomes)) JOIN measured ON ordinal = (value / 2) % $(jobs)
WHERE @n < $(outcomes);
SELECT @n = COUNT(*) FROM msdb.dbo.backupset;
IF @n < $(backups)
BEGIN
    DECLARE @media int;
    INSERT msdb.dbo.backupmediaset(media_uuid, media_family_count, software_name) VALUES (NEWID(), 1, N'measured');
    SET @media = SCOPE_IDENTITY();
    INSERT msdb.dbo.backupmediafamily(media_set_id, family_sequence_number, media_count, physical_device_name, device_type)
      VALUES (@media, 1, 1, N'/var/opt/mssql/data/measured.bak', 2);
    -- Forty databases share the history, and the measured one has its part of it.
    INSERT msdb.dbo.backupset(backup_set_uuid, media_set_id, type, database_name, database_guid, server_name, machine_name, recovery_model,
        backup_start_date, backup_finish_date, first_lsn, last_lsn, checkpoint_lsn, database_backup_lsn, backup_size, is_copy_only)
    SELECT NEWID(), @media, IIF(value % 97 = 0, 'D', 'L'), IIF(value % 40 = 0, DB_NAME(), CONCAT(N'other_', value % 40)),
        IIF(value % 40 = 0, (SELECT database_guid FROM sys.database_recovery_status WHERE database_id = DB_ID()), 0x1), @@SERVERNAME,
        N'measured', N'FULL', DATEADD(minute, -value, GETDATE()), DATEADD(second, 20 - value * 60, GETDATE()), value, value + 1, value, 1,
        1000000, 0
    FROM app.series(@n + 1, $(backups));
END;
SELECT @n = COUNT(*) FROM msdb.dbo.suspect_pages;
INSERT msdb.dbo.suspect_pages(database_id, file_id, page_id, event_type, error_count, last_update_date)
SELECT DB_ID(), 1, value + 1000, 1 + value % 5, 1, DATEADD(minute, -value, GETDATE())
FROM app.series(@n + 1, $(suspects)) WHERE @n < $(suspects);

-- Other databases, whose counters stand beside those of this one, and resource pools.
SELECT @n = COUNT(*) FROM sys.databases WHERE name LIKE N'other[_]%';
WHILE @n < $(databases)
BEGIN
    SET @n += 1;
    SET @sql = CONCAT(N'CREATE DATABASE other_', @n);
    EXEC (@sql);
END;
SELECT @n = COUNT(*) FROM sys.resource_governor_resource_pools WHERE name LIKE N'measured[_]%';
WHILE @n < $(pools)
BEGIN
    SET @n += 1;
    SET @sql = CONCAT(N'CREATE RESOURCE POOL measured_', @n);
    EXEC (@sql);
END;
ALTER RESOURCE GOVERNOR RECONFIGURE;
PRINT CONCAT('grown in ', DATEDIFF(second, @started, SYSUTCDATETIME()), ' s');
