"""The backups that msdb remembers. Today it's the newest 64 of all kinds, so with a log backup every 5 minutes the last full one is missing after 5 hours.
How to give each kind places of its own, and what that costs with a long history: 40 databases, a log backup every 5 minutes, one differential a day, one
full backup a week, and the last full one 8 days ago."""
import re
from pathlib import Path
SAME_AS, BESIDE_A_CHANGE, OVERLOADED_PLANS, FOUND = {}, [], False, {}
ROWS = {"medium": 200000, "large": 1000000}

GROW = """SET NOCOUNT ON; DECLARE @media int=(SELECT MAX(media_set_id) FROM msdb.dbo.backupmediaset), @rows int={rows}, @now datetime=GETDATE();
IF @media IS NULL BEGIN INSERT msdb.dbo.backupmediaset(media_uuid, media_family_count, software_name) VALUES (NEWID(), 1, N'measured'); SET @media=SCOPE_IDENTITY() END;
DELETE msdb.dbo.backupset WHERE NOT EXISTS(SELECT 1 FROM msdb.dbo.restorehistory r WHERE r.backup_set_id=backupset.backup_set_id) AND backup_set_id NOT IN (SELECT backup_set_id FROM msdb.dbo.backupfile) AND backup_set_id NOT IN (SELECT backup_set_id FROM msdb.dbo.backupfilegroup);
DECLARE @at int=0;
WHILE @at<@rows BEGIN
 INSERT msdb.dbo.backupset(backup_set_uuid, media_set_id, type, database_name, database_guid, server_name, machine_name, user_name, recovery_model,
  backup_start_date, backup_finish_date, first_lsn, last_lsn, checkpoint_lsn, database_backup_lsn, backup_size, compressed_backup_size, is_copy_only, is_damaged)
 SELECT NEWID(), @media, CASE WHEN (@rows/40-value/40)%2016=2015 AND @rows/40-value/40>2016 OR value/40=1 THEN 'D' WHEN (value/40)%288=7 THEN 'I' ELSE 'L' END,
  IIF(value%40=0, N'measured', CONCAT(N'other_', value%40)), IIF(value%40=0, (SELECT database_guid FROM sys.database_recovery_status WHERE database_id=DB_ID(N'measured')), 0x1),
  @@SERVERNAME, N'measured', N'the job of the backups', N'FULL', DATEADD(minute, -5*(@rows/40-value/40), @now), DATEADD(second, 20, DATEADD(minute, -5*(@rows/40-value/40), @now)),
  value, value+1, value, 1, 1000000, 500000, 0, 0
 FROM app.series(@at+1, @at+50000) s ORDER BY s.value;
 SET @at+=50000;
END;
UPDATE STATISTICS msdb.dbo.backupset;
SELECT CONCAT('KINDS ', type, ' ', COUNT(*), ' last ', CONVERT(varchar(30), MAX(backup_finish_date), 126)) FROM msdb.dbo.backupset WHERE database_name=N'measured' GROUP BY type;"""
ABOUT = """SET NOCOUNT ON; SELECT CONCAT('INDEX ', i.name COLLATE DATABASE_DEFAULT, ' ', i.type_desc COLLATE DATABASE_DEFAULT, ' (', STRING_AGG(CONCAT(c.name COLLATE DATABASE_DEFAULT, IIF(ic.is_included_column=1, ' included', '')), ', ') WITHIN GROUP (ORDER BY ic.is_included_column, ic.key_ordinal), ')')
FROM msdb.sys.indexes i JOIN msdb.sys.index_columns ic ON ic.object_id=i.object_id AND ic.index_id=i.index_id JOIN msdb.sys.columns c ON c.object_id=i.object_id AND c.column_id=ic.column_id
WHERE i.object_id=OBJECT_ID(N'msdb.dbo.backupset') GROUP BY i.name, i.type_desc;
SELECT CONCAT('SIZE ', index_id, ' ', SUM(row_count), ' rows ', SUM(used_page_count), ' pages') FROM msdb.sys.dm_db_partition_stats WHERE object_id=OBJECT_ID(N'msdb.dbo.backupset') GROUP BY index_id;"""

def prepare(server, size, year):
    if size["name"] in ROWS: print(server.sql(GROW.format(rows=ROWS[size["name"]]), database="measured"), flush=True)
    print(server.sql(ABOUT, database="measured"), flush=True)
    FOUND["guid"] = server.value("SELECT CONVERT(varchar(36), database_guid) FROM sys.database_recovery_status WHERE database_id=DB_ID(N'measured')", database="measured").strip()

def call(sql):
    quoted = "N'" + sql.replace("'", "''") + "'"
    return f"EXEC sys.sp_executesql {quoted}, N'@P1 bigint,@P2 nvarchar(128),@P3 nvarchar(128)', @P1=65, @P2=N'{FOUND['guid']}', @P3=N'measured'"

MINE = "b.database_guid=CONVERT(uniqueidentifier,@P2) AND b.database_name=@P3"
SHOWN = """b.backup_set_id,b.backup_set_uuid,b.database_guid,b.database_name,b.family_guid,b.first_recovery_fork_guid,b.last_recovery_fork_guid,
 CONVERT(varchar(33),CAST(b.backup_start_date AS datetime2),126) AS started_without_offset,CONVERT(varchar(33),CAST(b.backup_finish_date AS datetime2),126) AS finished_without_offset,
 b.time_zone,b.type AS backup_type,CONVERT(varchar(40),b.backup_size) AS size_bytes,CONVERT(varchar(40),b.compressed_backup_size) AS compressed_size_bytes,b.user_name,b.server_name,b.machine_name,
 CONVERT(varchar(40),b.first_lsn) AS first_lsn,CONVERT(varchar(40),b.last_lsn) AS last_lsn,b.is_copy_only,b.is_snapshot,b.has_backup_checksums,b.is_damaged,b.begins_log_chain,b.has_incomplete_metadata"""
TODAY = f"SELECT TOP(@P1) /* culprit */ {SHOWN}\nFROM msdb.dbo.backupset b WHERE {MINE} ORDER BY b.backup_set_id DESC OPTION(MAXDOP 1)"
NEWEST = f"""DECLARE /* culprit */ @kept TABLE(id int NOT NULL PRIMARY KEY); DECLARE @oldest int;
INSERT @kept SELECT TOP(@P1) /* culprit */ b.backup_set_id FROM msdb.dbo.backupset b WHERE {MINE} ORDER BY b.backup_set_id DESC OPTION(MAXDOP 1);
IF @@ROWCOUNT=@P1 BEGIN SELECT /* culprit */ @oldest=MIN(id) FROM @kept;
"""
SHOW = f"""END;
SELECT /* culprit */ {SHOWN}
FROM @kept k JOIN msdb.dbo.backupset b ON b.backup_set_id=k.id ORDER BY k.id DESC OPTION(MAXDOP 1,LOOP JOIN)"""
KINDS = "(VALUES('D'),('I'),('F'),('G'),('P'),('Q')) kind(type)"
def of_each(kinds, places, hint="", since=""):
    return f"""INSERT @kept SELECT /* culprit */ found.id FROM {kinds} CROSS APPLY(SELECT TOP({places}) b.backup_set_id AS id FROM msdb.dbo.backupset b{hint} WHERE {MINE}
 AND b.type=kind.type AND b.backup_set_id<@oldest{since} ORDER BY b.backup_set_id DESC) found OPTION(MAXDOP 1,LOOP JOIN);
"""
ONE_PASS = f"""DECLARE @d int,@i int,@f int,@g int,@p int,@q int;
SELECT /* culprit */ @d=MAX(CASE WHEN b.type='D' THEN b.backup_set_id END),@i=MAX(CASE WHEN b.type='I' THEN b.backup_set_id END),@f=MAX(CASE WHEN b.type='F' THEN b.backup_set_id END),
 @g=MAX(CASE WHEN b.type='G' THEN b.backup_set_id END),@p=MAX(CASE WHEN b.type='P' THEN b.backup_set_id END),@q=MAX(CASE WHEN b.type='Q' THEN b.backup_set_id END)
FROM msdb.dbo.backupset b WHERE {MINE} AND b.backup_set_id<@oldest AND b.type<>'L' OPTION(MAXDOP 1);
INSERT @kept SELECT id FROM (VALUES(@d),(@i),(@f),(@g),(@p),(@q)) one(id) WHERE id IS NOT NULL;
"""
GROUPED = f"INSERT @kept SELECT /* culprit */ MAX(b.backup_set_id) FROM msdb.dbo.backupset b WHERE {MINE} AND b.backup_set_id<@oldest AND b.type<>'L' GROUP BY b.type OPTION(MAXDOP 1);\n"
NOT_LOGS = f"""INSERT @kept SELECT TOP(16) /* culprit */ b.backup_set_id FROM msdb.dbo.backupset b WHERE {MINE} AND b.backup_set_id<@oldest AND b.type<>'L' ORDER BY b.backup_set_id DESC OPTION(MAXDOP 1);
"""

# Everything at once: each backup of the database gets its place in its kind and among all.
RANKED = f"""SELECT /* culprit */ {SHOWN}
FROM (SELECT b.backup_set_id,ROW_NUMBER() OVER(ORDER BY b.backup_set_id DESC) AS place,ROW_NUMBER() OVER(PARTITION BY b.type ORDER BY b.backup_set_id DESC) AS of_kind
 FROM msdb.dbo.backupset b WHERE {MINE}) k JOIN msdb.dbo.backupset b ON b.backup_set_id=k.backup_set_id WHERE k.place<=@P1 OR k.of_kind<=8 ORDER BY b.backup_set_id DESC OPTION(MAXDOP 1,LOOP JOIN)"""

def variants(numbers, year, base, columns):
    found = {"ranked": RANKED, "today": TODAY, "eight-of-each": NEWEST + of_each(KINDS, 8) + SHOW, "one-of-each": NEWEST + of_each(KINDS, 1) + SHOW,
             "eight-full-one-other": NEWEST + of_each("(VALUES('D')) kind(type)", 8) + NOT_LOGS + SHOW, "one-pass": NEWEST + ONE_PASS + SHOW, "grouped": NEWEST + GROUPED + SHOW,
             "not-logs": NEWEST + NOT_LOGS + SHOW, "only-full": NEWEST + of_each("(VALUES('D')) kind(type)", 8) + SHOW,
             "since-200000": NEWEST + of_each(KINDS, 8, since=" AND b.backup_set_id>@oldest-200000") + SHOW}
    # The same database without a single full backup: nothing ends the search.
    return {name: [call(sql)] for name, sql in found.items()}
