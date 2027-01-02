"""The second statement of the backup history as it's in the product: the newest usable backup of each kind among the 10,000 that are older than the list.
5,000 backups of the database in 200,000 (all are looked at) and 25,000 in a million (the bound ends it). No sort, so an overloaded server gives it what it needs."""
from round18 import *
from round18 import FOUND, SHOWN, TODAY, prepare as grow, call as call18
SAME_AS, BESIDE_A_CHANGE, OVERLOADED_PLANS = {}, [], False
KINDS = "DILFGPQ"
def older():
    return f"""DECLARE /* culprit */ @looked_at int,{','.join(f'@newest_{k} int' for k in KINDS)};
SELECT /* culprit */ @looked_at=COUNT(*),{','.join(f"@newest_{k}=MAX(CASE WHEN older.type='{k}' THEN older.backup_set_id END)" for k in KINDS)}
FROM (SELECT TOP(@P1) b.backup_set_id,b.type FROM msdb.dbo.backupset b
 WHERE b.database_guid=CONVERT(uniqueidentifier,@P2) AND b.database_name=@P3 AND b.backup_set_id<@P4
 AND b.backup_finish_date IS NOT NULL AND ISNULL(b.is_damaged,0)=0 ORDER BY b.backup_set_id DESC) older OPTION(MAXDOP 1);
SELECT /* culprit */ CASE WHEN @looked_at<@P1 THEN 1 ELSE 0 END AS saw_all,{SHOWN}
FROM (VALUES {','.join(f'(@newest_{k})' for k in KINDS)}) newest(id) LEFT JOIN msdb.dbo.backupset b ON b.backup_set_id=newest.id OPTION(MAXDOP 1,LOOP JOIN)"""

def prepare(server, size, year):
    grow(server, size, year)
    FOUND["below"] = int(server.value("SELECT MIN(backup_set_id) FROM (SELECT TOP(57) backup_set_id FROM msdb.dbo.backupset WHERE database_name=N'measured' ORDER BY backup_set_id DESC) n", database="measured") or 1)

def call(sql, most):
    quoted = "N'" + sql.replace("'", "''") + "'"
    return f"EXEC sys.sp_executesql {quoted}, N'@P1 bigint,@P2 nvarchar(128),@P3 nvarchar(128),@P4 bigint', @P1={most}, @P2=N'{FOUND['guid']}', @P3=N'measured', @P4={FOUND['below']}"

def variants(numbers, year, base, columns):
    return {"today": [call18(TODAY)], "older-kinds": [call(older(), 10000)], "older-kinds-5000": [call(older(), 5000)], "older-kinds-all": [call(older(), 100000000)]}
