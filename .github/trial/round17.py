"""The question about the database that each read asks first. On an overloaded SQL Server 2025 with 2,000 tables, compiling it took 158 to 1,943 ms, more
than 500 ms in 9 of 16 cases (53193830930 and earlier runs). Its CPU is 65 to 130 ms. Each copy has a text of its own, so each is compiled."""
import json
from pathlib import Path
import importlib.util
def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py")); found = importlib.util.module_from_spec(spec); spec.loader.exec_module(found); return found
call = module("round2").call
SAME_AS, BESIDE_A_CHANGE, OVERLOADED_PLANS = {}, [], False
COPIES = 6

def one(text, old, new):
    assert text.count(old) == 1, (text.count(old), old[:200])
    return text.replace(old, new)

def variants(numbers, year, base, columns):
    today = json.loads(Path(__file__).with_name("statements-identity.json").read_text())["identity"]
    LEVEL = "(SELECT compatibility_level FROM sys.databases WHERE name=@culprit_catalog_current_name) AS compatibility_level"
    NAMED = "WHERE sd.name=@culprit_catalog_current_name"
    HINTS = "OPTION(MAXDOP 1, LOOP JOIN)"
    FILES = " LEFT JOIN sys.database_files df ON df.file_id=1 AND df.type=0"
    SESSION = "LEFT JOIN sys.dm_exec_sessions collector ON collector.session_id=@@SPID"
    RECOVERY = "LEFT JOIN sys.database_recovery_status recovery ON recovery.database_id=sd.database_id"
    forced = lambda text: text.replace(HINTS, "OPTION(MAXDOP 1, LOOP JOIN, FORCE ORDER)")
    once = one(one(today, LEVEL, "a.own_level AS compatibility_level"), "SELECT CAST(NULL AS int) AS session_id,", "SELECT CAST(NULL AS int) AS session_id,sd.compatibility_level AS own_level,")
    # The row of the database goes into variables first. What follows joins three small views.
    aside = one(one(one(today, LEVEL, "@level AS compatibility_level"), "FROM sys.databases sd" + FILES, "FROM (SELECT @id AS database_id,@name AS name,@created AS create_date WHERE @id IS NOT NULL) sd" + FILES), NAMED, "")
    aside = one(aside, "SELECT TOP (@P1) /* culprit */", "DECLARE @id int,@name sysname,@created datetime,@level tinyint;\n"
                "SELECT /* culprit */ @id=database_id,@name=name,@created=create_date,@level=compatibility_level FROM sys.databases WHERE name=@culprit_catalog_current_name OPTION(MAXDOP 1, LOOP JOIN);\n"
                "SELECT TOP (@P1) /* culprit */")
    # How much each view has to do with it.
    without_files = one(one(once, FILES, ""), "CONVERT(varchar(36),df.file_guid) AS database_file_guid,CONVERT(varchar(30),df.create_lsn) AS database_file_create_lsn,", "")
    without_recovery = one(one(once, RECOVERY, ""), "CONVERT(varchar(36),recovery.database_guid) AS database_guid,CONVERT(varchar(36),recovery.recovery_fork_guid) AS recovery_fork_guid,", "")
    start = once.index(" collector.session_id AS collector_session_id,"); end = once.index(" FROM sys.databases sd")
    without_session = one(once[:start] + " 1 AS nothing\n" + once[end:], SESSION, "")
    alone = "SELECT TOP (@P1) /* culprit */ database_id,name,create_date,compatibility_level FROM sys.databases WHERE name=DB_NAME() OPTION(MAXDOP 1, LOOP JOIN)"
    found = {"today": today, "today-forced": forced(today), "once": once, "once-forced": forced(once),
             "once-by-id": one(once, NAMED, "WHERE sd.database_id=@culprit_catalog_current_id"), "aside": aside, "aside-forced": forced(aside),
             "without-files": without_files, "without-recovery": without_recovery, "without-session": without_session, "databases-alone": alone}
    TEXTS.update(found)
    return {name: [call(f"{sql}\n/* {name} {copy} */", (1,)) for copy in range(COPIES)] for name, sql in found.items()}

TEXTS = {}
def repeated():
    """Whether the plan stays in the cache, so that only the first read pays for it. Each keeps one text."""
    return {name: call(f"{TEXTS[name]}\n/* {name} again and again */", (1,)) for name in ("today", "once-forced", "aside-forced", "databases-alone")}
