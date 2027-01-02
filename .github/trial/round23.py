"""The statement about the replicas of one database, on a server with 300 more databases in groups of 30. Without a hint it asks for query memory and gets no answer
while memory is short. With LOOP JOIN it needed more than 1.2 s on the overloaded server (53063115631). Which view is slow, and does the number of the group help?"""
import json
from pathlib import Path
import importlib.util
def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py")); found = importlib.util.module_from_spec(spec); spec.loader.exec_module(found); return found
tell = module("round21").tell
SAME_AS, OVERLOADED_PLANS = {}, True
VIEWS = ("dm_hadr_database_replica_states", "availability_replicas", "dm_hadr_availability_replica_states", "availability_groups", "dm_hadr_availability_group_states")

def one(text, old, new):
    assert text.count(old) == 1, (text.count(old), old[:200])
    return text.replace(old, new)

def prepare(server, size, year):
    server.replicate(300)
    tell(server, "how many", "SELECT CONCAT('SEEN groups ', (SELECT COUNT(*) FROM sys.availability_groups), ' states ', (SELECT COUNT(*) FROM sys.dm_hadr_database_replica_states), "
                             "' of this database ', (SELECT COUNT(*) FROM sys.dm_hadr_database_replica_states WHERE database_id = DB_ID()), ' replica in sys.databases ', "
                             "(SELECT CONVERT(varchar(40), replica_id) FROM sys.databases WHERE database_id = DB_ID()))")
    for view in VIEWS: print(f"VIEW {view}", server.sql(f"SET NOCOUNT ON; SELECT REPLACE(REPLACE(OBJECT_DEFINITION(OBJECT_ID(N'sys.{view}')), CHAR(10), ' '), CHAR(13), '')", check=False), flush=True)

def variants(numbers, year, base, columns):
    sent = json.loads(Path(__file__).with_name("statements-group5.json").read_text())["mssql.replication"][7]
    start, end = "EXEC sys.sp_executesql N'", "OPTION(MAXDOP 1,LOOP JOIN)';"
    inner = sent[sent.index(start) + len(start):sent.index(end)]
    assert "'" not in inner
    plain, loop, forced, by_loop_only = "OPTION(MAXDOP 1)", "OPTION(MAXDOP 1,LOOP JOIN)", "OPTION(MAXDOP 1,LOOP JOIN,FORCE ORDER)", "OPTION(MAXDOP 1,LOOP JOIN,NO_PERFORMANCE_SPOOL)"
    WHERE = " WHERE drs.database_id=DB_ID() "
    group = ("DECLARE @group uniqueidentifier; SELECT /* culprit */ TOP (1) @group=ar.group_id FROM sys.databases d JOIN sys.availability_replicas ar ON ar.replica_id=d.replica_id "
             "WHERE d.database_id=DB_ID() OPTION(MAXDOP 1,LOOP JOIN);\n")
    grouped = one(inner, WHERE, " WHERE drs.database_id=DB_ID() AND drs.group_id=@group ")
    for short in ("ar", "ars"): grouped = one(grouped, f"ON {short}.replica_id=drs.replica_id AND {short}.group_id=drs.group_id", f"ON {short}.replica_id=drs.replica_id AND {short}.group_id=@group")
    for short in ("ag", "ags"): grouped = one(grouped, f"ON {short}.group_id=drs.group_id", f"ON {short}.group_id=@group")
    after = inner[inner.index(" FROM sys.dm_hadr_database_replica_states drs"):]
    select = "SELECT /* culprit */ "
    states = f"{select}drs.* FROM sys.dm_hadr_database_replica_states drs WHERE drs.database_id=DB_ID() "
    rest = (f"{select}ar.*,ars.role,ars.connected_state,ars.synchronization_health AS h,ars.last_connect_error_number,ag.name,ags.primary_replica,ags.synchronization_health AS g FROM sys.availability_replicas ar "
            "LEFT JOIN sys.dm_hadr_availability_replica_states ars ON ars.replica_id=ar.replica_id AND ars.group_id=@group LEFT JOIN sys.availability_groups ag ON ag.group_id=@group "
            "LEFT JOIN sys.dm_hadr_availability_group_states ags ON ags.group_id=@group WHERE ar.group_id=@group ")
    found = {"today": [inner + plain], "loop": [inner + loop], "loop-no-spool": [inner + by_loop_only], "forced": [inner + forced],
             "grouped": [group + grouped + plain], "grouped-loop": [group + grouped + loop], "grouped-forced": [group + grouped + forced],
             "states-alone": [states + plain], "states-alone-loop": [states + loop], "group-alone": [group + "SELECT @group"],
             "rest-of-the-group": [group + rest + plain], "rest-of-the-group-loop": [group + rest + loop],
             "without-states-of-replicas": [one(one(states, "drs.*", "drs.replica_id,ar.replica_server_name,ag.name"), " WHERE drs", " LEFT JOIN sys.availability_replicas ar ON ar.replica_id=drs.replica_id LEFT JOIN sys.availability_groups ag ON ag.group_id=drs.group_id WHERE drs") + loop]}
    for view in VIEWS[1:]: found[view + "-alone"] = [group + f"{select}* FROM sys.{view} WHERE group_id=@group " + loop]
    for name in found:
        if name.startswith(("loop", "forced", "grouped")): SAME_AS[name] = "today"
    return found
