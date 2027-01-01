#!/usr/bin/env python3
"""Measure what each SQL Server investigation costs the server, at three sizes, on a disposable server of its own.

usage: python3 -B dev/measure_investigations.py OUTPUT.json [--sizes small,medium,large] [--rounds 5] [--reads ID,...] [--record]
       [--memory-gb N] [--image IMAGE]
       ... --polled server --reads ID,...
       ... --states calm,cpu_60,cpu_85,cpu_100,no_free_workers,query_memory_full,log_full --rounds 16 --reads ID,...

The reads go through Culprit's own reader (`investigation_cost.rs` in SQL Server's host package), and the numbers are the server's own:
an Extended Events session records each statement that Culprit sent. Nothing here judges a number: `--record` writes the worst
ones to `measured_cost.json` under the release of the image, and the test beside that file holds each row against them. A read that
gave no answer has no cost, so nothing is recorded for it.

With `--polled server` each question is one after the poll of the whole server. Only the reads that also look there can be asked so, and
their numbers are those of both runs, whichever are worse.

With `--states` the reads are asked during one shortage after the other instead. The result has the lowest and the worst run of each
state, and how often a read got no answer. The first run of a stage finds no page in memory and is told apart from the others.
"""

import argparse
from collections import Counter
from contextlib import contextmanager
from itertools import groupby
import json
import os
import platform
from pathlib import Path
import re
import resource
import secrets
import subprocess
import sys
import time

import mssql_clock
import read_cost
from read_cost import BUDGET, ROOT, built

IMAGE = "mcr.microsoft.com/mssql/server:2022-latest"
TEST = "bindings::mssql::native_captures::investigation_cost::every_declared_read_is_sent_through_its_installed_source"
# With 4 GB the server of the largest size has no memory left for the script's own statements, and with 8 GB it still says that its memory
# is low. The numbers of the other sizes were measured with 4 GB.
SIZES = {
    "small": dict(tables=100, partitions=10, rowgroups=10, in_memory=5, captured=1, searched=5, jobs=5, outcomes=100, backups=500, suspects=10,
                  databases=5, pools=2, plans=300, sessions=20, waiting=4, granting=8, paging=8, health_mb=1, searches=20, replicated=3, memory_gb=4),
    "medium": dict(tables=2000, partitions=1000, rowgroups=500, in_memory=25, captured=10, searched=50, jobs=50, outcomes=10000, backups=20000,
                   suspects=100, databases=25, pools=10, plans=5000, sessions=200, waiting=40, granting=16, paging=16, health_mb=50, searches=200,
                   replicated=25, memory_gb=4),
    "large": dict(tables=10000, partitions=10000, rowgroups=5000, in_memory=100, captured=50, searched=300, jobs=500, outcomes=100000,
                  backups=300000, suspects=1000, databases=100, pools=40, plans=30000, sessions=1000, waiting=200,
                  granting=64, paging=40, health_mb=500, searches=600, replicated=300, memory_gb=12),
}
RECORD = ROOT / "crates/engines/mssql/knowledge/src/capture_recipes/measured_cost.json"
COMPILATION = ("mssql.focused-compiler-admission", "mssql.focused-shared-compiler-admission")
# These ask about a request that waits for memory.
MEMORY = ("mssql.focused-request-memory",)
# With this read the measured database is a replica. Its log keeps every change then, so measure it apart from the others.
REPLICAS = "mssql.replication"
# Only this read is asked on a second server, which has a readable copy of the measured database. One size for each server is enough: it is a
# question about one request.
ON_A_COPY = "mssql.readable-secondary-recovery"
# It asks for the plans of as many statements as one incident names.
NAMING, NAMED = "mssql.statement-definitions", 5
# How many rows the lists of two reads have at most. If there is more, they ask once more for what matters most.
MOST_PAGE_WAITS, MOST_TASKS = 64, 200
# The image of 2017 has older tools than the others, in a folder of another name.
SQLCMD = ("sh", "-c", 'exec "$(ls -d /opt/mssql-tools*/bin | tail -n 1)/sqlcmd" "$@"', "sqlcmd")
# What the server writes down: everything that Culprit's reader sends, and what this script sends again in its place.
CULPRIT = "(sqlserver.client_app_name = N'culprit' OR sqlserver.client_hostname = N'again')"
EVENTS = """
IF EXISTS (SELECT 1 FROM sys.server_event_sessions WHERE name = N'measured') DROP EVENT SESSION measured ON SERVER;
CREATE EVENT SESSION measured ON SERVER {events}
 ADD TARGET package0.event_file(SET filename = N'/var/opt/mssql/log/{name}.xel', max_file_size = 200)
 WITH (MAX_MEMORY = 16 MB, EVENT_RETENTION_MODE = ALLOW_SINGLE_EVENT_LOSS, MAX_DISPATCH_LATENCY = 1 SECONDS);
ALTER EVENT SESSION measured ON SERVER STATE = START;"""
ALWAYS = ("sqlserver.rpc_completed", "sqlserver.sql_batch_completed", "sqlserver.sort_warning", "sqlserver.hash_warning", "sqlserver.attention",
          "sqlserver.transaction_log")
# A showplan of each statement and each lock on a table cost too much to be there while the cost is measured.
DETAIL = ("sqlserver.query_post_execution_showplan",)
# A wait that says why a statement took long. There are few of these, so writing them down costs the measured statements nothing.
LONG_WAIT = "sqlos.wait_completed({actions} WHERE duration > 50 AND {culprit})"
LOCKS = " AND resource_type = 5 AND mode > 1 AND database_id = {database} AND object_id > 1000"
# An event as one line of XML, without the plan inside it.
READ_EVENTS = """SET NOCOUNT ON;
SELECT REPLACE(REPLACE(IIF(plan_at = 0, line, STUFF(line, plan_at, CHARINDEX(N'</data>', line, plan_at) - plan_at, N'')), CHAR(10), N'&#10;'), CHAR(13), N'')
FROM (SELECT event_data AS line, CHARINDEX(N'<data name="showplan_xml"', event_data) AS plan_at
      FROM sys.fn_xe_file_target_read_file(N'/var/opt/mssql/log/{name}*.xel', NULL, NULL, NULL)) events"""
# A database comes into a group only with its whole log and a backup.
JOINED = """ALTER DATABASE {database} SET RECOVERY FULL; BACKUP DATABASE {database} TO DISK = N'/var/opt/mssql/data/measured_first.bak' WITH INIT;
ALTER AVAILABILITY GROUP {group} ADD DATABASE {database};"""
NUMBERS = ("cpu_time", "duration", "logical_reads", "physical_reads", "writes", "row_count", "dop", "object_id", "log_record_size", "database_id")
TEMPDB = 2


def parsed(line):
    """One event: its name, its numbers, who caused it and the start of its text."""
    line = re.sub(r"<!\[CDATA\[(.*?)\]\]>", lambda text: text[1].replace("<", "&lt;"), line)
    values = dict(re.findall(r'<(?:data|action) name="(\w+)"[^>]*><value>([^<]*)</value>', line))
    named = lambda what: next(iter(re.findall(rf'<data name="{what}"><value>\d+</value><text>([^<]*)', line)), None)
    return {"event": re.search(r'<event name="(\w+)"', line)[1], "sequence": int(values["event_sequence"]), "login": values.get("username", ""),
            "query_hash": values.get("query_hash", "0"), "mode": named("mode"), "wait_type": named("wait_type"), "text": (values.get("statement") or values.get("batch_text") or "").replace("&#10;", "\n"),
            "error": f"{values['error_number']}: {values.get('message', '')}" if "error_number" in values else None,
            **{name: int(values.get(name) or 0) for name in NUMBERS}}


# As long as a statement of an investigation may take.
STATEMENT_SECONDS = "4"
# What the reader sets on each of its sessions.
SETTINGS = "SET LOCK_TIMEOUT 2000; SET DEADLOCK_PRIORITY LOW; SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;"


# So the driver says that it had no connection yet, and no statement was sent.
BEFORE_THE_LOGIN = ("Client unable to establish connection", "while establishing a connection")
# Through this port the server lets in one administrator, with a worker and memory that it keeps for that.
KEPT_FREE = "127.0.0.1,1434"
# How many workers and how much memory the server has left, and who has 50 MB of it or more. Nothing here is sorted or grouped, because
# during a shortage of query memory this would wait too. What SQL Server calls its physical memory in use says 4096 MB on Linux with a limit
# of 3 GB and with one of 6 GB, so this shows what it has committed instead.
ROOM = """SET NOCOUNT ON; SET LOCK_TIMEOUT 2000; SELECT CONCAT(
 (SELECT SUM(current_workers_count) FROM sys.dm_os_schedulers WHERE status = N'VISIBLE ONLINE'), ' of ', i.max_workers_count, ' workers, ',
 (SELECT SUM(work_queue_count) FROM sys.dm_os_schedulers WHERE status = N'VISIBLE ONLINE'), ' tasks wait for one, ',
 (SELECT COUNT(*) FROM sys.dm_exec_connections), ' connections, SQL Server has committed ', i.committed_kb / 1024, ' MB and wants ',
 i.committed_target_kb / 1024, ' MB', CASE WHEN p.process_physical_memory_low = 1 THEN ', and its memory is low' END, '. It sees ',
 m.total_physical_memory_kb / 1024, ' MB with ', m.available_physical_memory_kb / 1024, ' MB free',
 CASE WHEN m.system_low_memory_signal_state = 1 THEN ', and that is low' END, ': ',
 (SELECT STRING_AGG(CONCAT(REPLACE(type, N'MEMORYCLERK_', N''), ' ', (pages_kb + virtual_memory_committed_kb) / 1024), ', ')
  FROM sys.dm_os_memory_clerks WHERE pages_kb + virtual_memory_committed_kb >= 51200))
FROM sys.dm_os_sys_info i CROSS JOIN sys.dm_os_process_memory p CROSS JOIN sys.dm_os_sys_memory m OPTION (MAXDOP 1)"""
# What the container has used of its memory. `anon` belongs to its programs, and `file` is the cache of its files.
CONTAINER = "cd /sys/fs/cgroup && head -n 20 memory.max memory.current memory.peak memory.events pids.current pids.max && grep -E '^(anon|file) ' memory.stat"


# Nobody gave the statement query memory in time.
NO_QUERY_MEMORY = "Msg 8645,"


def once_it_has_memory(ask, tries=10, pause=10):
    """What the server answers as soon as it has query memory for the question. Some questions of this script need a little, and one that
    fails on an overloaded server would take everything with it that was measured there."""
    for _ in range(tries - 1):
        try:
            return ask()
        except RuntimeError as refused:
            if NO_QUERY_MEMORY not in str(refused):
                raise
            time.sleep(pause)
    return ask()


class Server(read_cost.Container):
    """`--attach` uses a running container instead of its own and leaves it alone."""

    def __init__(self, attached, image, memory_gb=4):
        super().__init__(attached, memory_gb, os.environ["CULPRIT_COST_SA_PASSWORD"] if attached else None)
        self.others = f"Cost!{secrets.token_hex(16)}Aa9"
        self.secrets.append(self.others)
        self.image = image
        self.tables = set()
        self.release = None

    def begin(self):
        mssql_clock.start_until_right(self.start, self.restart, self.clock_speed)

    def start(self):
        self.run(self.image, port=1433, options=("--pull=never", "--platform", "linux/amd64"),
                 environment={"ACCEPT_EULA": "Y", "MSSQL_PID": "Developer", "MSSQL_AGENT_ENABLED": "true", "MSSQL_ENABLE_HADR": "1",
                              "MSSQL_MEMORY_LIMIT_MB": str(self.memory_gb * 768), "MSSQL_SA_PASSWORD": self.password})

    def wait_until_ready(self):
        self.port = self.published(1433)
        # Database recovery can finish before the Agent procedure used in prepare() is available.
        ready = """IF EXISTS (SELECT 1 FROM sys.databases WHERE state <> 0)
 OR NOT EXISTS (SELECT 1 FROM sys.configurations WHERE name = N'Agent XPs' AND CONVERT(int,value_in_use) = 1)
 THROW 51000, 'starting', 1"""
        self.wait_for(lambda: self.sql(ready, check=False) is not None, "SQL Server and SQL Server Agent")

    def clock_speed(self):
        self.wait_for(lambda: self.sql("SELECT 1", check=False) is not None, "SQL Server")
        return mssql_clock.speed(self.sql(mssql_clock.SPEED))

    def sql(self, text, *, database="master", check=True, variables=None, timeout=3600, host="measuring", exactly=False,
            login="sa", at="localhost"):
        password = {"sa": self.password, "marker": self.others}[login]
        given = [argument for name, value in (variables or {}).items() for argument in ("-v", f"{name}={value}")]
        done = subprocess.run(["docker", "exec", "-i", "-e", "SQLCMDPASSWORD", self.name, *SQLCMD, "-C",
                               "-S", at, "-U", login, "-H", host, "-d", database, "-l", "30", "-y", "0", *(["-I", "-x", "-t", STATEMENT_SECONDS] if exactly else ["-b", *given])],
                              input=text, capture_output=True, text=True, timeout=timeout,
                              env={**os.environ, "SQLCMDPASSWORD": password})
        if done.returncode and check:
            said = self.redacted(done.stdout + done.stderr)
            if any(words in said for words in BEFORE_THE_LOGIN):
                print(f"the server took no connection: {self.condition()}", flush=True)
            raise RuntimeError(f"SQL failed: {said[-2000:]}")
        return None if done.returncode else done.stdout

    def condition(self):
        """What the server and its container say about themselves when nobody else gets in. Each part can fail, and the others still count."""
        def of_docker(*command):
            done = subprocess.run(["docker", *command], check=False, capture_output=True, text=True, timeout=60)
            return self.redacted(done.stdout + done.stderr)

        told = []
        for ask in (lambda: self.sql(ROOM, check=False, at=KEPT_FREE, timeout=60),
                    lambda: of_docker("exec", self.name, "sh", "-c", CONTAINER),
                    lambda: of_docker("logs", "--tail", "60", self.name)):
            try:
                told.append(ask() or "no answer")
            except subprocess.TimeoutExpired:
                told.append("no answer within a minute")
        return "\n".join(map(str.strip, told))

    def value(self, text, **options):
        """What one question of this script finds out. An overloaded server can lack the query memory for it for a while."""
        return once_it_has_memory(lambda: self.sql(f"SET NOCOUNT ON; {text}", **options)).strip()

    def room(self):
        """What is left after a stage, as the server and its container say it."""
        said = subprocess.run(["docker", "exec", self.name, "cat", "/sys/fs/cgroup/memory.stat"], check=False, capture_output=True, text=True).stdout
        container = [f"{name} {int(used) >> 20} MB" for name, used in re.findall(r"^(anon|file) (\d+)$", said, re.M)]
        return ". Its container has ".join(filter(None, [self.value(ROOM), " and ".join(container)]))

    @contextmanager
    def processors(self, seen):
        """How busy the server's processors are until the block ends, in percent of all that it has."""
        count = int(self.value("SELECT cpu_count FROM sys.dm_os_sys_info"))
        before, started = self.processor_seconds(), time.monotonic()
        yield
        seen["cpu_percent"] = round(100 * (self.processor_seconds() - before) / (time.monotonic() - started) / count)

    def prepare(self):
        """The measured database, a login for the marks, and one that has rights in this database only."""
        self.sql("""IF DB_ID(N'measured') IS NULL CREATE DATABASE measured;
ALTER DATABASE measured SET RECOVERY SIMPLE; ALTER DATABASE measured SET MIXED_PAGE_ALLOCATION ON;
ALTER DATABASE measured SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE, QUERY_CAPTURE_MODE = ALL, MAX_STORAGE_SIZE_MB = 2000);
EXEC msdb.dbo.sp_set_sqlagent_properties @jobhistory_max_rows = -1, @jobhistory_max_rows_per_job = -1;
IF OBJECT_ID(N'tempdb.dbo.measured_hot') IS NULL
BEGIN
  CREATE TABLE tempdb.dbo.measured_hot(id int PRIMARY KEY, changes int NOT NULL);
  INSERT tempdb.dbo.measured_hot SELECT TOP (64) ROW_NUMBER() OVER (ORDER BY object_id) - 1, 0 FROM sys.all_objects;
END;""")
        # SQL Server 2019 has no smaller right than VIEW DATABASE STATE.
        smaller = self.value("SELECT IIF(EXISTS(SELECT 1 FROM sys.fn_builtin_permissions(N'DATABASE') "
                             "WHERE permission_name = N'VIEW DATABASE PERFORMANCE STATE'), ', VIEW DATABASE PERFORMANCE STATE', '')")
        for login in ("marker", "reader"):
            self.sql(f"""IF SUSER_ID(N'{login}') IS NOT NULL DROP LOGIN {login};
CREATE LOGIN {login} WITH PASSWORD = '{self.others}', CHECK_POLICY = OFF;""")
            self.sql(f"""DROP USER IF EXISTS {login}; CREATE USER {login} FOR LOGIN {login};
GRANT VIEW DATABASE STATE{smaller}, VIEW DEFINITION, SHOWPLAN TO {login};""", database="measured")

    def grow(self, size):
        """Bring the server to a size. Statements for the plan cache and Query Store are all different."""
        variables = {name: size[name] for name in ("tables", "partitions", "rowgroups", "in_memory", "captured", "searched", "jobs", "outcomes",
                                                   "backups", "suspects", "databases", "pools")}
        self.sql((ROOT / "dev/mssql/investigation-size.sql").read_text(), database="measured", variables=variables)
        # The history read finds these in Query Store.
        self.run_statements(size)
        # A shorter length ends the running interval with the next minute, so the history read finds all of this in a finished one.
        self.sql("""EXEC sys.sp_query_store_flush_db;
ALTER DATABASE measured SET QUERY_STORE (INTERVAL_LENGTH_MINUTES = 1); WAITFOR DELAY '00:01:01';
ALTER DATABASE measured SET QUERY_STORE (INTERVAL_LENGTH_MINUTES = 60);""", database="measured")
        # Each change of the length takes the plans of the database out of the cache. The reads of the cache have to find them.
        self.run_statements(size)
        self.fill_system_health(size["health_mb"])

    def run_statements(self, size):
        """As many statements as a server of this size keeps plans of, and some with a large plan."""
        self.sql(f"""SET NOCOUNT ON; DECLARE @i int = 0, @sql nvarchar(400);
IF (SELECT COUNT(*) FROM sys.dm_exec_cached_plans) >= {size['plans']} SET @i = {size['plans']};
WHILE @i < {size['plans']} BEGIN SET @i += 1;
 SET @sql = CONCAT(N'DECLARE @note varchar(200); SELECT @note = note FROM app.table_', @i % {size['tables']} + 1,
   N' AS t', @i, N' WHERE customer = 1 AND state IN (1, 2)'); EXEC (@sql); END;
-- Generated queries have such plans: a megabyte each, with a sort. The server builds the text of a plan each time somebody asks.
DECLARE @branches nvarchar(max) = (SELECT STRING_AGG(CAST(CONCAT(N'SELECT id, value FROM app.locked WHERE id = ', value) AS nvarchar(max)), N' UNION ALL ')
 FROM app.series(1, 500)); SET @i = 0;
WHILE @i < {NAMED} BEGIN SET @i += 1;
 DECLARE @wide nvarchar(max) = CONCAT(N'DECLARE @r int; SELECT @r = COUNT(*) FROM (SELECT TOP (1000000) * FROM (', @branches,
   N') u ORDER BY value) w /* measured wide ', @i, N' */'); EXEC (@wide); END;
-- Each of these searches two other columns, so the server recommends another index each time. It keeps at most 600 of them. Without the
-- last condition the plan is trivial, and the server recommends nothing.
SET @i = 0;
WHILE @i < {size['searches']} BEGIN SET @i += 1; DECLARE @a int = @i % 40 + 1; DECLARE @b int = (@a + @i / 40) % 40 + 1;
 SET @sql = CONCAT(N'DECLARE @r int; SELECT @r = SUM(id) FROM app.searched WHERE c', @a, N' = 7 AND c', @b, N' = 7 AND 1 = (SELECT 1)');
 EXEC (@sql); END;""", database="measured")

    def endpoint(self):
        """Where the servers of a group talk to each other. Its certificate says who is there, and what others may know of it comes back."""
        self.sql(f"""CREATE MASTER KEY ENCRYPTION BY PASSWORD = '{self.others}'; CREATE CERTIFICATE measured WITH SUBJECT = N'measured';
CREATE ENDPOINT measured STATE = STARTED AS TCP (LISTENER_PORT = 5022)
 FOR DATABASE_MIRRORING (ROLE = ALL, AUTHENTICATION = CERTIFICATE measured);""")
        return self.value("SELECT CONVERT(varchar(max), CERTENCODED(CERT_ID(N'measured')), 1)")

    def group(self, others=()):
        """The statement for an availability group without a cluster, for this server and the names of others that will join."""
        replica = ("N'{}' WITH (ENDPOINT_URL = N'tcp://{}:5022', AVAILABILITY_MODE = ASYNCHRONOUS_COMMIT, FAILOVER_MODE = MANUAL, SEEDING_MODE = AUTOMATIC, "
                   "SECONDARY_ROLE (ALLOW_CONNECTIONS = ALL))")
        members = ", ".join(replica.format(name, name) for name in (self.value("SELECT @@SERVERNAME"), *others))
        return f"CREATE AVAILABILITY GROUP {{}} WITH (CLUSTER_TYPE = NONE) FOR REPLICA ON {members};"

    def add_to_group(self):
        """The server sends the measured database to the others right away, and only once. So they have to be ready for it."""
        self.sql(JOINED.format(group="measured", database="measured"))
        self.wait_for(lambda: self.value("SELECT COUNT(*) FROM sys.dm_hadr_database_replica_states WHERE is_primary_replica = 1") == "1", "the replica")

    def replicate(self, others):
        """This server alone has a replica of the measured database and of so many others, 30 in each group. So the read of the replicas
        finds one, among all that the server lists."""
        create = self.group()
        if self.value("SELECT COUNT(*) FROM sys.availability_groups") == "0":
            self.endpoint()
            self.sql(create.format("measured"))
            self.add_to_group()
        there = int(self.value("SELECT COUNT(*) FROM sys.databases WHERE name LIKE N'replicated[_]%'"))
        self.sql("\nGO\n".join((create.format(f"replicated_{n}") + "\nGO\n" if n % 30 == 0 else "") + f"CREATE DATABASE replicated_{n}\nGO\n"
                               + JOINED.format(group=f"replicated_{n - n % 30}", database=f"replicated_{n}") for n in range(there, others)))

    def fill_system_health(self, megabytes):
        """Events that nobody asks for, and one failure for every 5 of them."""
        files = "N'/var/opt/mssql/log', N'system_health*.xel'"
        have = f"SELECT CONVERT(int, SUM(size_in_bytes) / 1048576) FROM sys.dm_os_enumerate_filesystem({files})"
        failures = "SELECT COUNT(*) FROM sys.fn_xe_file_target_read_file(N'system_health*.xel', NULL, NULL, NULL) WHERE object_name = N'error_reported'"
        if int(self.value(have)) >= megabytes and int(self.value(failures)) > 0:
            return
        event, failed = "sqlserver.sql_statement_completed", "sqlserver.error_reported"
        change = "ALTER EVENT SESSION system_health ON SERVER"
        self.sql(f"""{change} ADD EVENT {event}(WHERE sqlserver.client_hostname = N'measured');
IF EXISTS (SELECT 1 FROM sys.server_event_session_events WHERE name = N'error_reported' AND predicate NOT LIKE N'%measured%')
BEGIN
    {change} DROP EVENT {failed};
    {change} ADD EVENT {failed}(ACTION(package0.callstack, sqlserver.session_id, sqlserver.database_id, sqlserver.sql_text, sqlserver.tsql_stack)
      WHERE severity >= 20 OR error_number = 701 OR sqlserver.client_hostname = N'measured');
END;""")
        try:
            # An event holds the text of its statement, about 8 KB with its padding. A busy session drops some of them.
            count = 3000 if megabytes > 10 else 120
            padded = (f"SET NOCOUNT ON; DECLARE @i int = 0; WHILE @i < {count} BEGIN SET @i += /*{'x' * 7800}*/ 1; "
                      "IF @i % 5 = 0 BEGIN TRY RAISERROR(N'measured %d', 16, 1, @i) END TRY BEGIN CATCH SET @i += 0 END CATCH; END;")
            self.sql(padded, host="measured")
            while int(self.value(have)) < megabytes:
                self.sql(padded, host="measured")
        finally:
            self.sql(f"{change} DROP EVENT {event};")

    def record(self, name, detail):
        """Start to write down each statement of Culprit."""
        actions = "ACTION(package0.event_sequence, sqlserver.username, sqlserver.query_hash)"
        events = [f"ADD EVENT {event}({actions} WHERE {CULPRIT})" for event in ALWAYS + (DETAIL if detail else ())]
        events.append(f"ADD EVENT sqlserver.error_reported({actions} WHERE {CULPRIT} AND severity > 10)")
        events.append("ADD EVENT " + LONG_WAIT.format(actions=actions, culprit=CULPRIT))
        if detail:
            locks = LOCKS.format(database=self.value("SELECT DB_ID(N'measured')"))
            events.append(f"ADD EVENT sqlserver.lock_acquired({actions} WHERE {CULPRIT}{locks})")
            self.tables = set(self.value("SELECT object_id FROM sys.tables WHERE is_ms_shipped = 0", database="measured").split())
        self.sql(EVENTS.format(events=", ".join(events), name=name))

    def recorded(self, name):
        """Each read's own events: those between its two marks that the login of the marks didn't cause."""
        lines = self.sql(READ_EVENTS.replace("{name}", name)).splitlines()
        rows = [parsed(line) for line in lines if line.startswith("<event")]
        reads, current = {}, None
        for row in sorted(rows, key=lambda row: row["sequence"]):
            mark = re.search(r"/\* culprit cost (start|end) (\S+) (\d+) \*/", row["text"])
            if mark:
                current = reads.setdefault((mark[2], int(mark[3])), []) if mark[1] == "start" else None
            elif current is not None and row["login"] != "marker":
                current.append(row)
        return reads


class Copy(Server):
    """A second server with a readable copy of the measured database, until the block ends."""

    def __init__(self, primary):
        super().__init__(None, primary.image, primary.memory_gb)
        self.primary, self.network, self.others, self.release = primary, f"{primary.name}-{secrets.token_hex(3)}", primary.others, primary.release
        self.secrets += primary.secrets

    def docker(self, *command):
        subprocess.run(["docker", *command], check=True, stdout=subprocess.DEVNULL)

    def begin(self):
        self.docker("network", "create", self.network)
        self.docker("network", "connect", self.network, self.primary.name)
        super().begin()

    def __enter__(self):
        super().__enter__()
        try:
            self.docker("network", "connect", self.network, self.name)
            keys = {server: server.endpoint() for server in (self.primary, self)}
            for server, other in ((self.primary, self), (self, self.primary)):
                server.sql(f"""CREATE LOGIN peer WITH PASSWORD = '{self.others}'; CREATE USER peer FOR LOGIN peer;
CREATE CERTIFICATE peer AUTHORIZATION peer FROM BINARY = {keys[other]}; GRANT CONNECT ON ENDPOINT::measured TO peer;""")
            self.primary.sql(self.primary.group([self.value("SELECT @@SERVERNAME")]).format("measured"))
            self.sql("ALTER AVAILABILITY GROUP measured JOIN WITH (CLUSTER_TYPE = NONE);")
            self.wait_for(lambda: self.sql("ALTER AVAILABILITY GROUP measured GRANT CREATE ANY DATABASE;", check=False) is not None, "the group")
            self.primary.add_to_group()
            self.wait_for(lambda: self.sql("SELECT 1", database="measured", check=False) is not None, "the copy")
            for login in ("marker", "reader"):
                known = self.primary.value(f"SELECT CONVERT(varchar(200), SUSER_SID(N'{login}'), 1)")
                self.sql(f"CREATE LOGIN {login} WITH PASSWORD = '{self.others}', CHECK_POLICY = OFF, SID = {known};")
        except BaseException:
            print(self.redacted(self.condition()), flush=True)
            self.remove_owned()
            raise
        return self

    def remove_owned(self):
        super().remove_owned()
        subprocess.run(["docker", "network", "disconnect", "--force", self.network, self.primary.name], check=False, capture_output=True)
        subprocess.run(["docker", "network", "rm", self.network], check=False, capture_output=True)


# The load program puts its own numbers in place of `@n` and `@i`, also where a text declares such a name or one that begins like it.
TAKEN_NAME = re.compile(r"@[ni](?:\w+|\s+(?:AS\s+)?\w*(?:int|char|table|date|time|bit)\w*\b)", re.IGNORECASE)


class Load:
    """Sessions of the incident, held open by the `mssql_workload` example until the block ends."""

    def __init__(self, server, program, sessions):
        for application, _, _, sql in sessions:
            if taken := TAKEN_NAME.search(sql):
                raise ValueError(f"{application}: the load program would replace the beginning of {taken[0]!r} with a number")
        self.server, self.program, self.sessions, self.running = server, program, sessions, []

    def __enter__(self):
        ado = (f"Server=tcp:127.0.0.1,{self.server.port};Database=measured;User Id=sa;Password={self.server.password};"
               "TrustServerCertificate=true;Encrypt=false")
        for application, count, mode, sql in self.sessions:
            process = subprocess.Popen([self.program, "sessions", application, str(count), mode, sql], stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, text=True, env={**os.environ, "CULPRIT_MSSQL_ADO": ado})
            self.running.append(process)
            if process.stdout.readline() != "ready\n":
                raise RuntimeError(f"the sessions of {application} did not open")
        time.sleep(3)
        return self

    def __exit__(self, *_):
        for process in reversed(self.running):
            process.stdin.close()
        for process in self.running:
            process.wait(timeout=60)


def light(size):
    """A server at work that has room left: sessions that wait for a lock, and one that reads."""
    return [
        ("measured blocker", 1, "once", "BEGIN TRAN; UPDATE app.locked SET value += 1 WHERE id = 1"),
        ("measured waiter", size["waiting"], "once", "UPDATE app.locked SET value = @n WHERE id = 1"),
        ("measured work", 1, "loop", "SET NOCOUNT ON; DECLARE @k int = 0, @rows int; WHILE @k < 100000 BEGIN SET @k += 1; "
                                     "SELECT @rows = COUNT(*) FROM app.big WHERE id BETWEEN @k AND @k + 200; END"),
    ]


def incident(size, polled):
    """What makes it an incident: queues for processors, for memory and for one page of the database and of tempdb. At the largest size
    more requests and tasks wait for a page than one list takes, so it is asked a second time. After the poll of a server, some wait for
    a page of another database, too."""
    hot = ("SET NOCOUNT ON; DECLARE @k int = 0; WHILE @k < 100000 BEGIN SET @k += 1; "
           "IF @k % 1000 = 1 BEGIN TRAN; UPDATE {} SET changes += 1 WHERE id = @n % 64; IF @k % 1000 = 0 COMMIT; END")
    return [
        large_grants(size["granting"]),
        ("measured pages", size["paging"], "loop", hot.format("app.hot")),
        ("measured tempdb", 8, "loop", hot.format("tempdb.dbo.measured_hot")),
        *([("measured elsewhere", 8, "loop", hot.format("other_1.dbo.hot"))] if polled == "server" else []),
    ]


# SQL Server knows the plan of a statement only after its first complete run, so a short one comes first.
PARALLEL = ("measured parallel", 1, "loop", "EXEC app.parallel_work 1; EXEC app.parallel_work 2147483647")
RUNS_IN_PARALLEL = """IF NOT EXISTS (SELECT 1 FROM sys.dm_exec_sessions s JOIN sys.dm_exec_query_memory_grants g ON g.session_id = s.session_id
 JOIN sys.dm_exec_query_stats q ON q.plan_handle = g.plan_handle
 WHERE s.program_name = N'measured parallel' AND g.grant_time IS NOT NULL AND g.dop > 1 AND q.execution_count > 0) THROW 51000, 'waiting', 1"""


@contextmanager
def crowded(server, program, size, polled):
    """The server in an incident. The parallel request has its query memory before others ask for all of it. Otherwise it waits in their
    queue with a single task, and a read that asks about it finds none of its operators."""
    with Load(server, program, [*light(size), PARALLEL]):
        server.wait_for(lambda: server.sql(RUNS_IN_PARALLEL, check=False) is not None, "the parallel request")
        with Load(server, program, incident(size, polled)):
            yield


def large_grants(count=8):
    """So many statements that want as much query memory as one may have that some of them wait."""
    return ("measured grant", count, "once", "SELECT b.id, l.value FROM app.big b JOIN app.locked l WITH (ROWLOCK) ON l.id = b.grp + 1 "
                                             "ORDER BY b.filler, b.id OPTION (MIN_GRANT_PERCENT = 100, MAXDOP 1)")


def small_grants():
    """Statements with a grant so small that it comes from a queue of its own. They keep it, because they wait for a lock."""
    return ("measured small grant", 30, "once", "SELECT b.id, l.value FROM app.big b JOIN app.locked l WITH (ROWLOCK) ON l.id = b.grp + 1 "
                                                "WHERE b.id <= 1000 ORDER BY b.filler, b.id OPTION (MIN_GRANT_PERCENT = 1, MAXDOP 1)")


def paced():
    """Requests that work for 100 ms and then pause for as long as `pace` says."""
    return ("measured pace", 4, "loop", "SET NOCOUNT ON; DECLARE @k int = 0, @rows int, @until datetime2, @pause varchar(12); WHILE @k >= 0 BEGIN "
            "SET @until = DATEADD(ms, 100, SYSUTCDATETIME()); WHILE SYSUTCDATETIME() < @until BEGIN SET @k = (@k + 1) % 100000; "
            "SELECT @rows = COUNT(*) FROM app.big WHERE id BETWEEN @k AND @k + 200; END; "
            "SELECT @pause = pause FROM tempdb.dbo.measured_pace; IF @pause > '00:00:00.000' WAITFOR DELAY @pause; END")


def endless():
    """The request that keeps one processor busy with a single statement. SQL Server knows a plan only after its first complete run."""
    text = "SELECT COUNT_BIG(*) FROM app.big a CROSS JOIN app.big b WHERE a.id <= @upto AND (a.id ^ b.id) % 7 = 3 OPTION (MAXDOP 1)"
    return ("measured work", 1, "loop", "; ".join(f"EXEC sys.sp_executesql N'{text}', N'@upto int', {upto}" for upto in (1, 2147483647)))


def pace(server, percent=None):
    """Keep the processors this busy, or let them rest. For 100 percent nobody pauses, and the server takes what the computer gives it."""
    pause = {None: 999, 100: 0}.get(percent, 200)
    for _ in range(20):
        server.sql(f"UPDATE tempdb.dbo.measured_pace SET pause = '00:00:00.{pause:03}'")
        time.sleep(1)
        with server.processors(seen := {}):
            time.sleep(4)
        busy = seen["cpu_percent"]
        if percent in (None, 100) or abs(busy - percent) <= 3:
            return
        pause = min(999, max(0, round((100 + pause) * busy / percent - 100)))
    raise RuntimeError(f"the processors are {busy} percent busy and not {percent}")


def workers(limit):
    return ("EXEC sys.sp_configure N'show advanced options', 1; RECONFIGURE WITH OVERRIDE; "
            f"EXEC sys.sp_configure N'max worker threads', {limit}; RECONFIGURE WITH OVERRIDE;")


FILL = "UPDATE app.fill SET text = REPLICATE(CHAR(65 + @k % 26), 7000)"
# How often the reads are compiled again while the log is full.
FIRSTS = 5
# The server renews the statistics of a system table with the next statement that is compiled for it, once enough of its rows have changed.
STATISTICS_DUE = """SET NOCOUNT ON; DECLARE @k int = 0, @sql nvarchar(max);
WHILE @k < 1500 BEGIN SET @k += 1; SET @sql = CONCAT(N'CREATE TABLE app.passing_', @k, N'(id int PRIMARY KEY, a int NOT NULL DEFAULT 1, b int NOT NULL DEFAULT 2, c int UNIQUE);
 DROP TABLE app.passing_', @k, N';'); EXEC (@sql); END;"""
STATES = ("calm", "statistics_due", "no_free_workers", "blocked_300", "blocked_600", "blocked_1000", "blocked_1200", "cpu_60", "cpu_85", "cpu_100", "query_memory_full", "log_full")


@contextmanager
def shortage(server, program, state):
    """One state of the server until the block ends. A full log stays full until the oldest transaction ends, so it comes last."""
    if state.startswith("cpu_"):
        with Load(server, program, [endless()]):
            pace(server, int(state[4:]))
            yield
        pace(server)
    elif state.startswith("blocked_"):
        # All behind one lock. Each of them holds a worker with 2 MB of stack.
        count = int(state.removeprefix("blocked_"))
        server.sql(workers(count + 512))
        try:
            with Load(server, program, [("measured blocked", 25, "once", "UPDATE app.locked SET value = @n WHERE id = 1")] * (count // 25)):
                yield
        finally:
            server.sql(workers(0))
    elif state == "no_free_workers":
        # Some never give their worker back, as in a chain of locks. The others give the next one a turn. The server keeps the
        # workers that it already has, so after a state with more of them nobody would wait.
        if int(server.value("SELECT SUM(current_workers_count) FROM sys.dm_os_schedulers")) > 200:
            raise RuntimeError("this server has more workers than the limit allows: measure this state on a fresh one")
        held = ("measured held", 60, "once", "UPDATE app.locked SET value = @n WHERE id = 1")
        turns = ("measured turns", 150, "loop", "WAITFOR DELAY '00:00:00.200'")
        server.sql(workers(128))
        try:
            with Load(server, program, [held, turns]):
                yield
        finally:
            server.sql(workers(0))
    elif state == "query_memory_full":
        with Load(server, program, [large_grants(), small_grants()]):
            time.sleep(10)
            yield
    elif state == "statistics_due":
        server.sql(STATISTICS_DUE, database="measured")
        yield
    elif state == "log_full":
        server.sql(STATISTICS_DUE, database="measured")
        size = server.value("SELECT size * 8 FROM sys.database_files WHERE type = 1", database="measured")
        limit = "ALTER DATABASE measured MODIFY FILE (NAME = N'measured_log', MAXSIZE = {});"
        server.sql(limit.format(f"{size}KB"))
        writes = ("measured writes", 8, "loop", f"SET NOCOUNT ON; DECLARE @k int = 0; WHILE @k < 100000 BEGIN SET @k += 1; BEGIN TRY {FILL} "
                                                "WHERE id = @n; END TRY BEGIN CATCH WAITFOR DELAY '00:00:00.050'; END CATCH; END")
        try:
            with Load(server, program, [writes]):
                until = time.monotonic() + 600
                while server.sql(f"DECLARE @k int = 0; {FILL};", database="measured", check=False) is not None:
                    if time.monotonic() > until:
                        raise TimeoutError("the log has still room")
                    time.sleep(2)
                yield
        finally:
            # A full log refuses every other change of its database until it has a second file.
            server.sql("ALTER DATABASE measured ADD LOG FILE (NAME = N'measured_room', FILENAME = N'/var/opt/mssql/data/measured_room.ldf', SIZE = 64MB);")
            server.sql(limit.format("UNLIMITED"))
    else:
        yield


def compilations():
    """Statements that take so much memory to compile that SQL Server lets only one of them go on at a time."""
    joins = " ".join(f"JOIN app.table_{n} t{n} ON t{n}.customer = t1.customer AND t{n}.state = t{n - 1}.state" for n in range(2, 60))
    text = f"SELECT COUNT(*) FROM app.table_1 t1 {joins} WHERE t1.id = @n AND t1.customer = @i + 1"
    # SQL Server names no statement of a text that it compiles for the first time, so both kinds are there. There are so many that each
    # still waits when the question about it comes, after the poll that saw it.
    return [("measured compiler", 24, "loop", f"{text} OPTION (RECOMPILE)"), ("measured new text", 24, "loop", text)]


def schema_locks():
    """Somebody changes a table that a transaction still uses, and the next request for this table waits behind them. Each one begins
    after the one before it has its lock."""
    return [("measured user", 1, "once", "BEGIN TRAN; SELECT COUNT(*) FROM app.hot WITH (HOLDLOCK)"),
            ("measured change", 1, "once", "WAITFOR DELAY '00:00:01'; ALTER TABLE app.hot REBUILD"),
            ("measured late", 1, "once", "WAITFOR DELAY '00:00:02'; SELECT COUNT(*) FROM app.hot WITH (NOLOCK)")]


def targets(server):
    identity = """(SELECT DB_ID() AS database_id, t.object_id, CONVERT(varchar(40), t.create_date, 126) AS created_without_offset
      FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)"""
    found = server.value(f"""SET QUOTED_IDENTIFIER ON; SELECT CONCAT(N'{{"table":', (SELECT {identity} FROM sys.tables t
WHERE t.object_id = OBJECT_ID(N'app.in_memory_1')), N',"rowgroups":', (SELECT CONCAT(N'{{"table":', {identity}, N',"index_id":1,"partition_number":null,"table_modified_without_offset":"',
 CONVERT(varchar(40), t.modify_date, 126), N'"}}') FROM sys.tables t WHERE t.object_id = OBJECT_ID(N'app.rowgroups')), N'}}')""",
                        database="measured")
    searched = server.value(f"""SET QUOTED_IDENTIFIER ON; SELECT TOP (1) CONCAT(N'{{"table":', {identity}, N',"table_modified_without_offset":"',
 CONVERT(varchar(40), t.modify_date, 126), N'","catalog_id":', f.fulltext_catalog_id, N',"unique_index_id":', f.unique_index_id, N'}}')
FROM sys.fulltext_indexes f JOIN sys.tables t ON t.object_id = f.object_id ORDER BY t.object_id""", database="measured")
    return {**json.loads(found), "full_text": json.loads(searched) if searched else None}


# Query Store can't write while the log is full. What it wrote before still counts.
FLUSH = "BEGIN TRY EXEC sys.sp_query_store_flush_db; END TRY BEGIN CATCH END CATCH;"


def window(server):
    """The finished interval of Query Store with the most rows, or nothing yet. The history read takes one interval at a time."""
    edge = lambda time: f"CONVERT(varchar(19), SWITCHOFFSET({time}, '+00:00'), 126), 'Z'"
    return server.value(f"""{FLUSH} SELECT TOP (1) CONCAT({edge("i.start_time")}, ' ', {edge("i.end_time")})
FROM sys.query_store_runtime_stats_interval i JOIN sys.query_store_runtime_stats r ON r.runtime_stats_interval_id = i.runtime_stats_interval_id
WHERE i.end_time <= SYSDATETIMEOFFSET() GROUP BY i.start_time, i.end_time ORDER BY COUNT(*) DESC""", database="measured").split()


def statements(server):
    """As many as one question names: one that waits for query memory, if there is one, and those with the largest plans. The shortage of
    memory must not stop this either, so nothing here is sorted."""
    of_a_request = """SELECT TOP ({}) DB_ID() AS database_id, CONVERT(varchar(130), {}.plan_handle, 1) AS plan_handle, CONVERT(varchar(130), {}.sql_handle, 1) AS sql_handle,
 {}.statement_start_offset AS statement_start_bytes, {}.statement_end_offset AS statement_end_bytes FROM """
    read = lambda count, alias, rows: json.loads(server.value(
        f"SELECT ISNULL(({of_a_request.format(count, *[alias] * 4)}{rows} FOR JSON PATH), N'[]')", database="measured"))
    waiting = read(1, "r", "sys.dm_exec_requests r WHERE r.wait_type = N'RESOURCE_SEMAPHORE' AND r.database_id = DB_ID()")
    found = waiting + read(NAMED - len(waiting), "s", "sys.dm_exec_query_stats s CROSS APPLY sys.dm_exec_sql_text(s.sql_handle) t "
                                                      "WHERE t.text LIKE N'%/* measured wide [0-9]%'")
    if not found:
        raise RuntimeError("the large plans have left the cache, so the question would name nobody and cost nothing")
    return found


def send(server, harness, reads, rounds, login="sa", polled="database"):
    """Run the native test once, and return what each read answered."""
    settings = {"port": server.port, "database": "measured", "login": login, "polled": polled, "rounds": rounds, "budget": BUDGET, "release": server.release,
                "reads": reads, "targets": targets(server), "window": window(server),
                "statements": statements(server) if reads.get(NAMING) else []}
    for _ in range(3):
        done = subprocess.run([harness, TEST, "--exact", "--ignored", "--nocapture"], capture_output=True, text=True,
                              env={**os.environ, "CULPRIT_KEYCHAIN": "off", "CULPRIT_LANG": "en",
                                   "CULPRIT_INVESTIGATION_COST": json.dumps(settings), "CULPRIT_COST_SA_PASSWORD": server.password,
                                   "CULPRIT_COST_READER_PASSWORD": server.others, "CULPRIT_COST_MARKER_PASSWORD": server.others})
        # On a busy server the test can run out of time before its first read, when it asks the server who it is.
        if not done.returncode or "COST " in done.stdout:
            break
    if done.returncode:
        said = (done.stdout[-3000:] + done.stderr[-3000:]).replace(server.password, "[redacted]").replace(server.others, "[redacted]")
        raise RuntimeError(f"the native test failed: {said}")
    return [json.loads(line[5:]) for line in done.stdout.splitlines() if line.startswith("COST ")]


def as_sent(text):
    """The server writes a call down without the @ of its first two parameters."""
    return re.sub(r"^exec sp_executesql stmt=(.*)',params=", r"exec sp_executesql @stmt=\1',@params=", text.replace("&lt;", "<"), flags=re.S)


def again(server, sent, rounds):
    """Send what a read sent in a calmer stage once more, past the check that stops it on a busy server."""
    batches = []
    for read, statements in sent.items():
        for round in range(rounds):
            batches += [f"SELECT /* culprit cost start {read} {round} */ 1", SETTINGS, *statements, f"SELECT /* culprit cost end {read} {round} */ 1"]
    server.sql("".join(f"{batch}\nGO\n" for batch in batches), database="measured", host="again", exactly=True)


def forget_culprit(server):
    """The first round of each stage compiles its statements and reads its pages again."""
    server.sql("""SET NOCOUNT ON; DBCC DROPCLEANBUFFERS WITH NO_INFOMSGS; DECLARE @plan varbinary(64), @sql nvarchar(400);
DECLARE plans CURSOR LOCAL STATIC FOR SELECT plan_handle FROM sys.dm_exec_cached_plans CROSS APPLY sys.dm_exec_sql_text(plan_handle)
 WHERE text LIKE N'%/* culprit */%';
OPEN plans; FETCH NEXT FROM plans INTO @plan;
WHILE @@FETCH_STATUS = 0 BEGIN SET @sql = CONCAT(N'DBCC FREEPROCCACHE(', CONVERT(varchar(200), @plan, 1), N') WITH NO_INFOMSGS');
 BEGIN TRY EXEC (@sql); END TRY BEGIN CATCH END CATCH; FETCH NEXT FROM plans INTO @plan; END""")


WORK = """SELECT CONCAT(ISNULL(SUM(s.execution_count), 0), ' ', ISNULL(SUM(s.total_worker_time), 0), ' ', ISNULL(SUM(s.total_elapsed_time), 0))
FROM sys.dm_exec_query_stats s CROSS APPLY sys.dm_exec_sql_text(s.sql_handle) t WHERE t.text LIKE N'%app.big WHERE id BETWEEN%' AND t.text NOT LIKE N'%dm_exec%'
 AND SUBSTRING(t.text, s.statement_start_offset / 2 + 1, 20) LIKE N'SELECT @rows%'"""
BLOCKED = """SET NOCOUNT ON; DROP TABLE IF EXISTS tempdb.dbo.measured_blocked; CREATE TABLE tempdb.dbo.measured_blocked(waited nvarchar(60), looks int);
DROP TABLE IF EXISTS tempdb.dbo.measured_stop; DECLARE @looks int = 0;
WHILE OBJECT_ID(N'tempdb.dbo.measured_stop') IS NULL BEGIN SET @looks += 1;
 INSERT tempdb.dbo.measured_blocked SELECT w.wait_type, 1 FROM sys.dm_os_waiting_tasks w JOIN sys.dm_exec_sessions s ON s.session_id = w.blocking_session_id
  WHERE s.program_name = N'culprit' AND w.session_id <> w.blocking_session_id; WAITFOR DELAY '00:00:00.100'; END;
SELECT CONCAT(@looks, ' ', (SELECT COUNT(*) FROM tempdb.dbo.measured_blocked), ' ', (SELECT STRING_AGG(waited, ',') FROM (SELECT DISTINCT waited FROM tempdb.dbo.measured_blocked) d))"""
# What was short, as the lowest and the highest number of all looks.
SHORT = """SET NOCOUNT ON; DROP TABLE IF EXISTS tempdb.dbo.measured_stop;
DECLARE @seen TABLE(workers int, waiting_for_worker int, ready_to_run int, waiting_for_memory int, log_percent real);
WHILE OBJECT_ID(N'tempdb.dbo.measured_stop') IS NULL BEGIN
 INSERT @seen SELECT SUM(current_workers_count), SUM(work_queue_count), SUM(runnable_tasks_count), (SELECT SUM(waiter_count) FROM sys.dm_exec_query_resource_semaphores),
  (SELECT used_log_space_in_percent FROM sys.dm_db_log_space_usage) FROM sys.dm_os_schedulers WHERE status = N'VISIBLE ONLINE';
 WAITFOR DELAY '00:00:00.250'; END;
SELECT CONCAT('{"looks":', COUNT(*), ',"workers":[', MIN(workers), ',', MAX(workers), '],"waiting_for_worker":[', MIN(waiting_for_worker), ',', MAX(waiting_for_worker),
 '],"ready_to_run":[', MIN(ready_to_run), ',', MAX(ready_to_run), '],"waiting_for_memory":[', MIN(waiting_for_memory), ',', MAX(waiting_for_memory),
 '],"log_percent":[', CONVERT(int, MIN(log_percent)), ',', CONVERT(int, MAX(log_percent)), ']}') FROM @seen"""


class Watch:
    """A session that looks at the server again and again until the block ends. It has its worker from the start."""

    def __init__(self, server, sql):
        self.server, self.sql = server, sql

    def __enter__(self):
        self.process = subprocess.Popen(["docker", "exec", "-i", "-e", "SQLCMDPASSWORD", self.server.name, *SQLCMD, "-C", "-S",
                                         "localhost", "-U", "sa", "-d", "measured", "-l", "30", "-y", "0"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                        env={**os.environ, "SQLCMDPASSWORD": self.server.password})
        self.process.stdin.write(self.sql)
        self.process.stdin.close()
        return self

    def __exit__(self, *_):
        self.server.sql("IF OBJECT_ID(N'tempdb.dbo.measured_stop') IS NULL SELECT 1 AS stop INTO tempdb.dbo.measured_stop")
        self.said = self.process.stdout.read().strip()
        self.process.wait()


# What the server keeps of each statement of Culprit, by the name that Culprit gives its text: its grant, what it would have liked, its
# processors, and what the optimizer thinks that it costs. SQL Server lets only small and cheap statements pass the queue of a memory incident.
# A text can have many statements. Only the price of the one that wants memory decides which queue it waits in, so each has a line of its own.
# A statement that Culprit puts inside another one runs from a text of its own, and not each of these has a name.
KEPT = """SET QUOTED_IDENTIFIER ON; SELECT CONCAT(IIF(at > 0, template, 'nameless'), ' ', s.max_grant_kb, ' ', s.max_used_grant_kb, ' ', s.max_spills, ' ',
 ISNULL(TRY_CONVERT(xml, p.query_plan).value('declare default element namespace "http://schemas.microsoft.com/sqlserver/2004/07/showplan";
  max(//StmtSimple/@StatementSubTreeCost)', 'float'), 0), ' ', s.max_ideal_grant_kb, ' ', s.max_dop, ' ',
 REPLACE(REPLACE(SUBSTRING(t.text, s.statement_start_offset / 2 + 1, 110), CHAR(13), ' '), CHAR(10), ' '))
FROM sys.dm_exec_query_stats s CROSS APPLY sys.dm_exec_sql_text(s.sql_handle) t
CROSS APPLY (SELECT CHARINDEX(N'culprit:template:', t.text) AS at) found CROSS APPLY (SELECT SUBSTRING(t.text, at + 17, 64) AS template) named
OUTER APPLY sys.dm_exec_text_query_plan(s.plan_handle, s.statement_start_offset, s.statement_end_offset) p
WHERE at > 0 AND template NOT LIKE N'%[^0-9a-f]%' OR at = 0 AND CHARINDEX(CONCAT(N'/* ', N'culprit */'), t.text) > 0"""


def work_per_statement(server, before):
    count, cpu, elapsed = (int(after) - int(earlier) for after, earlier in zip(server.value(WORK).split(), before.split()))
    return {"statements": count, "cpu_us": round(cpu / max(count, 1), 1), "elapsed_us": round(elapsed / max(count, 1), 1)}


SENT = ("rpc_completed", "sql_batch_completed")


def used_by(events):
    """What one run of a read used, over all of its statements."""
    sent = [event for event in events if event["event"] in SENT]
    logged = lambda tempdb: sum(event["log_record_size"] for event in events
                                if event["event"] == "transaction_log" and (event["database_id"] == TEMPDB) == tempdb)
    return {"statements": len(sent), **{field: sum(event[field] for event in sent)
                                        for field in ("cpu_time", "duration", "logical_reads", "physical_reads", "writes")},
            "slowest_us": max((event["duration"] for event in sent), default=0), "log_bytes": logged(False), "tempdb_log_bytes": logged(True),
            "failed": any(event["event"] == "attention" or event["error"] for event in events)}


def start_of(text):
    """The start of a statement as a person reads it: without its marks and without the call that it was sent in."""
    return re.sub(r"\s+", " ", re.sub(r"/\*.*?\*/|exec sp_executesql stmt=N'", "", text))[:110]


def long_waits(run):
    """What a statement of this run waited for in one piece: which one it was, the start of its text, the wait and its milliseconds."""
    told, waits, statement = [], [], 0
    for event in run:
        if event["event"] == "wait_completed":
            waits.append([event["wait_type"], event["duration"]])
        elif event["event"] in SENT:
            told += [[statement, start_of(event["text"]), *wait] for wait in waits]
            waits, statement = [], statement + 1
    return told


def each_statement(run):
    """The statements of one run in their order: the start of the text, CPU and time in microseconds, pages, rows, pages from disk, and what
    was written to the log since the statement before it."""
    told, log = [], 0
    for event in run:
        if event["event"] == "transaction_log" and event["database_id"] != TEMPDB:
            log += event["log_record_size"]
        elif event["event"] in SENT:
            told.append([start_of(event["text"]), *(event[name] for name in ("cpu_time", "duration", "logical_reads", "row_count", "physical_reads")), log])
            log = 0
    return told


def without_quotes(text):
    """A text inside another one has each of its quotes twice."""
    return re.sub(r"[\s']+", "", text)


def kept_of_one(text, kept):
    """What the server keeps of all statements in the text that a read sent, also of those inside another one."""
    sent = without_quotes(text)
    named = [statement for template in re.findall(r"culprit:template:(\w{64})", text) for statement in kept.get(template, [])]
    return named + [statement for statement in kept.get("nameless", []) if without_quotes(statement[0])[:60] in sent]


def summary(events, answers, tables, kept):
    """One read in one stage: what each run used, and what it answered."""
    worst = max(events, key=lambda run: sum(event["cpu_time"] for event in run), default=[])
    kinds = [event["event"] for events_of_run in events for event in events_of_run]
    plans = [event for events_of_run in events for event in events_of_run if event["event"] == "query_post_execution_showplan"]
    locks = [event for events_of_run in events for event in events_of_run
             if event["event"] == "lock_acquired" and str(event["object_id"]) in tables]
    texts = {event["text"] for events_of_run in events for event in events_of_run}
    templates = sorted({template for text in texts for template in re.findall(r"culprit:template:(\w{64})", text)})
    statements = sorted({tuple(statement) for text in texts for statement in kept_of_one(text, kept)})
    refused = sorted({event["error"] for events_of_run in events for event in events_of_run if event["error"]})
    return {"runs": [used_by(run) for run in events], "server_errors": refused, "spills": kinds.count("sort_warning") + kinds.count("hash_warning"),
            "gave_up": kinds.count("attention"), "templates": templates,
            # Each statement that got memory to sort in, with the start of its own text and not of the whole one that it was sent in.
            "grants": [[text, *numbers] for text, *numbers in statements if numbers[0]],
            # The server keeps no statistics of a very cheap statement. Its plan is only recorded in the stage with the details.
            "workers": max([*(round(statement[6]) for statement in statements), *(max(plan["dop"], 1) for plan in plans)], default=None),
            "plans": len(plans),
            "table_locks": sorted({(event["mode"], event["object_id"]) for event in locks}),
            "statements_of_worst": each_statement(worst), "statements_of_first": each_statement(next(iter(events), [])),
            "long_waits": [long_waits(run) for run in events],
            "answers": [{**answer, "metrics": None, "bytes": sum(int(sent["charged_value_bytes"]) for sent in (answer.get("metrics") or {}).get("templates", []))}
                        for answer in answers]}


def was_refused(answer):
    """Whether the read's own check of the load stopped it."""
    return bool((answer.get("error") or {}).get("pressure"))


def why_not(answer):
    """Why this run has no answer, or nothing if it has one."""
    error = answer.get("error") or {}
    if was_refused(answer):
        return f"put off by {error['pressure']['metric']} {error['pressure']['value']:g}"
    detail = error.get("detail")
    # Only the message of a refused login names the right.
    refused = error.get("code") == "permission_denied"
    stop = detail.get("collection-stopped") if isinstance(detail, dict) and not refused else None
    return answer.get("not_asked") or stop or error.get("message") or (str(answer["stopped"]) if answer.get("stopped") else None)


def answered(answers):
    """How many of these runs have an answer and how many rows it has, and why the others have none."""
    if not answers:
        return "sent again past its check, so nobody read the answers"
    rows = sorted({answer.get("rows", 0) for answer in answers if not why_not(answer)})
    none = Counter(filter(None, map(why_not, answers)))
    found = sorted({" and ".join(f"{count} {name}" for name, count in sorted(answer["found"].items())) for answer in answers if answer.get("found")})
    return ", ".join([f"{len(answers) - none.total()} of {len(answers)} runs answered" + (f" with {' or '.join(map(str, rows))} rows" if rows else ""),
                      *(f"found {one}" for one in found[:3]),
                      *(f"{count} {why}" for why, count in none.items())])


# The first run of a stage compiles its statements and reads its pages again. If a column has no statistics yet, the server creates them
# then, and that is written to the log. The second run can still meet a few pages of a system table that the first one didn't need.
COLD = 2


def worst(stages):
    """The dearest run of one read at one size, or nothing if it was never sent. A showplan costs time, so the stage that
    records them says nothing about time. Nothing that is recorded adds pages or log, so these count in every stage."""
    timed = [stage for name, stage in stages.items() if not name.startswith(("detail", "rights_"))]
    detailed = [stage for name, stage in stages.items() if name.startswith("detail")]
    seen = timed + detailed
    sent = lambda some: [[run for run in stage["runs"] if run["statements"]] for stage in some]
    runs = [run for own in sent(timed) for run in own]
    if not runs:
        return None
    cold = [run for own in sent(stages.values()) for run in own[:COLD]]
    warm = [run for own in sent(stages.values()) for run in own[COLD:]]
    most = lambda field, of=runs: max((run[field] for run in of), default=0)
    grants = [grant for stage in seen for grant in stage["grants"]]
    calm = [answer for name, stage in stages.items() if name in ("quiet", "beside", "busy", "calm", "schema_locks") for answer in stage["answers"]]
    let_in = [answer for answer in calm if "not_asked" not in answer and not was_refused(answer)]
    used = [stage["workers"] for stage in seen if stage["workers"] is not None]
    # Without the plans of all statements nobody knows whether one of them ran in parallel.
    all_plans = bool(detailed) and all(stage["plans"] for stage in detailed)
    return {"statements": most("statements"), "cpu_ms": round(most("cpu_time") / 1000), "duration_ms": round(most("duration") / 1000),
            "logical_reads": most("logical_reads"), "physical_reads": most("physical_reads", warm), "cold_physical_reads": most("physical_reads", cold),
            "log_bytes": most("log_bytes", warm), "cold_log_bytes": most("log_bytes", cold), "tempdb_log_bytes": most("tempdb_log_bytes"),
            "bytes": max((answer["bytes"] for answer in calm if "bytes" in answer), default=0),
            "grant_kb": round(max((grant[1] for grant in grants), default=0)), "asked_grant_kb": round(max((grant[5] for grant in grants), default=0)),
            "price": round(max((grant[4] for grant in grants), default=0), 3),
            "spills": sum(stage["spills"] for stage in seen) + round(max((grant[3] for grant in grants), default=0)),
            "tempdb_kb": max((stage["tempdb_kb"] or 0 for stage in seen), default=0), "workers": max(used) if used and all_plans else None,
            "locks_application_tables": any(stage["table_locks"] for stage in seen),
            "answered": bool(let_in) and not any(answer.get("error") or answer.get("stopped") for answer in let_in)}


def planted(size, polled, release):
    """What an answer has to say at least about the trouble that is there while the server is busy. A read that missed it did less than it
    does in an incident, so its price counts for nothing. A request has moments in which it doesn't wait, so these are fewer than planted."""
    a_page, a_compiler = {"page waits": 1}, {"waiting": 1}
    databases = 3 if polled == "server" else 2
    # Everybody who waits is in the list with the request and with its task. A list that is cut can leave out a whole database.
    whole_list = {"databases": databases} if 2 * (size["paging"] + 8 * (databases - 1)) <= MOST_PAGE_WAITS else {}
    return {
        "mssql.current-request-work": {"plans": 1},
        # Before SQL Server 2019 nobody counts the rows of a running plan, unless somebody has switched it on.
        "mssql.current-execution-profile": {"tasks": 3, **({"operators": 3} if release >= 15 else {})},
        "mssql.retained-plans": {"rows": 1},
        NAMING: {"rows": NAMED},
        "mssql.current-request-memory": {"rows": size["granting"] * 3 // 4, "waiting": 1},
        "mssql.focused-request-memory": {"rows": 1, "waiting": 1},
        **dict.fromkeys(COMPILATION, a_compiler),
        "mssql.page-wait-tasks": {"page waits": size["paging"], **whole_list},
        **dict.fromkeys(("mssql.page-wait-targets", "mssql.shared-tempdb-page-wait-targets", "mssql.focused-page-wait",
                         "mssql.focused-shared-tempdb-page-wait"), a_page),
        "mssql.task-space": {"rows": min(size["waiting"] + size["paging"], MOST_TASKS)},
        "mssql.foreign-keys": {"rows": size["tables"] // 2},
        "mssql.check-constraints": {"rows": size["tables"] // 2},
        "mssql.triggers": {"rows": size["tables"] // 5},
        "mssql.missing-indexes": {"rows": size["searches"] * 3 // 4},
        **dict.fromkeys((REPLICAS, ON_A_COPY), {"rows": 1}),
    }


def said(answer):
    """What one answer found, in numbers that can be compared with what is planted."""
    found = answer.get("found") or {}
    pages = {name: count for name, count in found.items() if "pages" in name}
    return {"rows": answer.get("rows", 0), **{name: count for name, count in found.items() if name not in pages},
            "page waits": sum(pages.values()), "databases": len({name.split()[-1] for name in pages})}


def isnt_there(stages):
    """Whether this release has nothing that the read could ask. Then it says so each time, and it has no cost."""
    asked = [answer for stage in stages.values() for answer in stage["answers"] if "not_asked" not in answer]
    return bool(asked) and all((answer.get("error") or {}).get("code") == "unsupported" for answer in asked)


def missed(result):
    """The reads of which no run on the busy server found what is planted, with the most that one of them found. A read that its own check
    stopped there each time is judged by what it found before."""
    told = []
    for name, measured in result["sizes"].items():
        for read, wanted in planted(measured["size"], result["polled"], release_of(result["server"])).items():
            stages = measured["reads"].get(read, {})
            if isnt_there(stages):
                continue
            answers = stages.get("busy", {}).get("answers", [])
            if answers and all(map(was_refused, answers)):
                # Its own check stopped every run, as it should. Then a calmer server has to show that it finds something.
                answers = [answer for name in ("quiet", "beside") for answer in stages.get(name, {}).get("answers", [])]
            found = [said(answer) for answer in answers if not why_not(answer)]
            most = {what: max((one.get(what, 0) for one in found), default=0) for what in wanted}
            if answers and any(most[what] < least for what, least in wanted.items()):
                told.append(f"{read} at {name}: " + ", ".join(f"{most[what]} {what} where at least {least} are planted" for what, least in wanted.items()))
    return told


def needless_waits(result):
    """The reads that were put off because others wait for query memory, although no statement of theirs ever reserved any. In a memory
    incident such a read could answer, so its approval says too much. The numbers of an earlier run count for the sizes that this one left out."""
    kept, found = read_cost.Record(RECORD, str(release_of(result["server"]))).reads, []
    for read, statements in result["statements"].items():
        measured = {size: of["reads"][read] for size, of in result["sizes"].items() if read in of["reads"]}
        costs = [cost for cost in map(worst, measured.values()) if cost]
        if kept.get(read, {}).get("statements") == statements:
            costs += [cost for size, cost in kept[read].get("sizes", {}).items() if size not in measured]
        put_off = any(was_refused(answer) and answer["error"]["pressure"]["metric"] == "grant_waiters"
                      for stages in measured.values() for stage in stages.values() for answer in stage["answers"])
        if put_off and costs and not any(cost["grant_kb"] for cost in costs):
            found.append(read)
    return found


# What a list of sessions stops at, and the program that holds the first lock in every state with a queue.
MOST_SESSIONS, HEAD = 1000, "measured blocker"


def without_the_head(result):
    """The lists of sessions that lost whoever stands in front of a chain, or that don't say how many sessions they leave out. An incident
    would then name somebody who only waits too."""
    found = set()
    for size, measured in result["sizes"].items():
        for read, stages in measured["reads"].items():
            for state, stage in stages.items():
                if not (state.startswith("blocked_") and int(state.split("_")[1]) > MOST_SESSIONS):
                    continue
                for answer in stage["answers"]:
                    shown, of = answer.get("cut_off") or (None, None)
                    if "cut_off" in answer and (HEAD not in answer["chains_begin_with"] or shown != MOST_SESSIONS or of <= MOST_SESSIONS):
                        found.add(f"{read} at the size {size} with {state}: {shown} of {of} sessions, begins with {', '.join(answer['chains_begin_with']) or 'nobody'}")
    return sorted(found)


def told(stage):
    """One read in one state: how often it was asked and had no answer, its first run, and the lowest and the worst of the others."""
    asked = [answer for answer in stage["answers"] if "not_asked" not in answer]
    runs = [run for run in stage["runs"] if run["statements"]]
    refused = sum(map(was_refused, asked))
    lost = sum(bool(answer.get("error") or answer.get("stopped")) for answer in asked) - refused if asked else sum(run["failed"] for run in runs)
    fields = {"cpu_ms": ("cpu_time", 1000), "duration_ms": ("duration", 1000), "logical_reads": ("logical_reads", 1), "physical_reads": ("physical_reads", 1),
              "log_bytes": ("log_bytes", 1), "tempdb_log_bytes": ("tempdb_log_bytes", 1)}
    of = lambda pick, some: {name: round(pick(run[field] for run in some) / unit, 1) for name, (field, unit) in fields.items()} if some else None
    answered = [answer["elapsed_ms"] for answer in asked if "elapsed_ms" in answer and not answer.get("error") and not answer.get("stopped")]
    return {"asked": len(asked) or len(runs), "stopped_by_its_check": refused, "no_answer": lost, "not_asked": len(stage["answers"]) - len(asked),
            "without_a_row": sum(answer.get("rows") == 0 and not answer.get("error") and not answer.get("stopped") for answer in asked),
            "first": of(max, runs[:1]), "lowest": of(min, runs[1:]), "worst": of(max, runs[1:]), "answered_after_ms": [min(answered), max(answered)] if answered else None,
            "grant_kb": round(max((grant[1] for grant in stage["grants"]), default=0)), "asked_grant_kb": round(max((grant[5] for grant in stage["grants"]), default=0)),
            "workers": stage["workers"], "tempdb_kb": stage["tempdb_kb"], "cpu_percent": stage["cpu_percent"],
            "why": sorted({*stage["server_errors"], *((answer.get("error") or {}).get("message") or str(answer["stopped"]) for answer in asked
                                                      if answer.get("error") or answer.get("stopped")),
                           *(answer["not_asked"] for answer in stage["answers"] if "not_asked" in answer)})}


def release_of(server):
    """The major version, as in `16.0.4335.5 Developer Edition (64-bit)`. The recorded numbers are kept for each."""
    return int(server.partition(".")[0])


def record(result):
    """Put the numbers of this run in place of the recorded ones, and keep those of the reads and sizes that it left out.

    Returns what wasn't recorded: a read that stops early costs less than one that answers, so such a number would only mislead."""
    kept, without_answer = read_cost.Record(RECORD, str(release_of(result["server"]))), []
    for size, measured in result["sizes"].items():
        origin = {name: result[name] for name in ("server", "measured_on", "emulated_cpu")} | {"memory_gb": measured["size"]["memory_gb"]}
        for read, stages in measured["reads"].items():
            if isnt_there(stages):
                print(f"{read} isn't there on {result['server']}", flush=True)
                continue
            cost = worst(stages)
            if cost and not cost["answered"]:
                without_answer.append(f"{read} at {size}")
                cost = None
            busy = [told(stages[state]) for state in ("cpu_60", "cpu_85", "cpu_100") if state in stages]
            busy = busy if all(state["worst"] for state in busy) else []
            if not cost and not busy:
                continue
            entry = kept.entry(read, result["statements"][read])
            if cost:
                entry.setdefault("sizes", {})[size] = cost | origin
            if busy:
                entry["at_high_cpu"] = [{"server_cpu_percent": state["cpu_percent"], "first_cpu_ms": round(state["first"]["cpu_ms"]),
                                         "cpu_ms": round(state["worst"]["cpu_ms"]), **origin} for state in busy]
    # A release without any numbers has no place in the file.
    if kept.reads:
        kept.write()
    return without_answer


def tempdb_kb(server, templates):
    """The most tempdb that one of these statements ever used, as Query Store saw it."""
    if not templates:
        return None
    # The names stand apart from the word before them. Else this text would look like the statement that it asks about, and the memory
    # that it sorts in would count as Culprit's.
    named = f"SUBSTRING(t.text, CHARINDEX(N'culprit:template:', t.text) + 17, 64) IN ({', '.join(f"N'{template}'" for template in templates)})"
    most = server.value(f"""{FLUSH} SELECT MAX(r.max_tempdb_space_used) * 8 FROM sys.query_store_query q
JOIN sys.query_store_plan p ON p.query_id = q.query_id JOIN sys.query_store_runtime_stats r ON r.plan_id = p.plan_id
WHERE q.query_hash IN (SELECT s.query_hash FROM sys.dm_exec_query_stats s CROSS APPLY sys.dm_exec_sql_text(s.sql_handle) t WHERE {named})""",
                        database="measured")
    return int(most) if most.isdigit() else None


def kept_of_each(server):
    """What the server keeps of the statements in each text, by the name that Culprit gives the text: the start of the statement, its grant,
    what it used of it, its spills, its price, the grant that it would have liked, and its processors."""
    texts = {}
    for line in server.value(KEPT, database="measured").splitlines():
        template, *numbers, statement = line.split(maxsplit=7)
        texts.setdefault(template, []).append([re.sub(r"\s+", " ", statement), *map(float, numbers)])
    return texts


def nobody_costs_nothing(server):
    """Ask about a statement that nobody ever sent, in each way that the script asks about Culprit's. Whatever that one has is the script's
    own work, and then no number of this run can be trusted."""
    nobody, file = secrets.token_hex(32), f"measured_nobody_{secrets.token_hex(3)}"

    def mark(edge):
        # The second sqlcmd connection sends SET commands between marks. Give them the marker's own login.
        server.sql(f"SELECT /* culprit cost {edge} nobody 0 */ 1", database="measured", host="again", login="marker")

    server.record(file, True)
    mark("start")
    # Whoever asks about a name writes it into a text of its own. So the second time finds the first one.
    tempdb = [tempdb_kb(server, [nobody]) for _ in range(2)]
    kept = kept_of_each(server).get(nobody)
    mark("end")
    server.sql("ALTER EVENT SESSION measured ON SERVER STATE = STOP;")
    events = server.recorded(file).get(("nobody", 0))
    if events is None:
        raise RuntimeError("the server didn't write down the marks of the made-up statement, so nothing says whom the numbers belong to")
    used = used_by(events)
    found = {field: used[field] for field in ("cpu_time", "logical_reads", "physical_reads", "writes", "log_bytes", "tempdb_log_bytes") if used[field]}
    # A row of the server with nothing but zeros is already one too many.
    found |= {what: said for what, said in (("tempdb", max((most for most in tempdb if most is not None), default=None)), ("kept", kept)) if said is not None}
    if found:
        raise RuntimeError(f"a statement that nobody ever sent has a cost, so the script counts its own work as Culprit's: {found}")
    print("a made-up statement costs nothing", flush=True)


class Stages:
    """Sends the reads in one stage after the other. `found` has what each of them cost there, and `keep` gets it after each stage, for a
    run that is stopped."""

    def __init__(self, server, harness, keep, polled="database"):
        self.server, self.harness, self.keep, self.polled, self.found, self.sent, self.unread = server, harness, keep, polled, {}, {}, []

    def run(self, name, chosen, rounds, *, detail=False, login="sa", past_the_check=False, read_back=True):
        """Send the chosen reads through Culprit, or what they sent before once more, past the check that stops them on a busy server."""
        if not any(chosen.values()):
            return
        server = self.server
        forget_culprit(server)
        file = f"measured_{name}_{secrets.token_hex(3)}"
        server.record(file, detail)
        with server.processors(busy := {}):
            answers = again(server, {read: self.sent[read] for read in chosen}, rounds) or [] if past_the_check else send(server, self.harness, chosen, rounds, login, self.polled)
        server.sql("ALTER EVENT SESSION measured ON SERVER STATE = STOP;")
        print(f"  {name}: {server.room()}", flush=True)
        kept = kept_of_each(server)
        of = {read: [row["answer"] for row in answers if row["read"] == read] for read, wanted in chosen.items() if wanted}
        for read, own in of.items():
            self.found.setdefault(read, {})[name] = {"answers": own}
        self.unread.append((name, file, of, kept, busy))
        return self.read_back() if read_back else None

    def read_back(self):
        """What the server wrote down in each stage. That takes a busy server minutes, so it can wait until the shortage is over."""
        events = None
        while self.unread:
            events = self.read_stage(*self.unread.pop(0))
        return events

    def read_stage(self, name, file, answers, kept, busy):
        server, events = self.server, self.server.recorded(file)
        for read, said in answers.items():
            print(f"  {name}: {read}: {answered(said)}", flush=True)
            own = [events[key] for key in sorted(events) if key[0] == read]
            stage = summary(own, said, server.tables, kept)
            self.found[read][name] = {**stage, **busy, "tempdb_kb": tempdb_kb(server, stage["templates"])}
        self.keep({"reads": self.found})
        print(f"  {name}: {sum(len(events[key]) for key in events)} events of {len(events)} runs, processors {busy['cpu_percent']} percent busy", flush=True)
        return events

    def remember(self, name, events):
        """What a whole read sent in this stage, for a later stage that sends it once more. If its check of the load ended a read, it sent
        only the first statements, and these say nothing about the others. So if no read was whole, an earlier stage counts."""
        for (read, round), own in (events or {}).items():
            if not why_not(self.found[read][name]["answers"][round]):
                self.sent[read] = [as_sent(event["text"]) for event in own if event["event"] == "rpc_completed"]

    def refused(self, name):
        """The reads that their own check of the load stopped in this stage, and that can be sent again."""
        stopped = [read for read, stages in self.found.items() if any(map(was_refused, stages.get(name, {"answers": []})["answers"]))]
        for read in stopped:
            if read not in self.sent:
                print(f"  {name}: {read}: no read was whole before, so nobody knows what a whole one costs here", flush=True)
        return {read: True for read in stopped if read in self.sent}


def measure(server, harness, program, size, reads, rounds, measured_rights, keep, polled="database"):
    """All stages of one size."""
    ordinary = {read: read not in COMPILATION for read in reads}
    compiling = {read: read in COMPILATION for read in reads}
    stages = Stages(server, harness, keep, polled)
    if polled == "server":
        server.sql("""IF OBJECT_ID(N'other_1.dbo.hot') IS NULL
BEGIN CREATE TABLE other_1.dbo.hot(id int PRIMARY KEY, changes int NOT NULL); INSERT other_1.dbo.hot SELECT id, changes FROM app.hot; END;""", database="measured")
    with Load(server, program, [("measured idle", size["sessions"], "idle", "SELECT 1")]):
        stages.remember("quiet", stages.run("quiet", ordinary, rounds))
        if measured_rights:
            stages.run("rights_quiet", ordinary, 1, login="reader")
        with Load(server, program, light(size)):
            stages.remember("beside", stages.run("beside", ordinary, rounds))
        # Only one read lists the locks of such a chain. The others never have these sessions beside them.
        chains = {read: True for read in reads if read == "mssql.blocking"}
        if chains:
            with Load(server, program, schema_locks()):
                stages.run("schema_locks", chains, rounds)
                stages.run("detail_schema_locks", chains, 1, detail=True)
        with crowded(server, program, size, polled):
            before = server.value(WORK)
            time.sleep(30)
            alone, before = work_per_statement(server, before), server.value(WORK)
            with Watch(server, BLOCKED) as watch:
                stages.run("busy", ordinary, rounds)
            workload = {"alone": alone, "beside_culprit": work_per_statement(server, before), "waited_for_culprit": watch.said}
            stages.run("again", stages.refused("busy"), rounds, past_the_check=True)
            stages.run("detail", ordinary, 1, detail=True)
            if measured_rights:
                stages.run("rights_busy", ordinary, 1, login="reader")
        with Load(server, program, compilations()):
            stages.run("busy", compiling, rounds)
            stages.run("detail", compiling, 1, detail=True)
            if measured_rights:
                stages.run("rights_busy", compiling, 1, login="reader")
    return {"workload": workload, "reads": stages.found}


def measure_copy(server, harness, program, rounds, keep):
    """Somebody reads a table on the copy for a long time, and the primary changes this table. So the copy can't go on before the read ends."""
    work = "SELECT COUNT_BIG(*) FROM app.big a CROSS JOIN app.big b WHERE (a.id ^ b.id) % 7 = 3 OPTION (MAXDOP 1)"
    with Copy(server) as copy:
        stages = Stages(copy, harness, keep)
        with Load(copy, program, [("measured reader", 1, "once", work)]):
            # While the server still plans the statement, the change can end it with a deadlock.
            running = "SELECT COUNT(*) FROM sys.dm_exec_requests r JOIN sys.dm_exec_sessions s ON s.session_id = r.session_id WHERE s.program_name = N'measured reader' AND r.query_plan_hash <> 0x0 AND r.cpu_time > 1000"
            copy.wait_for(lambda: copy.value(running) != "0", "the reader")
            server.sql(f"ALTER TABLE app.big ADD seen_{secrets.token_hex(3)} int NULL", database="measured")
            copy.wait_for(lambda: copy.value("SELECT COUNT(*) FROM sys.dm_exec_requests WHERE wait_type = N'LCK_M_SCH_M'") != "0", "the blocked redo")
            stages.run("busy", {ON_A_COPY: True}, rounds)
            stages.run("detail", {ON_A_COPY: True}, 1, detail=True)
    return stages.found


def measure_states(server, harness, program, size, reads, states, rounds, keep):
    """The reads during one shortage after the other. The sessions that they ask about stay the same all the time, so what a read sent on
    the calm server also fits later, when its own check stops it."""
    stages, conditions = Stages(server, harness, lambda found: keep({"conditions": conditions, **found})), {}
    server.sql("""DROP TABLE IF EXISTS app.fill; CREATE TABLE app.fill(id int PRIMARY KEY, text char(7000) NOT NULL);
INSERT app.fill SELECT value, 'x' FROM app.series(0, 7); CHECKPOINT; DBCC SHRINKFILE(N'measured_log', 128) WITH NO_INFOMSGS;
IF FILE_IDEX(N'measured_room') IS NOT NULL BEGIN DBCC SHRINKFILE(N'measured_room', EMPTYFILE) WITH NO_INFOMSGS; ALTER DATABASE measured REMOVE FILE measured_room; END;
DROP TABLE IF EXISTS tempdb.dbo.measured_pace; CREATE TABLE tempdb.dbo.measured_pace(pause varchar(12) NOT NULL);
INSERT tempdb.dbo.measured_pace VALUES('00:00:00.999');""", database="measured")
    blocker, waiters, _ = light(size)
    chosen = {read: read not in MEMORY for read in reads}
    about_memory = {read: read in MEMORY for read in reads}
    with Load(server, program, [("measured idle", size["sessions"], "idle", "SELECT 1"), blocker, waiters, paced()]):
        for state in states:
            with shortage(server, program, state):
                with Watch(server, SHORT) as watch:
                    events = stages.run(state, chosen, rounds, read_back=state == "calm")
                    if state == "calm":
                        stages.remember(state, events)
                    stages.run(f"{state}_past_the_check", stages.refused(state), rounds, past_the_check=True, read_back=False)
                    if state == "query_memory_full":
                        stages.run(state, about_memory, rounds, read_back=False)
                    # Only a statement that isn't compiled yet finds out that the statistics are due and can't be written.
                    for again_first in range(FIRSTS if state == "log_full" else 0):
                        stages.run(f"{state}_first_{again_first + 1}", chosen, 1, read_back=False)
                conditions[state] = json.loads(watch.said)
                if state != "query_memory_full" and any(about_memory.values()):
                    with Load(server, program, [large_grants()]):
                        stages.run(state, about_memory, rounds, read_back=False)
                if state == "calm":
                    stages.run("detail", chosen, 1, detail=True)
                    with Load(server, program, [large_grants()]):
                        stages.run("detail", about_memory, 1, detail=True)
            stages.read_back()
            print(f"  {state}: {watch.said}", flush=True)
    return {"conditions": conditions, "reads": stages.found,
            "told": {read: {state: told(stage) for state, stage in found.items() if state != "detail"} for read, found in stages.found.items()}}


def with_memory(names, memory_gb, attached):
    """The chosen sizes with the memory of their container. Those with the same one after the other share it, and a running container keeps its own."""
    return {name: SIZES[name] | ({"memory_gb": None} if attached else {"memory_gb": memory_gb} if memory_gb else {}) for name in names}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("output", type=Path)
    parser.add_argument("--sizes", default="small,medium,large")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--reads", help="only these recipes, also the regular reads of a schedule. Without it, every investigation")
    parser.add_argument("--polled", choices=("database", "server"), default="database", help="what the poll before each question looked at")
    parser.add_argument("--states", type=lambda text: text.split(","), help=f"ask the reads during these shortages instead: {', '.join(STATES)}")
    parser.add_argument("--record", action="store_true", help="write the worst numbers to the file that the approvals are held against")
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--memory-gb", type=int, help="of the container at every size, instead of its own. SQL Server may use three quarters of it")
    parser.add_argument("--attach", help="a running container, with its password in CULPRIT_COST_SA_PASSWORD")
    parser.add_argument("--harness", help="the built test program of culprit-provider-roster")
    parser.add_argument("--sessions", help="the built mssql_workload example")
    chosen = parser.parse_args()
    if chosen.states and (unknown := set(chosen.states) - set(STATES)):
        parser.error(f"no such state: {', '.join(sorted(unknown))}")
    if chosen.states and chosen.polled == "server":
        parser.error("the shortages are measured with the poll of a database")
    if chosen.reads and {REPLICAS, ON_A_COPY} <= set(chosen.reads.split(",")):
        parser.error(f"{REPLICAS} and {ON_A_COPY} need a server each, because both put the measured database into a group: measure them one after the other")
    resource.setrlimit(resource.RLIMIT_NOFILE, (4096, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
    harness = chosen.harness or built(["test", "--locked", "-p", "culprit-provider-roster", "--lib", "--no-run"])
    program = chosen.sessions or built(["build", "--locked", "-p", "culprit-mssql-provider", "--example", "mssql_workload"])
    listed = subprocess.run([harness, "bindings::mssql::native_captures::investigation_cost::declared_reads", "--exact", "--ignored", "--nocapture"],
                            check=True, capture_output=True, text=True).stdout
    declared = [line.split() for line in listed.splitlines() if line.startswith(("INVESTIGATION ", "BASELINE "))]
    if chosen.reads:
        reads = [read for _, read, _ in declared if read in chosen.reads.split(",")]
    else:
        reads = [read for kind, read, _ in declared if kind == "INVESTIGATION"]
    sizes = with_memory(chosen.sizes.split(","), chosen.memory_gb, chosen.attach)
    result = {"measured_on": time.strftime("%Y-%m-%d"), "emulated_cpu": platform.machine() != "x86_64", "polled": chosen.polled, "budget": BUDGET,
              "statements": {read: statements for _, read, statements in declared}, "sizes": {}}
    for memory_gb, names in groupby(sizes, key=lambda name: sizes[name]["memory_gb"]):
        with Server(chosen.attach, chosen.image, memory_gb) as server:
            server.prepare()
            result["server"] = said = server.value("SELECT CONCAT(CONVERT(varchar(40), SERVERPROPERTY('ProductVersion')), ' ', CONVERT(varchar(60), SERVERPROPERTY('Edition')))")
            server.release = release_of(said)
            for name in names:
                def keep(measured):
                    result["sizes"][name] = {"size": sizes[name], **measured}
                    chosen.output.write_text(json.dumps(result, indent=1) + "\n")

                started = time.monotonic()
                print(f"{name}: growing, with {memory_gb or 'its own number of'} GB of memory", flush=True)
                server.grow(sizes[name])
                if REPLICAS in reads:
                    server.replicate(sizes[name]["replicated"])
                print(f"{name}: grown in {time.monotonic() - started:.0f} s", flush=True)
                nobody_costs_nothing(server)
                if chosen.states:
                    # What a read sends is learned on the calm server, and nothing empties a full log.
                    states = [state for state in STATES if state == "calm" or state in chosen.states]
                    keep(measure_states(server, harness, program, sizes[name], reads, states, chosen.rounds, keep))
                else:
                    here = [read for read in reads if read != ON_A_COPY]
                    measured = measure(server, harness, program, sizes[name], here, chosen.rounds, name == "small", keep, chosen.polled) if here else {"reads": {}}
                    if ON_A_COPY in reads:
                        measured["reads"] |= measure_copy(server, harness, program, chosen.rounds, lambda found: None)
                    keep(measured)
                print(f"{name}: measured after {time.monotonic() - started:.0f} s", flush=True)
    problems = []
    if chosen.record and (without_answer := record(result)):
        problems.append(f"nothing was recorded for {', '.join(without_answer)}, because not each run that got past its check had an answer, or none got past it")
    if needless := needless_waits(result):
        problems.append(f"{', '.join(needless)} waited behind others for query memory and never reserved any: its approval should say so")
    if not chosen.states:
        problems += missed(result)
    if lost := without_the_head(result):
        problems.append("a list of sessions lost the head of a chain, or doesn't say how many it leaves out:\n  " + "\n  ".join(lost))
    if problems:
        sys.exit("\n".join(problems))


if __name__ == "__main__":
    sys.exit(main())
