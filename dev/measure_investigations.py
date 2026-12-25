#!/usr/bin/env python3
"""Measure what each SQL Server investigation costs the server, at three sizes, on a disposable server of its own.

usage: python3 -B dev/measure_investigations.py OUTPUT.json [--sizes small,medium,large] [--rounds 5] [--reads ID,...] [--record]

The reads go through Culprit's own reader (`investigation_cost.rs` in Workspace), and the numbers are the server's own:
an Extended Events session records each statement that Culprit sent. Nothing here judges a number: `--record` writes the worst
ones to `measured_cost.json`, and the test beside that file holds each approval against them.
"""

import argparse
import json
import os
import platform
from pathlib import Path
import re
import resource
import secrets
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "mcr.microsoft.com/mssql/server:2022-latest"
TEST = "registry::mssql::native_captures::investigation_cost::every_declared_read_is_sent_through_its_installed_source"
# The collector's own budget, as its chart ships it.
BUDGET = {name: int(value) for name, value in re.findall(
    r"^      (\w+): (\d+)$", (ROOT / "deploy/helm/culprit-collector/values.yaml").read_text(), re.M)
    if name in ("page_rows", "max_snapshot_rows", "page_bytes", "total_bytes", "max_sql_bytes", "max_plan_bytes",
                "max_pages", "max_queries", "statement_timeout_ms", "total_timeout_ms")}
SIZES = {
    "small": dict(tables=100, partitions=10, rowgroups=10, in_memory=5, captured=1, searched=5, jobs=5, outcomes=100, backups=500, suspects=10,
                  databases=5, pools=2, plans=300, sessions=20, waiting=4, health_mb=1),
    "medium": dict(tables=2000, partitions=1000, rowgroups=500, in_memory=25, captured=10, searched=50, jobs=50, outcomes=10000, backups=20000,
                   suspects=100, databases=25, pools=10, plans=5000, sessions=200, waiting=40, health_mb=50),
    "large": dict(tables=10000, partitions=10000, rowgroups=5000, in_memory=100, captured=50, searched=300, jobs=500, outcomes=100000,
                  backups=300000, suspects=1000, databases=100, pools=40, plans=30000, sessions=1000, waiting=200,
                  health_mb=500),
}
RECORD = ROOT / "crates/engines/mssql/knowledge/src/capture_recipes/measured_cost.json"
COMPILATION = ("mssql.focused-compiler-admission", "mssql.focused-shared-compiler-admission")
# What the server writes down: everything that Culprit's reader sends, and what this script sends again in its place.
CULPRIT = "(sqlserver.client_app_name = N'culprit' OR sqlserver.client_hostname = N'again')"
EVENTS = """
IF EXISTS (SELECT 1 FROM sys.server_event_sessions WHERE name = N'measured') DROP EVENT SESSION measured ON SERVER;
CREATE EVENT SESSION measured ON SERVER {events}
 ADD TARGET package0.event_file(SET filename = N'/var/opt/mssql/log/{name}.xel', max_file_size = 200)
 WITH (MAX_MEMORY = 16 MB, EVENT_RETENTION_MODE = ALLOW_SINGLE_EVENT_LOSS, MAX_DISPATCH_LATENCY = 1 SECONDS);
ALTER EVENT SESSION measured ON SERVER STATE = START;"""
ALWAYS = ("sqlserver.rpc_completed", "sqlserver.sql_batch_completed", "sqlserver.sort_warning", "sqlserver.hash_warning", "sqlserver.attention")
# A showplan of each statement and each lock on a table cost too much to be there while the cost is measured.
DETAIL = ("sqlserver.query_post_execution_showplan",)
LOCKS = " AND resource_type = 5 AND mode > 1 AND database_id = {database} AND object_id > 1000"
# An event as one line of XML, without the plan inside it.
READ_EVENTS = """SET NOCOUNT ON;
SELECT REPLACE(REPLACE(IIF(plan_at = 0, line, STUFF(line, plan_at, CHARINDEX(N'</data>', line, plan_at) - plan_at, N'')), CHAR(10), N'&#10;'), CHAR(13), N'')
FROM (SELECT event_data AS line, CHARINDEX(N'<data name="showplan_xml"', event_data) AS plan_at
      FROM sys.fn_xe_file_target_read_file(N'/var/opt/mssql/log/{name}*.xel', NULL, NULL, NULL)) events"""
NUMBERS = ("cpu_time", "duration", "logical_reads", "physical_reads", "writes", "row_count", "dop", "object_id")


def parsed(line):
    """One event: its name, its numbers, who caused it and the start of its text."""
    line = re.sub(r"<!\[CDATA\[(.*?)\]\]>", lambda text: text[1].replace("<", "&lt;"), line)
    values = dict(re.findall(r'<(?:data|action) name="(\w+)"[^>]*><value>([^<]*)</value>', line))
    mode = re.search(r'<data name="mode"><value>\d+</value><text>([^<]*)', line)
    return {"event": re.search(r'<event name="(\w+)"', line)[1], "sequence": int(values["event_sequence"]), "login": values.get("username", ""),
            "query_hash": values.get("query_hash", "0"), "mode": mode[1] if mode else None, "text": (values.get("statement") or values.get("batch_text") or "").replace("&#10;", "\n"),
            "error": f"{values['error_number']}: {values.get('message', '')}" if "error_number" in values else None,
            **{name: int(values.get(name) or 0) for name in NUMBERS}}


# What the reader sets on each of its sessions.
SETTINGS = "SET LOCK_TIMEOUT 2000; SET DEADLOCK_PRIORITY LOW; SET TRANSACTION ISOLATION LEVEL READ UNCOMMITTED;"


class Server:
    """One container, removed at the end. `--attach` uses a running one instead and leaves it alone."""

    def __init__(self, attached, image):
        self.attached = attached
        self.name = attached or f"culprit-measure-{secrets.token_hex(6)}"
        self.password = os.environ["CULPRIT_COST_SA_PASSWORD"] if attached else f"Cost!{secrets.token_hex(16)}Aa9"
        self.others = f"Cost!{secrets.token_hex(16)}Aa9"
        self.image = image
        self.tables = set()

    def __enter__(self):
        if not self.attached:
            subprocess.run(["docker", "run", "--detach", "--pull=never", "--name", self.name, "--platform", "linux/amd64",
                            "--cpus", "4", "--memory", "4g", "-p", "127.0.0.1::1433", "-e", "ACCEPT_EULA", "-e", "MSSQL_PID",
                            "-e", "MSSQL_SA_PASSWORD", "-e", "MSSQL_AGENT_ENABLED", "-e", "MSSQL_MEMORY_LIMIT_MB", self.image],
                           check=True, stdout=subprocess.DEVNULL,
                           env={**os.environ, "ACCEPT_EULA": "Y", "MSSQL_PID": "Developer", "MSSQL_AGENT_ENABLED": "true",
                                "MSSQL_MEMORY_LIMIT_MB": "3072", "MSSQL_SA_PASSWORD": self.password})
        published = subprocess.run(["docker", "port", self.name, "1433"], check=True, capture_output=True, text=True).stdout
        self.port = int(published.split("\n")[0].rpartition(":")[2])
        until = time.monotonic() + 300
        while self.sql("IF EXISTS (SELECT 1 FROM sys.databases WHERE state <> 0) THROW 51000, 'starting', 1", check=False) is None:
            if time.monotonic() > until:
                raise TimeoutError("SQL Server did not start")
            time.sleep(3)
        return self

    def __exit__(self, *_):
        if not self.attached:
            subprocess.run(["docker", "rm", "--force", "--volumes", self.name], check=False, stdout=subprocess.DEVNULL)

    def sql(self, text, *, database="master", check=True, variables=None, timeout=3600, host="measuring", exactly=False):
        given = [argument for name, value in (variables or {}).items() for argument in ("-v", f"{name}={value}")]
        done = subprocess.run(["docker", "exec", "-i", "-e", "SQLCMDPASSWORD", self.name, "/opt/mssql-tools18/bin/sqlcmd", "-C",
                               "-S", "localhost", "-U", "sa", "-H", host, "-d", database, "-l", "5", "-y", "0", *(["-I", "-x"] if exactly else ["-b", *given])],
                              input=text, capture_output=True, text=True, timeout=timeout,
                              env={**os.environ, "SQLCMDPASSWORD": self.password})
        if done.returncode and check:
            said = (done.stdout + done.stderr).replace(self.password, "[redacted]").replace(self.others, "[redacted]")
            raise RuntimeError(f"SQL failed: {said[-2000:]}")
        return None if done.returncode else done.stdout

    def value(self, text, **options):
        return self.sql(f"SET NOCOUNT ON; {text}", **options).strip()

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
        self.sql(f"""SET NOCOUNT ON; DECLARE @i int = 0, @sql nvarchar(400);
IF (SELECT COUNT(*) FROM sys.dm_exec_cached_plans) >= {size['plans']} SET @i = {size['plans']};
WHILE @i < {size['plans']} BEGIN SET @i += 1;
 SET @sql = CONCAT(N'DECLARE @note varchar(200); SELECT @note = note FROM app.table_', @i % {size['tables']} + 1,
   N' AS t', @i, N' WHERE customer = 1 AND state IN (1, 2)'); EXEC (@sql); END;
EXEC sys.sp_query_store_flush_db;
-- A shorter length ends the running interval with the next minute, so the history read finds all of this in a finished one.
ALTER DATABASE measured SET QUERY_STORE (INTERVAL_LENGTH_MINUTES = 1); WAITFOR DELAY '00:01:01';
ALTER DATABASE measured SET QUERY_STORE (INTERVAL_LENGTH_MINUTES = 60);""", database="measured")
        self.fill_system_health(size["health_mb"])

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
        if detail:
            locks = LOCKS.format(database=self.value("SELECT DB_ID(N'measured')"))
            events.append(f"ADD EVENT sqlserver.lock_acquired({actions} WHERE {CULPRIT}{locks})")
            self.tables = set(self.value("SELECT object_id FROM sys.tables WHERE is_ms_shipped = 0", database="measured").split())
        self.sql(EVENTS.format(events=", ".join(events), name=name))

    def recorded(self, name):
        """Each read's own events: those between its two marks that the login of the marks didn't cause."""
        self.sql("ALTER EVENT SESSION measured ON SERVER STATE = STOP;")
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


class Load:
    """Sessions of the incident, held open by the `mssql_workload` example until the block ends."""

    def __init__(self, server, program, sessions):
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


def incident():
    """What makes it an incident: queues for processors, for memory and for one page of the database and of tempdb."""
    hot = ("SET NOCOUNT ON; DECLARE @k int = 0; WHILE @k < 100000 BEGIN SET @k += 1; "
           "IF @k % 1000 = 1 BEGIN TRAN; UPDATE {} SET changes += 1 WHERE id = @n; IF @k % 1000 = 0 COMMIT; END")
    return [
        # SQL Server knows the plan of a statement only after its first complete run, so a short one comes first.
        ("measured parallel", 1, "loop", "EXEC app.parallel_work 1; EXEC app.parallel_work 2147483647"),
        ("measured grant", 8, "once", "SELECT b.id, l.value FROM app.big b JOIN app.locked l WITH (ROWLOCK) ON l.id = b.grp + 1 "
                                      "ORDER BY b.filler, b.id OPTION (MIN_GRANT_PERCENT = 100, MAXDOP 1)"),
        ("measured pages", 8, "loop", hot.format("app.hot")),
        ("measured tempdb", 8, "loop", hot.format("tempdb.dbo.measured_hot")),
    ]


def compilations():
    """Statements that take so much memory to compile that SQL Server lets only one of them go on at a time."""
    joins = " ".join(f"JOIN app.table_{n} t{n} ON t{n}.customer = t1.customer AND t{n}.state = t{n - 1}.state" for n in range(2, 60))
    text = f"SELECT COUNT(*) FROM app.table_1 t1 {joins} WHERE t1.id = @n AND t1.customer = @i + 1"
    # SQL Server names no statement of a text that it compiles for the first time, so both kinds are there.
    return [("measured compiler", 4, "loop", f"{text} OPTION (RECOMPILE)"), ("measured new text", 4, "loop", text)]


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


def window(server):
    """The finished interval of Query Store with the most rows, or nothing yet. The history read takes one interval at a time."""
    edge = lambda time: f"CONVERT(varchar(19), SWITCHOFFSET({time}, '+00:00'), 126), 'Z'"
    return server.value(f"""EXEC sys.sp_query_store_flush_db; SELECT TOP (1) CONCAT({edge("i.start_time")}, ' ', {edge("i.end_time")})
FROM sys.query_store_runtime_stats_interval i JOIN sys.query_store_runtime_stats r ON r.runtime_stats_interval_id = i.runtime_stats_interval_id
WHERE i.end_time <= SYSDATETIMEOFFSET() GROUP BY i.start_time, i.end_time ORDER BY COUNT(*) DESC""", database="measured").split()


def send(server, harness, reads, rounds, login="sa"):
    """Run the native test once, and return what each read answered."""
    settings = {"port": server.port, "database": "measured", "login": login, "rounds": rounds, "budget": BUDGET,
                "reads": reads, "targets": targets(server), "window": window(server)}
    done = subprocess.run([harness, TEST, "--exact", "--ignored", "--nocapture"], capture_output=True, text=True,
                          env={**os.environ, "CULPRIT_KEYCHAIN": "off", "CULPRIT_LANG": "en",
                               "CULPRIT_INVESTIGATION_COST": json.dumps(settings), "CULPRIT_COST_SA_PASSWORD": server.password,
                               "CULPRIT_COST_READER_PASSWORD": server.others, "CULPRIT_COST_MARKER_PASSWORD": server.others})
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
WATCH = """SET NOCOUNT ON; DROP TABLE IF EXISTS tempdb.dbo.measured_blocked; CREATE TABLE tempdb.dbo.measured_blocked(waited nvarchar(60), looks int);
DROP TABLE IF EXISTS tempdb.dbo.measured_stop; DECLARE @looks int = 0;
WHILE OBJECT_ID(N'tempdb.dbo.measured_stop') IS NULL BEGIN SET @looks += 1;
 INSERT tempdb.dbo.measured_blocked SELECT w.wait_type, 1 FROM sys.dm_os_waiting_tasks w JOIN sys.dm_exec_sessions s ON s.session_id = w.blocking_session_id
  WHERE s.program_name = N'culprit' AND w.session_id <> w.blocking_session_id; WAITFOR DELAY '00:00:00.100'; END;
SELECT CONCAT(@looks, ' ', (SELECT COUNT(*) FROM tempdb.dbo.measured_blocked), ' ', (SELECT STRING_AGG(waited, ',') FROM (SELECT DISTINCT waited FROM tempdb.dbo.measured_blocked) d))"""


# The largest grant that each statement of Culprit got, and what the optimizer thinks that the statement costs, by the name
# that Culprit gives its text. SQL Server lets only small and cheap statements pass the queue of a memory incident.
GRANTS = """SET QUOTED_IDENTIFIER ON; SELECT CONCAT(template, ' ', MAX(max_grant_kb), ' ', MAX(max_used_grant_kb), ' ', MAX(max_spills), ' ',
 MAX(TRY_CONVERT(xml, p.query_plan).value('declare default element namespace "http://schemas.microsoft.com/sqlserver/2004/07/showplan";
  max(//StmtSimple/@StatementSubTreeCost)', 'float')))
FROM sys.dm_exec_query_stats s CROSS APPLY sys.dm_exec_sql_text(s.sql_handle) t
CROSS APPLY (SELECT CHARINDEX(N'culprit:template:', t.text) AS at) found CROSS APPLY (SELECT SUBSTRING(t.text, at + 17, 64) AS template) named
OUTER APPLY sys.dm_exec_text_query_plan(s.plan_handle, s.statement_start_offset, s.statement_end_offset) p
WHERE at > 0 AND template NOT LIKE N'%[^0-9a-f]%' AND s.max_grant_kb > 0 GROUP BY template"""


def work_per_statement(server, before):
    count, cpu, elapsed = (int(after) - int(earlier) for after, earlier in zip(server.value(WORK).split(), before.split()))
    return {"statements": count, "cpu_us": round(cpu / max(count, 1), 1), "elapsed_us": round(elapsed / max(count, 1), 1)}


def summary(events, answers, tables, grants):
    """One read at one size: its worst run of each number, and what its rounds answered."""
    runs = []
    for events_of_run in events:
        sent = [event for event in events_of_run if event["event"] in ("rpc_completed", "sql_batch_completed")]
        runs.append({"statements": len(sent), **{field: sum(event[field] for event in sent)
                                                 for field in ("cpu_time", "duration", "logical_reads", "physical_reads", "writes")},
                     "slowest_us": max((event["duration"] for event in sent), default=0)})
    worst = max(events, key=lambda run: sum(event["cpu_time"] for event in run), default=[])
    kinds = [event["event"] for events_of_run in events for event in events_of_run]
    plans = [event for events_of_run in events for event in events_of_run if event["event"] == "query_post_execution_showplan"]
    locks = [event for events_of_run in events for event in events_of_run
             if event["event"] == "lock_acquired" and str(event["object_id"]) in tables]
    texts = {template[1]: re.sub(r"\s+", " ", re.sub(r"/\*.*?\*/|exec sp_executesql stmt=N'", "", event["text"]))[:110]
             for events_of_run in events for event in events_of_run if (template := re.search(r"culprit:template:(\w{64})", event["text"]))}
    granted = [[text, *grants[template]] for template, text in texts.items() if grants.get(template, [0])[0]]
    refused = sorted({event["error"] for events_of_run in events for event in events_of_run if event["error"]})
    return {"runs": runs, "server_errors": refused, "spills": kinds.count("sort_warning") + kinds.count("hash_warning"), "gave_up": kinds.count("attention"),
            "grants": granted,
            "dop": max((event["dop"] for event in plans), default=None),
            "query_hashes": sorted({event["query_hash"] for event in plans}), "table_locks": sorted({(event["mode"], event["object_id"]) for event in locks}),
            "statements_of_worst": [[re.sub(r"\s+", " ", re.sub(r"/\*.*?\*/|exec sp_executesql stmt=N'", "", event["text"]))[:110], event["cpu_time"], event["duration"],
                                     event["logical_reads"], event["row_count"]] for event in worst if event["event"].endswith("_completed")],
            "answers": [{**answer, "metrics": None, "bytes": sum(int(sent["charged_value_bytes"]) for sent in (answer.get("metrics") or {}).get("templates", []))}
                        for answer in answers]}


def worst(stages):
    """The dearest run of one read at one size, or nothing if it was never sent. A showplan costs time, so the stage that
    records them says nothing about time."""
    timed = [stages[name] for name in ("quiet", "beside", "busy", "again") if name in stages]
    seen = timed + [stages["detail"]] if "detail" in stages else timed
    runs = [run for stage in timed for run in stage["runs"] if run["statements"]]
    if not runs:
        return None
    most = lambda field: max(run[field] for run in runs)
    grants = [grant for stage in seen for grant in stage["grants"]]
    asked = [answer for stage in timed for answer in stage["answers"] if "not_asked" not in answer]
    let_in = [answer for answer in asked if not (answer.get("error") or {}).get("pressure")]
    return {"statements": most("statements"), "cpu_ms": round(most("cpu_time") / 1000), "duration_ms": round(most("duration") / 1000),
            "logical_reads": most("logical_reads"), "bytes": max(answer["bytes"] for answer in asked),
            "grant_kb": round(max((grant[1] for grant in grants), default=0)), "price": round(max((grant[4] for grant in grants), default=0), 3),
            "spills": sum(stage["spills"] for stage in seen) + round(max((grant[3] for grant in grants), default=0)),
            "tempdb_kb": stages["detail"]["tempdb_kb"] or 0, "workers": max(stages["detail"]["dop"] or 1, 1),
            "locks_application_tables": bool(stages["detail"]["table_locks"]),
            "answered": bool(let_in) and not any(answer.get("error") or answer.get("stopped") for answer in let_in)}


def record(result):
    """Put the numbers of this run in place of the recorded ones, and keep those of the reads and sizes that it left out."""
    kept = json.loads(RECORD.read_text())
    kept |= {"server": result["server"], "measured_on": result["measured_on"], "emulated_cpu": result["emulated_cpu"]}
    for size, measured in result["sizes"].items():
        for read, stages in measured["reads"].items():
            if cost := worst(stages):
                kept["reads"].setdefault(read, {}).setdefault("sizes", {})[size] = cost
    lines = [f'  {json.dumps(read)}: {json.dumps(kept["reads"][read])}' for read in sorted(kept["reads"])]
    head = "".join(f"{json.dumps(name)}: {json.dumps(kept[name])}, " for name in ("server", "measured_on", "emulated_cpu"))
    RECORD.write_text("{" + head + '"reads": {\n' + ",\n".join(lines) + "\n}}\n")


def tempdb_kb(server, hashes):
    """The most tempdb that one of these statements ever used, as Query Store saw it."""
    listed = ", ".join(f"CONVERT(binary(8), CONVERT(bigint, CONVERT(decimal(20), {value}) - IIF({value} > 9223372036854775807, 18446744073709551616, 0)))"
                       for value in hashes if value.isdigit() and value != "0")
    if not listed:
        return None
    most = server.value(f"""EXEC sys.sp_query_store_flush_db; SELECT MAX(r.max_tempdb_space_used) * 8 FROM sys.query_store_query q
JOIN sys.query_store_plan p ON p.query_id = q.query_id JOIN sys.query_store_runtime_stats r ON r.plan_id = p.plan_id WHERE q.query_hash IN ({listed})""",
                        database="measured")
    return int(most) if most.isdigit() else None


def measure(server, harness, program, size, reads, rounds, measured_rights, keep):
    """All stages of one size. `keep` gets what is known after each of them, for a run that is stopped."""
    ordinary = {read: read not in COMPILATION for read in reads}
    compiling = {read: read in COMPILATION for read in reads}
    found, sent = {}, {}

    def stage(name, chosen, count, detail=False, login="sa"):
        if not any(chosen.values()):
            return
        forget_culprit(server)
        file = f"measured_{name}_{secrets.token_hex(3)}"
        server.record(file, detail)
        answers = again(server, sent, count) or [] if name == "again" else send(server, harness, chosen, count, login)
        events = server.recorded(file)
        grants = {row[0]: [float(number) for number in row[1:]] for row in map(str.split, server.value(GRANTS).splitlines())}
        if name == "beside":
            for (read, _), own in events.items():
                sent[read] = [as_sent(event["text"]) for event in own if event["event"] == "rpc_completed"]
        for read in (read for read, wanted in chosen.items() if wanted):
            own = [events[key] for key in sorted(events) if key[0] == read]
            found.setdefault(read, {})[name] = summary(own, [row["answer"] for row in answers if row["read"] == read], server.tables, grants)
        keep({"reads": found})
        print(f"  {name}: {sum(len(events[key]) for key in events)} events of {len(events)} runs", flush=True)

    with Load(server, program, [("measured idle", size["sessions"], "idle", "SELECT 1")]):
        stage("quiet", ordinary, rounds)
        if measured_rights:
            stage("rights_quiet", ordinary, 1, login="reader")
        with Load(server, program, light(size)):
            stage("beside", ordinary, rounds)
        with Load(server, program, light(size) + incident()):
            before = server.value(WORK)
            time.sleep(30)
            alone, before = work_per_statement(server, before), server.value(WORK)
            watch = subprocess.Popen(["docker", "exec", "-i", "-e", "SQLCMDPASSWORD", server.name, "/opt/mssql-tools18/bin/sqlcmd", "-C", "-S",
                                      "localhost", "-U", "sa", "-y", "0"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                     env={**os.environ, "SQLCMDPASSWORD": server.password})
            watch.stdin.write(WATCH)
            watch.stdin.close()
            stage("busy", ordinary, rounds)
            server.sql("SELECT 1 AS stop INTO tempdb.dbo.measured_stop")
            workload = {"alone": alone, "beside_culprit": work_per_statement(server, before), "waited_for_culprit": watch.stdout.read().strip()}
            watch.wait()
            stopped = [read for read, stages in found.items() if any((answer.get("error") or {}).get("pressure") for answer in stages["busy"]["answers"])]
            sent = {read: statements for read, statements in sent.items() if read in stopped}
            stage("again", dict.fromkeys(sent, True), rounds)
            stage("detail", ordinary, 1, detail=True)
            if measured_rights:
                stage("rights_busy", ordinary, 1, login="reader")
        with Load(server, program, compilations()):
            stage("busy", compiling, rounds)
            stage("detail", compiling, 1, detail=True)
            if measured_rights:
                stage("rights_busy", compiling, 1, login="reader")
    for stages in found.values():
        if "detail" in stages:
            stages["detail"]["tempdb_kb"] = tempdb_kb(server, stages["detail"]["query_hashes"])
    return {"workload": workload, "reads": found}


def built(arguments):
    """The native test and the load program, as Cargo builds them."""
    done = subprocess.run(["cargo", *arguments, "--message-format=json"], cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True)
    programs = [message["executable"] for message in map(json.loads, done.stdout.splitlines()) if message.get("executable")]
    return programs[-1]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("output", type=Path)
    parser.add_argument("--sizes", default="small,medium,large")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--reads", help="only these recipes, also the regular reads of a schedule. Without it, every investigation")
    parser.add_argument("--record", action="store_true", help="write the worst numbers to the file that the approvals are held against")
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--attach", help="a running container, with its password in CULPRIT_COST_SA_PASSWORD")
    parser.add_argument("--harness", help="the built native test of culprit-workspace")
    parser.add_argument("--sessions", help="the built mssql_workload example")
    chosen = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_NOFILE, (4096, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
    harness = chosen.harness or built(["test", "--locked", "-p", "culprit-workspace", "--lib", "--features", "mssql-native-tests", "--no-run"])
    program = chosen.sessions or built(["build", "--locked", "-p", "culprit-mssql-provider", "--example", "mssql_workload"])
    listed = subprocess.run([harness, "registry::mssql::native_captures::investigation_cost::declared_reads", "--exact", "--ignored", "--nocapture"],
                            check=True, capture_output=True, text=True).stdout
    declared = [line.split() for line in listed.splitlines() if line.startswith(("INVESTIGATION ", "BASELINE "))]
    if chosen.reads:
        reads = [read for _, read in declared if read in chosen.reads.split(",")]
    else:
        reads = [read for kind, read in declared if kind == "INVESTIGATION"]
    with Server(chosen.attach, chosen.image) as server:
        server.prepare()
        result = {"server": server.value("SELECT CONCAT(CONVERT(varchar(40), SERVERPROPERTY('ProductVersion')), ' ', CONVERT(varchar(60), SERVERPROPERTY('Edition')))"),
                  "measured_on": time.strftime("%Y-%m-%d"), "emulated_cpu": platform.machine() != "x86_64", "budget": BUDGET, "sizes": {}}
        for name in chosen.sizes.split(","):
            def keep(measured):
                result["sizes"][name] = {"size": SIZES[name], **measured}
                chosen.output.write_text(json.dumps(result, indent=1) + "\n")

            started = time.monotonic()
            print(f"{name}: growing", flush=True)
            server.grow(SIZES[name])
            print(f"{name}: grown in {time.monotonic() - started:.0f} s", flush=True)
            keep(measure(server, harness, program, SIZES[name], reads, chosen.rounds, name == "small", keep))
            print(f"{name}: measured after {time.monotonic() - started:.0f} s", flush=True)
        if chosen.record:
            record(result)


if __name__ == "__main__":
    sys.exit(main())
