#!/usr/bin/env python3
"""Measure what each read of ClickHouse costs a node, at several sizes, on a disposable server of its own.

usage: python3 -B dev/clickhouse_read_cost.py OUTPUT.json [--image IMAGE] [--sizes small,medium,large] [--rounds 5] [--reads ID,...] [--record]
       python3 -B dev/clickhouse_read_cost.py OUTPUT.json --record-only

ClickHouse writes into its own log how long each statement took, its processor time, what it went over and how much memory it needed. So the
numbers are the server's own, and measuring them costs the read nothing. Most reads go over the logs of the server, and a new server has none.
So the script copies real rows of them, as if the server had been busy for a while. `--record` writes the worst numbers to the file of this
release, and `--record-only` does that later from an OUTPUT.json, on a machine without Docker.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from http.client import HTTPConnection, HTTPException
import json
from pathlib import Path
import re
import secrets
import sys
import threading
import time
from urllib.parse import urlencode

import read_cost
from read_cost import Planted

IMAGE = "clickhouse/clickhouse-server:26.8"
PACKAGE = "culprit-clickhouse-knowledge"
KNOWLEDGE = read_cost.ROOT / "crates/engines/clickhouse/knowledge/src/reads"
RECORDS = KNOWLEDGE / "recipes/measured_cost"
READER, DATABASE = "culprit_reader", "measured"
ACTIVITY, OPERATIONAL, NODE = READS = ("clickhouse.activity", "clickhouse.operational", "clickhouse.node-health")
# An incident asks these about one run: a log has it, or it's still running.
RECORDED, RUNNING = QUESTIONS = ("clickhouse.recorded-execution", "clickhouse.current-request-work")
# `rate` is the number of statements in a second. ClickHouse writes two rows about each into its log. `week` is how many rows the log has in the
# end since the start of the server. Whoever wants to know who stopped the queue of a distributed table has to look through all of them.
SIZES = {
    "small": dict(tables=100, parts=500, replicas=4, queue=20, distributed=1, sessions=20, rate=10, families=200, hours=2, memory_gb=4),
    "medium": dict(tables=1000, parts=10000, replicas=40, queue=1000, distributed=5, sessions=100, rate=100, families=2000, hours=6, memory_gb=4),
    "large": dict(tables=5000, parts=50000, replicas=200, queue=10000, distributed=20, sessions=400, rate=500, families=20000, hours=24, week=29_000_000,
                  memory_gb=8),
}
# A read looks back 15 minutes, and one of them compares these with the 15 before.
MINUTES_BEFORE = 31
# The copied logs go on for so long after now, so a read finds as much in them at the end as at the beginning.
MINUTES_AHEAD = 60
# The server's queue for its workers is only read once five whole minutes have passed since its start.
UP_SECONDS = 6 * 60 + 5
NAMED_AFTER_SECONDS = 20
# A poll has room for so many rows of each list.
ROOM = 128
# A partition has so many parts at most in one table, and then the server refuses each insert.
MOST_PARTS, REFUSED = 60, 12
# A request that runs this long opens an incident by itself.
LONG_REQUEST_SECONDS, CASE_POLLS = 310, 4
# The incidents whose questions send the most statements: one reads the parts of a table as well, and the other one two plans.
PARTS_CASE, PLANS_CASE, LONG_CASE = "too_many_parts", "slower_plan", "long_request"
INCIDENTS = {PARTS_CASE: "PartsLimit", PLANS_CASE: "DistributedQueryRegression", LONG_CASE: None}
TROUBLE = ("trouble", "trouble_beside", "week")
QUIET_TIMES = {"event_date": "toDate(at)", "event_time": "toDateTime(at)", "event_time_microseconds": "at"}
# What the server gives its own statements when it copies wide rows.
COPYING = dict(max_block_size=8192, max_threads=1, max_insert_threads=1, min_insert_block_size_bytes=64 << 20)
CONFIG = """<clickhouse><keeper_server><tcp_port>9181</tcp_port><server_id>1</server_id>
<log_storage_path>/var/lib/clickhouse/coordination/log</log_storage_path><snapshot_storage_path>/var/lib/clickhouse/coordination/snapshots</snapshot_storage_path>
<coordination_settings><force_sync>false</force_sync></coordination_settings>
<raft_configuration><server><id>1</id><hostname>localhost</hostname><port>9234</port></server></raft_configuration></keeper_server>
<zookeeper><node><host>localhost</host><port>9181</port></node></zookeeper></clickhouse>"""


def planted(size, stage):
    """What each read has to show in a stage, because this script put it there. A list that has no room for all of it says so."""
    trouble, minutes = int(stage in TROUBLE), 10
    some = lambda source, least, what="rows": Planted(source, least, what, even_if_cut=True)
    return {
        ACTIVITY: [some("system.processes", 0 if stage == "cold" else size["sessions"], "requests")],
        OPERATIONAL: [
            some("system.query_log.families", min(size["families"], ROOM), "families of statements"), some("system.query_log.exceptions", min(size["families"] // 50, ROOM), "failing families"),
            some("system.query_log.execution-pressure", 10, "statements that wrote to disk"), some("system.query_log.workers", 100, "statements for another node"),
            some("system.query_views_log", 5, "slow views"), some("system.asynchronous_insert_log", 100, "inserts"),
            some("system.parts", 100, "partitions"), some("system.parts.limits", 1, "table with too many parts"), some("system.part_log.minutes", 20),
            some("system.replicas", min(size["replicas"], ROOM), "replicas"), some("system.replication_queue", 1, "late task"),
            some("system.distribution_queue", trouble * size["distributed"], "stopped queues"), some("system.query_log.sending-stops", trouble * size["distributed"], "stopped queues"),
            Planted("system.disks", 1), some("system.metric_log", minutes, "minutes"), some("system.asynchronous_metric_log", minutes, "minutes")],
        NODE: [
            some("system.asynchronous_metric_log", minutes, "minutes"), Planted("system.metric_log.global-worker-queue", 1),
            some("system.query_log.node-statements", trouble * 5, "statements that ended"), some("system.processes.node-statements", trouble, "statement that runs")],
        RECORDED: [
            Planted("system.query_log.execution", 1, "run"), some("system.part_log", int(stage == PARTS_CASE), "part"),
            Planted("system.query_log.plan-comparison", int(stage == PLANS_CASE and size.get("plans", True)), "pair of plans")],
        RUNNING: [Planted("clickhouse-current-request-work", 1, "request", lambda records: len(records))],
    }


def words_of(statement):
    return set(re.findall(r"[A-Za-z_]{3,}", statement))


def words_of_files():
    """The words of each statement that is a file, by the name of the file."""
    return {path.stem: words_of(path.read_text()) for path in (KNOWLEDGE / "sql").glob("*.sql")}


def named(statement, known):
    """The server writes a statement down in its own form and with its values, so only the words are still the same."""
    words = words_of(statement)
    alike = {name: len(words & others) / max(len(words | others), 1) for name, others in known.items()}
    name = max(alike, key=alike.get, default=None)
    return name if alike.get(name, 0) > 0.5 else re.sub(r"\s+", " ", re.sub(r"/\*.*?\*/", " ", statement)).strip()[:80]


def from_statements(rows, known):
    """What the statements of one read cost together, and the dearest of them."""
    total = lambda field: sum(row[field] for row in rows)
    most = lambda field: max((row[field] for row in rows), default=0)
    dearest = sorted(rows, key=lambda row: -row["ms"])[:4]
    return {"statements": len(rows), "duration_ms": total("ms"), "slowest_ms": most("ms"), "cpu_ms": round(total("cpu_us") / 1000), "rows_read": total("rows_read"),
            "kb_read": total("bytes_read") >> 10, "disk_kb": total("disk_bytes") >> 10, "memory_kb": most("memory") >> 10, "answer_kb": total("answer_bytes") >> 10,
            # One that has more to go over than it may is refused, and then the read asks for a shorter time.
            "refused": sum(row["code"] != 0 for row in rows), "write_locks": total("write_locks"),
            "dearest": [[named(row["query"], known), row["ms"], row["rows_read"], row["memory"] >> 10, row["code"]] for row in dearest]}


def statements_of(sql):
    """The interface takes one statement at a time, and no comment on its own."""
    lines = [line for line in sql.splitlines() if not line.lstrip().startswith("--")]
    return [statement.strip() for statement in "\n".join(lines).split(";") if statement.strip()]


def told(name, read, runs):
    """One line for people about a read in one stage, and its dearest statements."""
    most = lambda field: max(run["used"].get(field) or 0 for run in runs)
    without = sorted({reason for reason in map(read_cost.why_not, runs) if reason})
    rows = "/".join(map(str, sorted({run.get("rows", 0) for run in runs})))
    shorter = sorted({source["source"] for run in runs for source in run.get("sources") or [] if source.get("unread_log")})
    slowest = max((one for run in runs for one in run["used"].get("dearest", ())), key=lambda one: one[1], default=None)
    return (f"  {name}: {read}: {most('cpu_ms')} ms of processor, {most('duration_ms')} ms in {most('statements')} statements, {most('rows_read')} rows, "
            f"{most('memory_kb') >> 10} MB at most, {rows} records" + (f", the slowest {slowest[0]} with {slowest[1]} ms and {slowest[2]} rows" if slowest else "")
            + (f", {most('refused')} refused" if most("refused") else "") + (f", a shorter time of {', '.join(shorter)}" if shorter else "")
            + (f", NO ANSWER: {'; '.join(without)}" if without else "") + (f", not all of {', '.join(lost)}" if (lost := read_cost.incomplete(runs)) else ""))


def worst(stages):
    """The server's log says everything in each stage, so all of them count. Nobody looked for locks while a read ran: the log counts them."""
    cost = read_cost.worst(stages, cold=(), details=())
    return cost and {field: value for field, value in cost.items() if field != "strong_locks"}


class Server(read_cost.Container):
    def __init__(self, image, size):
        super().__init__(memory_gb=size["memory_gb"])
        self.image, self.size = image, size
        self.reader_password = f"Cost!{secrets.token_hex(16)}Aa9"
        self.secrets.append(self.reader_password)
        # Whether the server forgets before each read what it has in its memory.
        self.forgets, self.since, self.known = False, None, words_of_files()

    def start(self):
        write = 'printf %s "$MEASURED_CONFIG" > /etc/clickhouse-server/config.d/measured.xml && exec /entrypoint.sh'
        self.run(self.image, "-c", write, port=8123, environment={"MEASURED_CONFIG": CONFIG, "CLICKHOUSE_PASSWORD": self.password, "CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT": "1"},
                 options=("--entrypoint", "sh", "--ulimit", "nofile=262144:262144"))

    def wait_until_ready(self):
        self.port = self.published(8123)

        def answers():
            try:
                return self.reply("SELECT 1", database="default")[0]
            except (OSError, HTTPException):
                return False

        self.wait_for(answers, "ClickHouse")

    def send(self, connection, statement, user="default", **settings):
        words = urlencode({"database": DATABASE, "wait_end_of_query": 1, "output_format_json_quote_64bit_integers": 0} | settings)
        connection.request("POST", f"/?{words}", statement.encode(), {"X-ClickHouse-User": user, "X-ClickHouse-Key": self.password})

    def reply(self, statement, **settings):
        """What the server says, and whether that is an answer."""
        with closing(HTTPConnection("127.0.0.1", self.port, timeout=600)) as connection:
            self.send(connection, statement, **settings)
            reply = connection.getresponse()
            return reply.status == 200, reply.read().decode(errors="replace").strip()

    def ask(self, statement, **settings):
        answered, text = self.reply(statement, **settings)
        if not answered:
            raise RuntimeError(f"ClickHouse refused {self.redacted(statement)[:200]}: {self.redacted(text)[-1500:]}")
        return text

    def rows(self, statement, **settings):
        return [json.loads(line) for line in self.ask(f"{statement} FORMAT JSONEachRow", **settings).splitlines()]

    def number(self, statement):
        return int(self.ask(statement))

    def many(self, statements, sessions=read_cost.PROCESSORS, **settings):
        with ThreadPoolExecutor(sessions) as beside:
            for _ in beside.map(lambda statement: self.ask(statement, **settings), statements):
                pass

    def write_log(self, log="query_log"):
        """The server answers first, then writes about the statement, and only then takes it off its list."""
        self.ask(f"SYSTEM FLUSH LOGS {log}")

    def prepare(self):
        """The login of the reads gets what the guide gives it. Another one would show what nobody has."""
        guide = read_cost.guide_sql("clickhouse")[0]
        if "ON analytics.*" not in guide:
            raise RuntimeError("the guide of ClickHouse names another database now")
        self.ask(f"CREATE DATABASE {DATABASE}", database="default")
        for name, password in ((READER, self.reader_password), ("idle", self.password), ("worker", self.password)):
            self.ask(f"CREATE USER {name} IDENTIFIED BY '{password}'")
        for right in statements_of(guide.replace("ON analytics.*", f"ON {DATABASE}.*")):
            self.ask(right)
        self.ask(f"GRANT SELECT, INSERT ON {DATABASE}.* TO idle, worker")

    def grow(self):
        """Tables with many parts, a replica that is late, a table that takes no more parts, and distributed tables."""
        size, parts = self.size, self.size["parts"] // self.size["tables"]
        self.many([f"CREATE TABLE t_{i} (id UInt64, day UInt16, customer UInt32, note String) ENGINE=MergeTree PARTITION BY day ORDER BY id" for i in range(1, size["tables"] + 1)])
        self.many([f"INSERT INTO t_{i} SELECT number, number % {parts}, number % 100, 'none' FROM numbers({20 * parts})" for i in range(1, size["tables"] + 1)],
                  max_partitions_per_insert_block=0)
        self.many([f"CREATE TABLE r_{i} (id UInt64) ENGINE=ReplicatedMergeTree('/measured/r_{i}', 'one') ORDER BY id" for i in range(1, size["replicas"] - 1)])
        for name in ("early", "late"):
            self.ask(f"CREATE TABLE {name} (id UInt64, part UInt32) ENGINE=ReplicatedMergeTree('/measured/orders', '{name}') PARTITION BY part ORDER BY id")
        self.ask("SYSTEM STOP FETCHES late")
        self.ask(f"INSERT INTO early SELECT number, number FROM numbers({size['queue']})", max_partitions_per_insert_block=0)
        self.wait_for(lambda: self.number("SELECT queue_size FROM system.replicas WHERE table = 'late'") >= size["queue"], "the queue of a late replica")
        # It would look through its queue again and again, and that is no work of a read.
        self.ask("SYSTEM STOP REPLICATION QUEUES late")
        self.ask(f"CREATE TABLE crowded (id UInt64) ENGINE=MergeTree ORDER BY id SETTINGS parts_to_delay_insert = 0, parts_to_throw_insert = {MOST_PARTS}")
        self.ask("SYSTEM STOP MERGES crowded")
        for number in range(MOST_PARTS):
            self.ask(f"INSERT INTO crowded VALUES ({number})", async_insert=0)
        self.ask("CREATE TABLE received (id UInt64) ENGINE=MergeTree ORDER BY id")
        for i in range(1, size["distributed"] + 1):
            self.ask(f"CREATE TABLE sent_{i} AS received ENGINE=Distributed('default', '{DATABASE}', 'received')")
        self.ask("CREATE TABLE seen (id UInt64) ENGINE=MergeTree ORDER BY id")
        self.ask("CREATE MATERIALIZED VIEW seen_by TO seen AS SELECT id FROM received")

    def real_rows(self):
        """One real row of each log, for its copies."""
        self.ask("INSERT INTO received SELECT number FROM numbers(1000)", query_id="real-insert")
        self.ask("SELECT customer, count(), max(id) FROM t_1 GROUP BY customer ORDER BY customer", query_id="real-select")
        self.ask("INSERT INTO received VALUES (1)", async_insert=1, wait_for_async_insert=1)
        self.ask("SYSTEM FLUSH LOGS")

    def fill_logs(self):
        """What the logs say about a server that has been busy for a while. Each copy has a time of its own."""
        size, now = self.size, time.time()
        self.real_rows()
        began, ends = now - 60 * MINUTES_BEFORE, now + 60 * MINUTES_AHEAD
        self.filled_until = ends
        started = now - self.number("SELECT uptime()") - 2
        family = f"number % {size['families']}"
        fails, long, own_id = f"{family} % 50 = 7", "number % 100 = 1", "lower(concat(hex(cityHash64(number)), hex(sipHash64(number))))"
        begins = "at - toIntervalMillisecond(query_duration_ms)"
        statement = {
            "query_duration_ms": f"if({long}, 1500, number % 250)", "query_start_time_microseconds": begins, "query_start_time": f"toDateTime({begins})",
            "initial_query_start_time_microseconds": begins, "initial_query_start_time": f"toDateTime({begins})", "query_id": own_id, "initial_query_id": own_id,
            "query": "concat('SELECT count() FROM events WHERE id = ', toString(number), repeat(' AND category IN (SELECT id FROM others)', 6))",
            "normalized_query_hash": f"cityHash64({family})", "is_initial_query": "number % 20 != 3", "read_rows": "number % 4000", "read_bytes": "number % 40000",
            "memory_usage": "(number % 512) * 1024", "user": "concat('app_', toString(number % 5))", "initial_user": "concat('app_', toString(number % 5))",
            "tables": f"[if(number % 10 = 0, '{DATABASE}.sent_1', concat('{DATABASE}.t_', toString(1 + number % {size['tables']})))]",
        }
        ended = statement | {
            "type": f"if({fails}, 'ExceptionWhileProcessing', 'QueryFinish')", "exception_code": f"if({fails}, 241, 0)",
            "ProfileEvents": "mapUpdate(ProfileEvents, CAST(map('RealTimeMicroseconds', toUInt64(number % 90000), 'InsertedCompactParts', toUInt64(number % 3), "
                             f"'ExternalSortCompressedBytes', toUInt64(if({long}, 70000000, 0))), 'Map(LowCardinality(String), UInt64)'))"}
        real = lambda log, which: f"SELECT * FROM system.{log} WHERE {which} LIMIT 1"
        logs = [
            ("query_log", real("query_log", "query_id = 'real-select' AND type = 'QueryFinish'"), ended, size["rate"], began, ends),
            ("query_log", real("query_log", "query_id = 'real-select' AND type = 'QueryStart'"), statement | {"type": "'QueryStart'"}, size["rate"], began, ends),
            ("query_views_log", real("query_views_log", "initial_query_id = 'real-insert'"),
             {"initial_query_id": own_id, "view_duration_ms": f"if({long}, 1500, number % 100)"}, size["rate"] / 10, began, ends),
            ("asynchronous_insert_log", real("asynchronous_insert_log", f"database = '{DATABASE}'"), {"query_id": own_id}, size["rate"] / 10, began, ends),
            ("part_log", real("part_log", f"database = '{DATABASE}' AND table = 't_1' AND event_type = 'NewPart'"),
             {"event_type": "if(number % 5 = 0, 'MergeParts', 'NewPart')", "table": f"concat('t_', toString(1 + number % {min(100, size['tables'])}))", "rows": "number % 1000",
              "merged_from": "if(number % 5 = 0, ['a', 'b', 'c'], [])", "query_id": own_id}, size["rate"] / 10, began, ends),
            # Of its own state the server writes something each second, so the copies are only from before its start.
            ("metric_log", "SELECT * FROM system.metric_log ORDER BY event_time DESC LIMIT 1", {}, 1, started - 3600 * size["hours"], started),
            ("asynchronous_metric_log", "SELECT * FROM system.asynchronous_metric_log WHERE event_time = (SELECT max(event_time) FROM system.asynchronous_metric_log)", {}, 1,
             started - 3600 * size["hours"], started)]
        for log, *copies in logs:
            begun = time.monotonic()
            self.copy(log, *copies)
            print(f"  {log}: {self.number(f'SELECT count() FROM system.{log}')} rows after {time.monotonic() - begun:.0f} s", flush=True)
        self.wait_for_merges()

    def copy(self, log, one, changes, rate, since, until):
        """Copy one row of a log, or a few that belong together, `rate` times for each second between the two times."""
        columns = set(self.ask(f"SELECT name FROM system.columns WHERE database = 'system' AND table = '{log}'").split())
        changed = {name: value for name, value in (QUIET_TIMES | changes).items() if name in columns}
        if lost := set(changes) - columns:
            raise RuntimeError(f"system.{log} has no {', '.join(sorted(lost))}")
        count, step, apart = int(rate * (until - since)), 3600 if rate <= 1 else 100_000, round(1e6 / rate)
        self.many([f"INSERT INTO system.{log} SELECT * EXCEPT(number, at) REPLACE({', '.join(f'{value} AS {name}' for name, value in changed.items())}) FROM ({one}) AS one CROSS JOIN "
                   f"(SELECT number, fromUnixTimestamp64Micro(toInt64({int(since * 1e6)} + number * {apart})) AS at FROM numbers({first}, {min(step, count - first)})) AS many"
                   for first in range(0, count, step)], **COPYING)

    def wait_for_merges(self):
        """The copies come in many parts, and the server puts them together. That is no work of a read."""
        large = "SELECT count() FROM system.merges WHERE total_size_bytes_compressed > 10000000"
        self.wait_for(lambda: self.number(large) == 0 and (time.sleep(5) or self.number(large) == 0), "the end of large merges")

    def wait_until_up(self, seconds):
        time.sleep(max(0, seconds - self.number("SELECT uptime()")))

    def settle(self):
        """Wait until no statement of the reader runs. Before that no number is complete."""
        until = time.monotonic() + 15
        while left := self.rows(f"SELECT query_id, elapsed, left(query, 170) AS query FROM system.processes WHERE user = '{READER}'"):
            if time.monotonic() > until:
                raise RuntimeError(f"statements of the reader still run: {left}")
            time.sleep(0.05)

    def forget(self):
        """The machine's cache of the files stays."""
        for cache in ("MARK", "PRIMARY INDEX", "UNCOMPRESSED", "INDEX MARK", "INDEX UNCOMPRESSED", "QUERY CONDITION"):
            self.ask(f"SYSTEM DROP {cache} CACHE")

    def start_counting(self):
        self.settle()
        if time.time() > self.filled_until - 60:
            raise RuntimeError("the copied logs end here, so a read would find less in them than before")
        if self.forgets:
            self.forget()
        self.since = self.ask("SELECT toString(now64(6))")

    def statements(self):
        self.settle()
        self.write_log()
        events = {"cpu_us": "ProfileEvents['UserTimeMicroseconds'] + ProfileEvents['SystemTimeMicroseconds']", "disk_bytes": "ProfileEvents['OSReadBytes']",
                  "write_locks": "ProfileEvents['RWLockAcquiredWriteLocks']"}
        return self.rows("SELECT query, query_duration_ms AS ms, read_rows AS rows_read, read_bytes AS bytes_read, memory_usage AS memory, result_bytes AS answer_bytes, "
                         f"exception_code AS code, {', '.join(f'{value} AS {name}' for name, value in events.items())} FROM system.query_log WHERE type != 'QueryStart' "
                         f"AND user = '{READER}' AND event_date >= toDate('{self.since}') AND event_time_microseconds >= '{self.since}' ORDER BY event_time_microseconds")

    def counted(self):
        """What the server's log says about the statements since then."""
        return from_statements(self.statements(), self.known)

    def nobody_costs_nothing(self):
        """Count once while no read is sent. Whatever is counted then is the script's own work."""
        self.start_counting()
        time.sleep(1)
        if rows := self.statements():
            raise RuntimeError(f"the script counts its own work as a read: {len(rows)} statements")

    def work(self):
        """How many of the steady statements beside the reads have ended, and how long they took."""
        self.write_log()
        row = self.rows("SELECT count() AS calls, sum(query_duration_ms) AS took FROM system.query_log WHERE type = 'QueryFinish' AND user = 'worker' AND event_time < now()")[0]
        return [row["calls"], row["took"]]


class Sessions:
    """Requests of others that run until this ends. Nobody here waits for their answers."""

    def __init__(self, server, user, statement, clients):
        self.server, self.user, self.statement, self.clients, self.connections = server, user, statement, clients, []

    def running(self):
        return self.server.number(f"SELECT count() FROM system.processes WHERE user = '{self.user}' AND startsWith(query, '{self.statement[:40]}')")

    def __enter__(self):
        try:
            for _ in range(self.clients):
                self.connections.append(HTTPConnection("127.0.0.1", self.server.port, timeout=30))
                self.server.send(self.connections[-1], self.statement, user=self.user)
            self.server.wait_for(lambda: self.running() >= self.clients, f"{self.clients} requests of {self.user}")
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        self.server.ask(f"KILL QUERY WHERE user = '{self.user}' AND startsWith(query, '{self.statement[:40]}') SYNC")
        for connection in self.connections:
            connection.close()


def computes(server, clients):
    """Each keeps one processor busy, and would take weeks to end by itself."""
    return Sessions(server, "worker", "SELECT sum(cityHash64(number)) FROM numbers(10000000000000000) SETTINGS max_threads = 1", clients)


class SteadyWork:
    """Applications that send short statements all the time."""

    def __init__(self, server, clients=4):
        self.server, self.ended, self.failed = server, threading.Event(), []
        self.clients = [threading.Thread(target=self.go_on, args=(number,), daemon=True) for number in range(clients)]

    def go_on(self, number):
        while not self.ended.wait(0.02):
            try:
                self.server.ask(f"INSERT INTO received VALUES ({number})" if number % 4 == 0 else f"SELECT count(), max(id) FROM t_{7 + number} WHERE customer = {number}", user="worker",
                                async_insert=0)
            except (OSError, HTTPException, RuntimeError) as error:
                self.failed.append(str(error))
                return

    def __enter__(self):
        for client in self.clients:
            client.start()
        return self

    def __exit__(self, *_):
        self.ended.set()
        for client in self.clients:
            client.join()
        if self.failed:
            raise RuntimeError(f"the steady work beside the reads has failed: {self.failed[0]}")


class Trouble:
    """The workers of the node are late for minutes, and somebody has stopped the queues of the distributed tables."""

    def __init__(self, server):
        self.server = server

    def __enter__(self):
        server = self.server
        # Real pressure isn't the same in each minute, and each minute has to be over the limit. The other values of the row are real.
        server.copy("metric_log", "SELECT * FROM system.metric_log ORDER BY event_time DESC LIMIT 1",
                    {"ProfileEvent_GlobalThreadPoolJobWaitTimeMicroseconds": "90000000", "ProfileEvent_GlobalThreadPoolJobs": "1000"},
                    1 / 60, 60 * (time.time() // 60) - 9 * 60 + 30.5, server.filled_until)
        for i in range(1, server.size["distributed"] + 1):
            server.ask(f"SYSTEM STOP DISTRIBUTED SENDS sent_{i}")
            server.ask(f"INSERT INTO sent_{i} VALUES (1)", prefer_localhost_replica=0, distributed_foreground_insert=0, async_insert=0)
        server.write_log()
        return self

    def __exit__(self, *_):
        pass


def fill_a_week(server):
    """The question who stopped a queue goes over the log since the start of the server, and a week of it at most. Culprit lets it read 30 million
    rows. All of these are older than what the other reads look at."""
    # One after the other and without merges. Beside merges of such wide rows, the server needed more memory than it has.
    server.ask("SYSTEM STOP MERGES system.query_log")
    server.forget()
    up, step = server.number("SELECT uptime()"), 500_000
    since, until = time.time() - up + 15, time.time() - 60 * MINUTES_BEFORE
    rows = server.size["week"] - 2 * server.size["rate"] * up
    server.many([f"INSERT INTO system.query_log (event_date, event_time, event_time_microseconds, type, query_kind, query, databases, query_id) "
                 f"SELECT toDate(at), toDateTime(at), at, if(number % 2 = 0, 'QueryStart', 'QueryFinish'), if(number % 100000 = 1, 'System', 'Select'), "
                 f"if(number % 100000 = 1, 'SYSTEM FLUSH LOGS', repeat('SELECT 1 ', 20)), ['{DATABASE}'], hex(cityHash64(number)) FROM (SELECT number, "
                 f"fromUnixTimestamp64Micro(toInt64({int(since * 1e6)} + intDiv(number * {int((until - since) * 1000)}, {rows // 1000}))) AS at FROM numbers({first}, {min(step, rows - first)}))"
                 for first in range(0, rows, step)], sessions=1, **COPYING | dict(max_block_size=65536))


def too_many_parts(server):
    """The server refuses the last of these, because the table has as many parts as it may have. The question reads who made parts in the minutes before."""
    may_have = lambda most: server.ask(f"ALTER TABLE crowded MODIFY SETTING parts_to_throw_insert = {most}")
    may_have(MOST_PARTS + REFUSED)
    for number in range(REFUSED):
        server.ask(f"INSERT INTO crowded VALUES ({number})", async_insert=0)
    may_have(MOST_PARTS)
    for number in range(REFUSED):
        answered, said = server.reply(f"INSERT INTO crowded VALUES ({number})", async_insert=0)
        if answered or "TOO_MANY_PARTS" not in said:
            raise RuntimeError(f"the server took a part too many: {said[:300]}")
    server.write_log()
    server.write_log("part_log")


def a_slower_plan(server):
    """Runs of one statement that were quick a quarter of an hour ago and take longer now. The server logs the plan of each."""
    has_plans = server.number("SELECT count() FROM system.columns WHERE database = 'system' AND table = 'query_log' AND name = 'query_plan' AND type = 'JSON'")
    run = lambda name, seconds, ordered: server.ask(f"SELECT (SELECT sum(sleepEachRow({seconds})) FROM (SELECT id FROM crowded LIMIT 2)), id, count() FROM sent_1 GROUP BY id LIMIT 4", query_id=name, optimize_aggregation_in_order=ordered,
                                                    **({"log_query_plans": 1} if has_plans else {}))
    for number in range(6):
        run(f"quick-{number}", 0.01, 1)
    server.write_log()
    shifted = ", ".join(f"{name} - toIntervalMinute(17) AS {name}" for name in ("event_time", "event_time_microseconds", "query_start_time", "query_start_time_microseconds",
                                                                                "initial_query_start_time", "initial_query_start_time_microseconds"))
    server.ask(f"INSERT INTO system.query_log SELECT * REPLACE(concat('earlier-', query_id) AS query_id, toDate(event_time - toIntervalMinute(17)) AS event_date, {shifted}) "
               "FROM (SELECT * FROM system.query_log WHERE startsWith(query_id, 'quick-'))")
    server.ask("ALTER TABLE system.query_log DELETE WHERE startsWith(query_id, 'quick-')", mutations_sync=1)
    # An incident opens once they need a tenth of an hour more in an hour, and that is 90 seconds here.
    with ThreadPoolExecutor(15) as beside:
        for _ in beside.map(lambda number: run(f"slow-{number}", 1.2, 0), range(60)):
            pass
    server.write_log()
    return bool(has_plans)


def measure(server, harness, reads, rounds, keep):
    """All stages of one size."""
    found, scheduled, questions = {}, [read for read in reads if read in READS], [read for read in reads if read in QUESTIONS]

    def stage(name, some, times, polls=0, **more):
        now = time.time()
        window = [time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at)) for at in (now - 3600, now)]
        connection = {"engine": "clickhouse", "port": server.port, "database": DATABASE, "user": READER, "options": {"sslmode": "disable"},
                      "case_polls": polls, "incident": INCIDENTS.get(name)}
        for read, runs in read_cost.send(server, harness, connection, some, times, window, planted(server.size | more, name)).items():
            for run in runs:
                # Whatever failed has said why. Only a run that seems to be good may not go without numbers.
                if read_cost.why_not(run) is None and not run["used"].get("statements"):
                    run["faults"] = ["the server's log has no statement of a read, so nothing says what it cost"]
            found.setdefault(read, {})[name] = runs
            print(told(name, read, runs), flush=True)
        keep(found)

    work, busy = None, None
    server.wait_until_up(UP_SECONDS)
    if scheduled:
        server.forgets = True
        stage("cold", scheduled, 1)
        server.forgets = False
        in_trouble = [read for read in scheduled if read != ACTIVITY]
        with Sessions(server, "idle", "SELECT sleepEachRow(1) FROM numbers(1000000) SETTINGS max_block_size = 1, max_threads = 1", server.size["sessions"]):
            # A poll only has the requests that the next one can find again, and those have run for a while.
            time.sleep(NAMED_AFTER_SECONDS)
            stage("quiet", scheduled, rounds)
            with computes(server, 2), SteadyWork(server):
                before, used, started = server.work(), server.processor_seconds(), time.monotonic()
                time.sleep(20)
                busy = round(100 * (server.processor_seconds() - used) / (time.monotonic() - started) / read_cost.PROCESSORS)
                between = server.work()
                stage("beside", scheduled, rounds)
                per_call = lambda first, last: round((last[1] - first[1]) / max(last[0] - first[0], 1), 2)
                work = {"alone": per_call(before, between), "beside_the_reads": per_call(between, server.work())}
            if in_trouble:
                with Trouble(server):
                    stage("trouble", in_trouble, rounds)
                    with computes(server, 2), SteadyWork(server):
                        stage("trouble_beside", in_trouble, rounds)
                    if server.size.get("week") and OPERATIONAL in in_trouble:
                        server.wait_until_up(60 * (MINUTES_BEFORE + 5))
                        fill_a_week(server)
                        stage("week", [OPERATIONAL], rounds)
    if questions:
        with ExitStack() as beside:
            if RUNNING in questions:
                began = time.monotonic()
                beside.enter_context(computes(server, 1))
            if RECORDED in questions:
                too_many_parts(server)
                stage(PARTS_CASE, [RECORDED], rounds, CASE_POLLS)
                stage(PLANS_CASE, [RECORDED], rounds, CASE_POLLS, plans=a_slower_plan(server))
            if RUNNING in questions:
                time.sleep(max(0, began + LONG_REQUEST_SECONDS - time.monotonic()))
                stage(LONG_CASE, [RUNNING], rounds, CASE_POLLS)
    return {"cpu_percent_beside": busy, "steady_statement_ms": work, "reads": found}


def asked_at(name, reads):
    """An incident asks its question about one run, so the smallest size says what that costs."""
    return [read for read in reads if name == "small" or read in READS]


def grown(server, name):
    started = time.monotonic()
    server.prepare()
    server.grow()
    print(f"{name}: has its tables after {time.monotonic() - started:.0f} s", flush=True)
    server.fill_logs()
    print(f"{name}: grown in {time.monotonic() - started:.0f} s", flush=True)
    server.nobody_costs_nothing()


def rehearse(image, name):
    """All stages without a read."""
    with Server(image, SIZES[name]) as server:
        grown(server, name)
        measure(server, None, asked_at(name, [*READS, *QUESTIONS]), 1, lambda *_: None)


def without_answer(result):
    """Each read that has no usable numbers at a size where it was asked."""
    return [lost for name, measured in result["sizes"].items() for lost in read_cost.without_answer(measured["asked"], {"sizes": {name: measured}}, worst=worst)]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("output", type=Path)
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--sizes", type=lambda text: text.split(","), default=list(SIZES))
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--reads", type=lambda text: text.split(","), default=[*READS, *QUESTIONS], help="only these. Without it, all")
    parser.add_argument("--record", action="store_true", help="write the worst numbers to the file of this release")
    parser.add_argument("--record-only", action="store_true", help="do that with an OUTPUT.json that is there already")
    parser.add_argument("--harness", help="the built test program of culprit-workspace")
    chosen = parser.parse_args()
    if unknown := set(chosen.sizes) - set(SIZES):
        parser.error(f"no such size: {', '.join(sorted(unknown))}")
    if chosen.record_only:
        result = json.loads(chosen.output.read_text())
    else:
        read_cost.expect_something(chosen.reads, planted(SIZES["small"], "quiet"))
        harness = read_cost.rehearsed(chosen.harness, lambda: rehearse(chosen.image, "small"))
        result = {"image": chosen.image, "measured_on": time.strftime("%Y-%m-%d"), "emulated_cpu": False, "budget": read_cost.BUDGET, "sizes": {}}
        for name in chosen.sizes:
            size, some, started = SIZES[name], asked_at(name, chosen.reads), time.monotonic()
            with Server(chosen.image, size) as server:
                version = server.ask("SELECT version()", database="default")
                result |= {"server": version, "release": ".".join(version.split(".")[:2])}
                result.setdefault("statements", read_cost.fingerprints(PACKAGE, result["release"], chosen.reads))
                grown(server, name)

                def keep(found, more=None):
                    result["sizes"][name] = {"size": size, "asked": some, "reads": found, **(more or {})}
                    chosen.output.write_text(json.dumps(result, indent=1) + "\n")

                measured = measure(server, harness, some, chosen.rounds, keep)
                keep(measured.pop("reads"), measured)
            print(f"{name}: measured after {time.monotonic() - started:.0f} s", flush=True)
    if chosen.record or chosen.record_only:
        read_cost.record(result, RECORDS / f"{result['release']}.json", worst=worst)
    # Every read has had its turn by now, and the numbers of the others are written.
    if lost := without_answer(result):
        sys.exit("no numbers for:\n" + "\n".join(lost))


if __name__ == "__main__":
    sys.exit(main())
