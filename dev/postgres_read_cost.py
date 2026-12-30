#!/usr/bin/env python3
"""Measure what each read of PostgreSQL costs the server, at several sizes, on a disposable server of its own.

usage: python3 -B dev/postgres_read_cost.py OUTPUT.json [--image postgres:18.6 | --timescale] [--sizes small,medium,large,sequences]
       [--rounds 5] [--reads ID,...] [--memory-gb N] [--record]
       python3 -B dev/postgres_read_cost.py OUTPUT.json --record-only

The numbers are the server's own. `log_statement_stats` says how much processor each message used on every release, and also what the
whole session used from its start. `pg_stat_statements` counts pages, temporary files and the log. One stage has `auto_explain`, which
says how much memory a sort took and whether a statement ran in parallel. `--record` writes the worst numbers to the file of this
release, and `--record-only` does that later from an OUTPUT.json, on a machine without Docker.
"""

import argparse
import csv
import io
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

import read_cost

IMAGE = "postgres:18.6"
PACKAGE = "culprit-postgres-knowledge"
RECORDS = read_cost.ROOT / "crates/engines/postgres/knowledge/src/reads/recipes/measured_cost"
READER, DATABASE = "culprit_reader", "measured"
LOG = "/tmp/measured-log"
# A plan can be longer than the longest field that Python expects.
csv.field_size_limit(1 << 30)
# The reads that a schedule or an incident can send without the name of a session, a table or a statement. Those of TimescaleDB need
# its own image.
READS = ("postgres.activity", "postgres.statement-counters", "postgres.settings", "postgres.tables", "postgres.indexes", "postgres.operational",
         "postgres.instance-operational", "postgres.replication", "postgres.sequences", "postgres.cleanup")
TIMESCALE = "postgres.timescale-jobs"


def timescale_image():
    """The image that the tests of the providers use too. They name it."""
    return re.search(r'"(timescale/timescaledb@sha256:[0-9a-f]{64})"', (read_cost.ROOT / "dev/smoke-providers.py").read_text())[1]


# `connections` decides how many locks the server has room for: 64 for each. The last size has many sequences and room for few locks, as a
# server with its default settings.
SIZES = {
    "small": dict(tables=100, shapes=3, databases=5, slots=2, senders=1, prepared=2, subscriptions=2, sessions=20, waiting=4, connections=100,
                  jobs=5, runs=100, aggregates=2, memory_gb=4),
    "medium": dict(tables=2000, shapes=3, databases=25, slots=10, senders=3, prepared=10, subscriptions=10, sessions=200, waiting=40,
                   connections=400, jobs=50, runs=10000, aggregates=10, memory_gb=4),
    "large": dict(tables=10000, shapes=2, databases=100, slots=50, senders=10, prepared=50, subscriptions=50, sessions=1000, waiting=200,
                  connections=1400, jobs=500, runs=100000, aggregates=50, memory_gb=8),
    "sequences": dict(tables=20000, shapes=0, databases=1, slots=0, senders=0, prepared=0, subscriptions=0, sessions=20, waiting=4,
                      connections=100, jobs=1, runs=10, aggregates=0, memory_gb=4),
}
STATEMENTS_KEPT = 20000
# pgbench refuses to open more sessions than files.
OPEN_FILES = ("--ulimit", "nofile=65536:65536")
MESSAGE = re.compile(r"^(PARSE MESSAGE|BIND MESSAGE|EXECUTE MESSAGE|QUERY) STATISTICS$")
USED = re.compile(r"([\d.]+) s user, ([\d.]+) s system, ([\d.]+) s elapsed\s+!\s+\[([\d.]+) s user, ([\d.]+) s system total\](?:\s+!\s+(\d+) kB max resident)?")


def log_rows(text):
    """What the server wrote about the reader: the session, the message and its details. The first columns are the same on each release."""
    return [{"session": row[5], "message": row[13], "detail": row[14]} for row in csv.reader(io.StringIO(text)) if len(row) > 14 and row[1] == READER]


def nodes(plan):
    """A plan's own node and all below it."""
    yield plan
    for below in plan.get("Plans", ()):
        yield from nodes(below)


def from_log(rows):
    """The processor, the time and the memory of one read, and what its plans say if the server wrote them down."""
    whole, slowest, duration, memory, plans, messages = {}, 0.0, 0.0, 0, [], 0
    for row in rows:
        if MESSAGE.match(row["message"]) and (used := USED.search(row["detail"])):
            messages += 1
            elapsed = float(used[3])
            duration, slowest = duration + elapsed, max(slowest, elapsed)
            # The last message of a session has the total from its start, so also what the connection itself cost.
            whole[row["session"]] = max(whole.get(row["session"], 0.0), float(used[4]) + float(used[5]))
            memory = max(memory, int(used[6] or 0))
        elif found := re.match(r"duration: [\d.]+ ms  plan:\n(.*)", row["message"], re.S):
            plans += nodes(json.loads(found[1])["Plan"])
    numbers = {"messages": messages, "cpu_ms": round(sum(whole.values()) * 1000), "duration_ms": round(duration * 1000),
               "slowest_ms": round(slowest * 1000), "session_kb": memory}
    if plans:
        numbers |= {"workers": 1 + max(node.get("Workers Launched", 0) for node in plans),
                    # A sort says how much memory it took, a hash its peak. All of a plan may be in use at once.
                    "sort_kb": sum(node.get("Sort Space Used", 0) * (node.get("Sort Space Type") == "Memory")
                                   + node.get("Peak Memory Usage", 0) + node.get("Maximum Storage", 0) for node in plans)}
    return numbers


def from_statements(rows):
    """The pages, temporary files and log of one read."""
    total = lambda *fields: sum(row.get(field) or 0 for row in rows for field in fields)
    blocks = 8
    return {"statements": total("calls"), "logical_reads": total("shared_blks_hit", "shared_blks_read"), "physical_reads": total("shared_blks_read"),
            "pages_changed": total("shared_blks_dirtied"), "log_bytes": round(total("wal_bytes")),
            "temp_kb": blocks * total("temp_blks_written", "local_blks_written"), "planning_ms": round(total("total_plan_time")),
            "dearest": [[re.sub(r"\s+", " ", row["query"])[:120], row["calls"], round(row["total_exec_time"] + row["total_plan_time"], 1),
                         row["shared_blks_hit"] + row["shared_blks_read"], row["rows"]]
                        for row in sorted(rows, key=lambda row: -(row["total_exec_time"] + row["total_plan_time"]))[:5]]}


class Server(read_cost.Container):
    def __init__(self, image, size):
        super().__init__(memory_gb=size["memory_gb"])
        self.image, self.size = image, size
        self.reader_password = f"Cost!{secrets.token_hex(16)}Aa9"
        self.secrets.append(self.reader_password)
        self.watching, self.from_byte = None, 0

    def start(self):
        size, preload = self.size, "pg_stat_statements,auto_explain"
        if "timescale" in self.image:
            preload = f"timescaledb,{preload}"
        settings = {
            "shared_preload_libraries": preload, "pg_stat_statements.max": STATEMENTS_KEPT, "track_io_timing": "on", "shared_buffers": "1GB",
            "max_connections": size["connections"], "wal_level": "logical", "max_replication_slots": size["slots"] + 10, "max_wal_senders": 20,
            "max_prepared_transactions": size["prepared"], "logging_collector": "on", "log_destination": "csvlog", "log_directory": LOG, "log_filename": "measured.log",
            "log_rotation_age": 0, "log_rotation_size": 0, "log_connections": "on", "log_disconnections": "on", "auto_explain.log_min_duration": -1,
            "auto_explain.log_analyze": "on", "auto_explain.log_buffers": "on", "auto_explain.log_format": "json"}
        self.run(self.image, *(word for name, value in settings.items() for word in ("-c", f"{name}={value}")), port=5432,
                 environment={"POSTGRES_PASSWORD": self.password, "POSTGRES_DB": DATABASE}, options=("--shm-size", "2g", "--stop-timeout", "120", *OPEN_FILES))

    def wait_until_ready(self):
        # While the image prepares its data, the server only listens on its socket.
        ready = lambda: subprocess.run(["docker", "exec", self.name, "pg_isready", "-q", "-h", "127.0.0.1"], check=False).returncode == 0
        try:
            self.wait_for(ready, "PostgreSQL")
        except TimeoutError:
            said = subprocess.run(["docker", "logs", "--tail", "40", self.name], check=False, capture_output=True, text=True)
            print(self.redacted(said.stdout + said.stderr), flush=True)
            raise
        self.port = self.published(5432)

    def inside(self, *command, **options):
        return subprocess.run(["docker", "exec", "-i", "-u", "postgres", self.name, *command], capture_output=True, text=True, **options)

    def sql(self, text, *, database=DATABASE, user="postgres"):
        # Inside its container the server trusts its socket.
        done = self.inside("psql", "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-U", user, "-d", database, input=text)
        if done.returncode:
            raise RuntimeError(f"SQL failed: {self.redacted(done.stderr)[-2000:]}")
        return done.stdout.strip()

    def prepare(self):
        """The login has the rights that the documentation asks for, and those on the sequences of the measured database."""
        self.sql(f"""CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
CREATE ROLE {READER} LOGIN PASSWORD '{self.reader_password}' IN ROLE pg_monitor;
ALTER ROLE {READER} SET log_statement_stats = on;
ALTER ROLE {READER} SET pg_stat_statements.track_planning = on;
CREATE SCHEMA app; GRANT USAGE ON SCHEMA app TO {READER}; ALTER DEFAULT PRIVILEGES IN SCHEMA app GRANT SELECT ON SEQUENCES TO {READER};
CREATE TABLE app.hot(id int PRIMARY KEY, changes int NOT NULL); INSERT INTO app.hot SELECT i, 0 FROM generate_series(1, 64) i;""")

    def grow(self):
        """Bring the server to its size. Many tables come in several transactions, so their locks fit."""
        size = self.size
        self.sql(f"""DO $$ BEGIN FOR i IN 1..{size['tables']} LOOP
 EXECUTE format('CREATE TABLE app.t_%s (id serial PRIMARY KEY, customer int NOT NULL, state smallint, note text DEFAULT ''none'', CHECK (customer > 0))', i);
 EXECUTE format('CREATE INDEX ON app.t_%s (customer, state)', i);
 EXECUTE format('INSERT INTO app.t_%s (customer, state) SELECT n, n %% 4 FROM generate_series(1, 20) n', i);
 IF i % 100 = 0 THEN COMMIT; END IF; END LOOP; END $$;""")
        # A name in a statement is no part of what makes it a new one, but its table and its columns are.
        shapes = ("SELECT customer FROM app.t_%s WHERE id = 1", "SELECT state, note FROM app.t_%s WHERE customer = 7", "SELECT count(*) FROM app.t_%s")
        for shape in shapes[:size["shapes"]]:
            self.sql(f"""SET pg_stat_statements.track = 'all'; DO $$ BEGIN FOR i IN 1..{size['tables']} LOOP
 EXECUTE format('{shape} /* {'x' * 700} */', i); IF i % 100 = 0 THEN COMMIT; END IF; END LOOP; END $$;""")
        self.sql("\n".join(f"CREATE DATABASE other_{i};" for i in range(size["databases"])))
        for i in range(size["slots"]):
            self.sql(f"SELECT pg_create_physical_replication_slot('measured_{i}', true);" if i % 2 else
                     f"SELECT pg_create_logical_replication_slot('measured_{i}', 'pgoutput');")
        self.sql("\n".join(f"CREATE SUBSCRIPTION measured_{i} CONNECTION 'host=127.0.0.1' PUBLICATION elsewhere WITH (connect = false);"
                            for i in range(size["subscriptions"])))
        self.sql("\n".join(f"BEGIN; INSERT INTO app.t_{i + 10} (customer) VALUES (1); PREPARE TRANSACTION 'measured_{i}';" for i in range(size["prepared"])))
        if "timescale" in self.image:
            self.grow_jobs()
        self.sql("VACUUM (ANALYZE);")

    def grow_jobs(self):
        """Jobs, continuous aggregates and a long history of runs. The history is written directly, because so many runs take days."""
        size = self.size
        self.sql(f"""CREATE EXTENSION IF NOT EXISTS timescaledb;
CREATE PROCEDURE app.job(job_id int, config jsonb) LANGUAGE sql AS 'SELECT 1';
SELECT count(add_job('app.job', '1 day', initial_start => now() + interval '1 day')) FROM generate_series(1, {size['jobs']});
CREATE TABLE app.metrics(at timestamptz NOT NULL, device int, value float8);
SELECT create_hypertable('app.metrics', by_range('at', interval '1 day'));
INSERT INTO app.metrics SELECT now() - make_interval(days => d), n, d FROM generate_series(1, 200) d, generate_series(1, 20) n;""")
        for i in range(size["aggregates"]):
            self.sql(f"CREATE MATERIALIZED VIEW app.daily_{i} WITH (timescaledb.continuous) AS SELECT time_bucket('1 day', at) AS day, device, "
                     f"max(value) + {i} AS value FROM app.metrics GROUP BY 1, 2 WITH NO DATA;")
        # Only an owner sees the runs. For any other login the list is empty, and an empty list costs nothing.
        self.sql(f"CREATE ROLE owner; ALTER DATABASE {DATABASE} OWNER TO owner; GRANT owner TO {READER};")
        history = self.sql("SELECT oid::regclass FROM pg_class WHERE relname = 'bgw_job_stat_history' AND relkind = 'r'")
        self.sql(f"""WITH jobs AS (SELECT array_agg(job_id) AS ids FROM timescaledb_information.jobs WHERE job_id >= 1000)
INSERT INTO {history} (job_id, pid, execution_start, execution_finish, succeeded, data)
SELECT ids[1 + n % cardinality(ids)], 1, now() - make_interval(secs => n), now() - make_interval(secs => n - 1), n % 10 <> 0,
       CASE WHEN n % 10 = 0 THEN jsonb_build_object('error_data', jsonb_build_object('sqlerrcode', '22012', 'message', 'measured')) ELSE '{{}}' END
FROM jobs, generate_series(1, {size['runs']}) n;""")
        seen = int(self.sql(f"SET ROLE {READER}; SELECT count(*) FROM timescaledb_information.job_history"))
        if seen < size["runs"]:
            raise RuntimeError(f"the reader sees {seen} of {size['runs']} runs, so its read would look cheaper than it is")

    def log_size(self):
        return int(self.inside("stat", "-c", "%s", f"{LOG}/measured.csv", check=True).stdout)

    def read_log(self):
        return log_rows(self.inside("tail", "-c", f"+{self.from_byte + 1}", f"{LOG}/measured.csv", check=True).stdout)

    def settled(self):
        """The log of the reader's sessions once all of them have ended there and on the server. Before that no number is complete."""
        until = time.monotonic() + 15
        while True:
            left = int(self.sql(f"SELECT count(*) FROM pg_stat_activity WHERE usename = '{READER}'"))
            rows = self.read_log()
            open_ones = {row["session"] for row in rows} - {row["session"] for row in rows if row["message"].startswith("disconnection:")}
            if not left and not open_ones:
                return rows
            if time.monotonic() > until:
                who = self.who_is_left(rows, open_ones)
                # The next read starts without them.
                self.sql(f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{READER}'")
                raise RuntimeError(f"{left} sessions of the reader are still open, and {len(open_ones)} never said in the log that they ended:\n"
                                   + who)
            time.sleep(0.1)

    def who_is_left(self, rows, open_ones):
        """Each session that is still there, what the server says about it, and the last thing that it wrote in the log."""
        here = self.sql(f"""SELECT format('  process %s of %s, open since %s, %s, waits for %s: %s', pid, application_name, backend_start, state,
 coalesce(wait_event, 'nothing'), left(regexp_replace(query, '\\s+', ' ', 'g'), 200)) FROM pg_stat_activity WHERE usename = '{READER}'""")
        last = {row["session"]: row["message"] for row in rows if row["session"] in open_ones}
        return "\n".join([here, *(f"  session {session} last wrote: {' '.join(message.split())[:200]}" for session, message in last.items())])

    def start_counting(self):
        self.settled()
        self.sql(f"SELECT pg_stat_statements_reset('{READER}'::regrole);")
        if self.watching:
            self.sql("TRUNCATE measuring.seen;")
        self.from_byte = self.log_size()

    def counted(self):
        """What the server counted since then."""
        rows = self.settled()
        statements = json.loads(self.sql(f"SELECT coalesce(json_agg(s), '[]') FROM pg_stat_statements s WHERE userid = '{READER}'::regrole"))
        used = {"sessions": len({row["session"] for row in rows}), **from_log(rows), **from_statements(statements)}
        if not used["messages"] or not used["statements"]:
            raise RuntimeError(f"the server counted {used['messages']} messages and {used['statements']} statements of a read, so nothing says what it cost")
        if self.watching:
            used |= json.loads(self.sql("""SELECT json_build_object('locks', coalesce(max(locks), 0), 'looks', count(*),
 'strong_locks', (SELECT coalesce(json_agg(DISTINCT mode), '[]') FROM measuring.seen, unnest(modes) mode WHERE mode <> 'AccessShareLock')) FROM measuring.seen"""))
        return used

    def nobody_costs_nothing(self):
        """Count once while no read is sent. Whatever is counted then is the script's own work."""
        self.start_counting()
        found = self.sql(f"SELECT count(*) FROM pg_stat_statements WHERE userid = '{READER}'::regrole")
        rows = self.read_log()
        if found != "0" or rows:
            raise RuntimeError(f"the script counts its own work as a read: {found} statements and {len(rows)} lines of the log")
        print("no read costs nothing", flush=True)

    def end_sessions(self, name):
        self.sql(f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = '{name}'")
        self.wait_for(lambda: self.sql(f"SELECT count(*) FROM pg_stat_activity WHERE application_name = '{name}'") == "0", "the end of other sessions")

    def work(self):
        """How often the steady statement beside the reads ran, and how many milliseconds it took."""
        said = self.sql("SELECT sum(calls), sum(total_exec_time) FROM pg_stat_statements WHERE userid = 'postgres'::regrole "
                        "AND query LIKE 'SELECT customer FROM app.t%'")
        return [float(number or 0) for number in said.split("|")]

    def details(self, on):
        self.sql(f"ALTER ROLE {READER} {'SET auto_explain.log_min_duration = 0' if on else 'RESET auto_explain.log_min_duration'};")


class Sessions:
    """Other sessions beside the reads, from a container of their own, so the server's processors are the server's."""

    def __init__(self, server, script, clients, *options, rate=None):
        self.server, self.name, self.clients = server, f"{server.name}-{secrets.token_hex(3)}", clients
        self.arguments = ["-c", str(clients), "-j", str(min(clients, 4)), "-T", "86400", *(["-R", str(rate)] if rate else []), *options]
        self.script = script

    def __enter__(self):
        subprocess.run(["docker", "run", "--detach", "--name", self.name, "--network", f"container:{self.server.name}", *OPEN_FILES, "-e", "PGPASSWORD",
                        "-e", "PGAPPNAME", "-e", "SCRIPT", self.server.image, "sh", "-ec", 'printf "%s\\n" "$SCRIPT" > /tmp/script.sql; '
                        f'exec pgbench -n -h 127.0.0.1 -U postgres -f /tmp/script.sql "$@" {DATABASE}', "sessions", *self.arguments],
                       check=True, stdout=subprocess.DEVNULL,
                       env={**os.environ, "PGPASSWORD": self.server.password, "PGAPPNAME": self.name, "SCRIPT": self.script})
        try:
            self.server.wait_for(lambda: self.connected() >= self.clients, f"{self.clients} sessions")
        except TimeoutError:
            print(self.server.redacted(subprocess.run(["docker", "logs", "--tail", "20", self.name], capture_output=True, text=True).stderr), flush=True)
            self.__exit__()
            raise
        return self

    def connected(self):
        return int(self.server.sql(f"SELECT count(*) FROM pg_stat_activity WHERE application_name = '{self.name}'"))

    def __exit__(self, *_):
        subprocess.run(["docker", "rm", "--force", "--volumes", self.name], check=False, stdout=subprocess.DEVNULL)
        # A session that waits for a lock doesn't notice that its client is gone.
        self.server.end_sessions(self.name)


class Statement:
    """One session that holds something until the block ends."""

    def __init__(self, server, sql, *, holds):
        self.server, self.sql, self.holds, self.name = server, sql, holds, f"holder-{secrets.token_hex(3)}"

    def __enter__(self):
        self.process = subprocess.Popen(["docker", "exec", "-i", "-u", "postgres", "-e", f"PGAPPNAME={self.name}", self.server.name, "psql", "-X", "-q", "-U", "postgres", "-d", DATABASE],
                                        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True)
        self.process.stdin.write(self.sql)
        self.process.stdin.close()
        self.server.wait_for(lambda: self.server.sql(f"SELECT count(*) FROM pg_stat_activity WHERE application_name = '{self.name}' AND {self.holds}") == "1",
                             "the session beside the reads")
        return self

    def __exit__(self, *_):
        self.server.end_sessions(self.name)
        self.process.wait()


# Its other statements are done, and it still has their locks.
ASLEEP = "wait_event = 'PgSleep'"


class Watch(Statement):
    """Looks every few milliseconds at the locks that the reader holds. Its own work would slow a read down, so only the stage with details
    has it."""

    def __init__(self, server):
        server.sql(f"""CREATE SCHEMA IF NOT EXISTS measuring; CREATE UNLOGGED TABLE IF NOT EXISTS measuring.seen(locks int, modes text[]);
CREATE OR REPLACE PROCEDURE measuring.watch() LANGUAGE plpgsql AS $$ BEGIN LOOP
 INSERT INTO measuring.seen SELECT count(*), array_agg(DISTINCT l.mode) FROM pg_locks l
  WHERE l.pid IN (SELECT pid FROM pg_stat_activity WHERE usename = '{READER}') AND l.locktype = 'relation' HAVING count(*) > 0;
 COMMIT; PERFORM pg_sleep(0.004); END LOOP; END $$;""")
        super().__init__(server, "CALL measuring.watch();\n", holds="query LIKE 'CALL measuring.watch%'")

    def __enter__(self):
        self.server.watching = self
        return super().__enter__()

    def __exit__(self, *_):
        self.server.watching = None
        super().__exit__()


def workload(server):
    """Senders of the log, sessions that wait for one row, and short statements at a steady rate."""
    size = server.size
    for i in range(size["senders"]):
        subprocess.run(["docker", "exec", "-d", "-u", "postgres", server.name, "sh", "-c", f"mkdir -p /tmp/wal{i} && pg_receivewal -U postgres -D /tmp/wal{i} --slot=measured_{2 * i + 1}"
                        if 2 * i + 1 < size["slots"] else f"mkdir -p /tmp/wal{i} && pg_receivewal -U postgres -D /tmp/wal{i}"], check=True)
    holder = Statement(server, "BEGIN; UPDATE app.hot SET changes = changes + 1 WHERE id = 1; SELECT pg_sleep(86400);\n", holds=ASLEEP)
    waiting = Sessions(server, "BEGIN;\nUPDATE app.hot SET changes = changes + 1 WHERE id = 1;\nCOMMIT;", size["waiting"])
    steady = Sessions(server, f"\\set n random(1, {min(size['tables'], 100)})\nSELECT customer FROM app.t_:n WHERE id = 1;\n"
                      "\\set h random(2, 64)\nUPDATE app.hot SET changes = changes + 1 WHERE id = :h;", 8, rate=400)
    return holder, waiting, steady


def change_of_a_table(server):
    """A migration that has changed a table and its sequence and doesn't commit."""
    return Statement(server, "BEGIN; ALTER TABLE app.t_1 ADD COLUMN later int; ALTER SEQUENCE app.t_1_id_seq INCREMENT 2; SELECT pg_sleep(86400);\n",
                     holds=ASLEEP)


def per_call(before, after):
    calls, took = (later - earlier for earlier, later in zip(before, after))
    return round(took / max(calls, 1), 4)


def measure(server, harness, reads, rounds, keep):
    """All stages of one size."""
    found = {}
    now = time.time()
    window = [time.strftime("%Y-%m-%dT%H:%M:00Z", time.gmtime(at)) for at in (now - 3600, now)]

    def stage(name, some, times):
        connection = {"engine": "postgres", "port": server.port, "database": DATABASE, "user": READER, "options": {"sslmode": "disable"}}
        for read, runs in read_cost.send(server, harness, connection, some, times, window).items():
            found.setdefault(read, {})[name] = runs
            print(read_cost.told(name, read, runs), flush=True)
        keep(found)

    for read in reads:
        # After a restart the server has no page in its own memory. The machine's cache of its files stays.
        server.restart()
        server.wait_until_ready()
        stage("cold", [read], 1)
    with Sessions(server, "SELECT 1;\n\\sleep 86400 s", server.size["sessions"]):
        stage("quiet", reads, rounds)
        holder, waiting, steady = workload(server)
        with holder, waiting, steady:
            before, used, started = server.work(), server.processor_seconds(), time.monotonic()
            time.sleep(20)
            busy = 100 * (server.processor_seconds() - used) / (time.monotonic() - started) / read_cost.PROCESSORS
            between = server.work()
            stage("beside", reads, rounds)
            workload_took = {"alone": per_call(before, between), "beside_the_reads": per_call(between, server.work())}
            server.details(True)
            try:
                with Watch(server):
                    stage("detail", reads, 2)
            finally:
                server.details(False)
        with change_of_a_table(server):
            stage("waits_for_a_change", reads, 1)
    return {"cpu_percent_without_reads": round(busy), "steady_statement_ms": workload_took, "reads": found}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("output", type=Path)
    images = parser.add_mutually_exclusive_group()
    images.add_argument("--image", default=IMAGE)
    images.add_argument("--timescale", dest="image", action="store_const", const=timescale_image(), help="with TimescaleDB, and only its read")
    parser.add_argument("--sizes", type=lambda text: text.split(","), default=list(SIZES))
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--reads", type=lambda text: text.split(","), help="only these. Without it, all that a schedule could send")
    parser.add_argument("--memory-gb", type=int, help="of the container at every size, instead of its own")
    parser.add_argument("--record", action="store_true", help="write the worst numbers to the file of this release")
    parser.add_argument("--record-only", action="store_true", help="do that with an OUTPUT.json that is there already")
    parser.add_argument("--harness", help="the built test program of culprit-workspace")
    chosen = parser.parse_args()
    if unknown := set(chosen.sizes) - set(SIZES):
        parser.error(f"no such size: {', '.join(sorted(unknown))}")
    if chosen.record_only:
        result = json.loads(chosen.output.read_text())
    else:
        reads = chosen.reads or [TIMESCALE] if "timescale" in chosen.image else chosen.reads or list(READS)
        harness = chosen.harness or read_cost.built(["test", "--locked", "-p", "culprit-workspace", "--lib", "--no-run"])
        result = {"image": chosen.image, "measured_on": time.strftime("%Y-%m-%d"), "emulated_cpu": False,
                  "budget": read_cost.BUDGET, "sizes": {}}
        for name in chosen.sizes:
            size = SIZES[name] | ({"memory_gb": chosen.memory_gb} if chosen.memory_gb else {})
            started = time.monotonic()
            with Server(chosen.image, size) as server:
                result["server"] = server.sql("SHOW server_version")
                result["release"] = int(server.sql("SHOW server_version_num")) // 10000
                result.setdefault("statements", read_cost.fingerprints(PACKAGE, result["release"], reads))
                server.prepare()
                server.grow()
                print(f"{name}: grown in {time.monotonic() - started:.0f} s", flush=True)
                server.nobody_costs_nothing()

                def keep(found, more=None):
                    result["sizes"][name] = {"size": size, "reads": found, **(more or {})}
                    chosen.output.write_text(json.dumps(result, indent=1) + "\n")

                measured = measure(server, harness, reads, chosen.rounds, keep)
                keep(measured.pop("reads"), measured)
            print(f"{name}: measured after {time.monotonic() - started:.0f} s", flush=True)
        result["asked"] = sorted(reads)
        chosen.output.write_text(json.dumps(result, indent=1) + "\n")
    if chosen.record or chosen.record_only:
        read_cost.record(result, RECORDS / f"{result['release']}.json")
    # Every read has had its turn by now, and the numbers of the others are written.
    if lost := read_cost.without_answer(result["asked"], result):
        sys.exit("no numbers for:\n" + "\n".join(lost))


if __name__ == "__main__":
    sys.exit(main())
