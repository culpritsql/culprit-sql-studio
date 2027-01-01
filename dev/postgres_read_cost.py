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
from contextlib import ExitStack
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
from read_cost import Planted

IMAGE = "postgres:18.6"
PACKAGE = "culprit-postgres-knowledge"
RECORDS = read_cost.ROOT / "crates/engines/postgres/knowledge/src/reads/measured_cost"
READER, DATABASE = "culprit_reader", "measured"
LOG = "/tmp/measured-log"
# A plan can be longer than the longest field that Python expects.
csv.field_size_limit(1 << 30)
# The reads that a schedule can send without the name of a session, a table or a statement. Those of TimescaleDB need its own image.
READS = ("postgres.activity", "postgres.statement-counters", "postgres.settings", "postgres.tables", "postgres.indexes", "postgres.operational",
         "postgres.instance-operational", "postgres.replication", "postgres.sequences", "postgres.cleanup", "postgres.native-failures")
# This one reads the log that the server writes, with the function that the guide creates.
LOG_READ = READS[-1]
LOG_SCRIPT = read_cost.ROOT / "crates/engines/postgres-family/knowledge/src/server_log/read_log.sql"
TIMESCALE = "postgres.timescale-jobs"
# These need the name of a session, so the collector asks them about an open incident. The script makes the trouble. Each with the first
# release that can answer it.
BLOCKING, CURRENT_WORK = "postgres.blocking", "postgres.current-request-work"
SUBTRANSACTIONS, RECOVERY = "postgres.transaction-metadata", "postgres.readable-secondary-recovery"
WRITERS = "postgres.subscription-writers"
QUESTIONS = {BLOCKING: 14, CURRENT_WORK: 14, SUBTRANSACTIONS: 16, RECOVERY: 15, WRITERS: 18}
FIRST_RELEASE = QUESTIONS | {LOG_READ: 15}
# So many sessions its answer names at most.
WRITERS_NAMED = 16
# A request that runs this long opens an incident by itself. After the short time everybody sees who has a row and who waits for it.
LONG_REQUEST_SECONDS, SHORT_WAIT_SECONDS = 310, 15
# A trouble that lasts shows in the first look, or a minute later.
CASE_POLLS = 2
# So many parts of one transaction have changed a row each. The server keeps the numbers of 65,536 at hand, so whoever looks at these rows
# waits for the others who look up a number as well.
PARTS, WAIT_FOR_PARTS = 300000, 30


def timescale_image():
    """The image that the tests of the providers use too. They name it."""
    return re.search(r'"(timescale/timescaledb@sha256:[0-9a-f]{64})"', (read_cost.ROOT / "dev/smoke-providers.py").read_text())[1]


# `connections` decides how many locks the server has room for: 64 for each. The last size has many sequences and room for few locks, as a
# server with its default settings. The large one has more sessions than an answer has places. One size is enough for a standby.
# `log_files` are older files of the log. The server lists all of them for each file that somebody reads.
SIZES = {
    "small": dict(tables=100, shapes=3, databases=5, slots=2, senders=1, prepared=2, subscriptions=2, sessions=20, waiting=4, connections=100,
                  jobs=5, runs=100, aggregates=2, log_files=10, memory_gb=4),
    "medium": dict(tables=2000, shapes=3, databases=25, slots=10, senders=3, prepared=10, subscriptions=10, sessions=200, waiting=40, standby=True,
                   connections=400, jobs=50, runs=10000, aggregates=10, log_files=1000, memory_gb=4),
    "large": dict(tables=10000, shapes=2, databases=100, slots=50, senders=10, prepared=50, subscriptions=50, sessions=1100, waiting=200,
                  connections=1400, jobs=500, runs=100000, aggregates=80, log_files=5000, memory_gb=8),
    "sequences": dict(tables=20000, shapes=0, databases=1, slots=0, senders=0, prepared=0, subscriptions=0, sessions=20, waiting=4,
                      connections=100, jobs=1, runs=10, aggregates=0, log_files=10, memory_gb=4),
}
# TimescaleDB keeps the successful runs only with `enable_job_execution_logging`. Such a server has more of them than the read looks at, and
# here all that it looks at are from the time that it asks for.
SIZES_OF_TIMESCALE = SIZES | {
    "history": SIZES["small"] | dict(jobs=500, runs=300000, seconds_between_runs=0.25),
}
# More than the script sends. A server whose list is full throws out a twentieth of it.
STATEMENTS_KEPT = 25000
# The stages in which other sessions work and wait.
BUSY = ("beside", "detail")
# The stages in which the server has hardly any place for another lock. In the first one that is so from the start, and in the second one
# another session fills the places again and again while the reads run.
CROWDED = ("locks_nearly_all_taken", "locks_fill_up")
# Most logins don't belong to the owner of the jobs. One that does can still lack the right to the history of their runs, and then the read
# asks another view, which has only the failures.
WITHOUT_MEMBERSHIP, WITHOUT_HISTORY = "without_membership", "without_the_history"
RUNS = "timescaledb_information.job_history"
# So many places are left then. A session beside the reads takes 40 of them at a time, and a read declares at most 64.
PLACES_LEFT = 150
LOCKS_BESIDE = 40
# How to find that session's statement again. `pg_stat_statements` keeps a comment and puts something else in place of each number.
BESIDE_THE_READS = "/* takes places beside the reads */"
# What is in trouble comes last by name and by ID, so an answer that is cut has to look for it. The sequence has 547 numbers left.
LAST_SEQUENCE, LAST_VALUE = "zz_nearly_full", 2147483100
LATE_VIEWS = ("zz_late_1", "zz_late_2", "zz_late_3")
# No other statement of the script takes so long, so a read that lists only some of them has to list this one.
COSTLIEST = "SELECT /* takes the most time */ pg_sleep(5)"


def statements(source, least, costliest=None):
    """What a read of the statement counters has to show. One that lists only some says how many there are, and has the costliest one."""
    listed = lambda records: [statement for record in records for part in lists(record, "statements") for statement in part]
    everyone = lambda records: [body["data"]["statements"] for record in records if (body := record["data"].get("body", {})).get("kind") == "statement-population"]
    return [Planted(source, least, "statements", lambda records: max([len(listed(records)), *everyone(records)])),
            Planted(source, int(bool(costliest)), "statements that took the most time",
                    lambda records: sum(statement[0] == costliest for statement in listed(records)), even_if_cut=True)]


def membership(release):
    """The block of TimescaleDB's guide that makes the login a member. Before PostgreSQL 16 that can't come without the other rights of the role."""
    return 1 if release >= 16 else 2


def planted(size, release, stage):
    """What each read has to show in a stage, because this script put it there."""
    # A standby has the tables and sequences of its primary, and its own statistics, sessions and slots.
    standby, busy, tables = stage == "standby", stage in BUSY, size["tables"]
    slots, prepared = (0, 0) if standby else (size["slots"], size["prepared"])
    asked = int(stage in ("open_case", "detail"))
    sessions = lambda waiting: lambda records: len({record["data"]["key"]["session"]["id"] for record in records if record["data"]["waiting_on_lock"] or not waiting})
    owned = lambda source, least, what, seen=None, **more: Planted(source, least, what, seen, optional_right=stage == WITHOUT_MEMBERSHIP, **more)
    return {
        "postgres.activity": [
            # In the last stages there are only the session that has the locks and the one beside the reads.
            Planted("pg_stat_activity", 0 if stage == "cold" else 2 if stage in CROWDED else size["sessions"] + busy * (size["waiting"] + 1),
                    "sessions", sessions(False)),
            Planted("pg_stat_activity", busy * size["waiting"], "sessions that wait", sessions(True), even_if_cut=True)],
        "postgres.statement-counters": statements("pg_stat_statements", 1 if standby else tables * size["shapes"], None if standby else size.get("costliest")),
        # Those that the script sets itself.
        "postgres.settings": [Planted("pg_settings", 4, "settings", read_cost.names(r'"(?:shared_buffers|max_connections|track_io_timing|pg_stat_statements\.max)"'))],
        "postgres.tables": [Planted("pg_stat_user_tables", tables, "tables", read_cost.names(r'"t_\d+"'))],
        "postgres.indexes": [Planted("pg_index", 2 * tables, "indexes", read_cost.names(r'"t_\d+_(?:pkey|customer_state_idx)"'))],
        "postgres.operational": [Planted(source, least) for source, least, since in (
            ("pg_stat_database", 1, 0), ("pg_stat_database_conflicts", 1, 0), ("pg_database", 1, 0),
            ("pg_stat_subscription_stats", size["subscriptions"], 15)) if release >= since],
        "postgres.instance-operational": [Planted(source, 1) for source, since in (
            ("pg_stat_archiver", 0), ("pg_stat_bgwriter", 0), ("pg_stat_statements_info", 0), ("pg_stat_wal", 0), ("shared memory allocations", 0),
            ("pg_stat_io", 16), ("pg_stat_checkpointer", 17)) if release >= since],
        "postgres.replication": [Planted("pg_stat_replication", busy * size["senders"]), Planted("pg_replication_slots", slots),
                                 *([Planted("pg_recovery", 1)] if standby else [])],
        # The script put 20 rows into each table, and one more into some of them.
        "postgres.sequences": [Planted("pg_sequences", tables, "sequences", read_cost.names(r'"app\.t_\d+_id_seq"')),
                               Planted("pg_sequences", tables, "sequences with their value", read_cost.rows_with(None, r'"current_value": "2[01]"'), value=True),
                               # Behind all others by its name, its ID and the size of its range. While the server refuses nearly every lock,
                               # nobody can know its value.
                               Planted("pg_sequences", int(stage not in CROWDED), "sequences near their end",
                                       read_cost.rows_with(None, f'(?=.*"app[.]{LAST_SEQUENCE}")(?=.*"current_value": "{LAST_VALUE}")'), even_if_cut=True)],
        BLOCKING: [Planted("postgres-blocking", 2 * asked, "sessions of the chain", sessions(False), even_if_cut=True),
                   Planted("postgres-blocking", asked, "session that waits", sessions(True), even_if_cut=True)],
        CURRENT_WORK: [Planted("pg_stat_progress_copy", asked, "copy")],
        SUBTRANSACTIONS: [Planted("postgres-transaction-metadata", asked, "session that looks up a part")],
        RECOVERY: [Planted("the recovery of the standby", asked, "reading", len)],
        WRITERS: [Planted("subscription-writers", asked * min(size["waiting"], WRITERS_NAMED), "sessions that write to the tables",
                          lambda records: sum(len(sessions) for record in records for sessions in lists(record, "sessions")), even_if_cut=True)],
        LOG_READ: [Planted("native failures", 1, "failures", read_cost.rows_with(None, r'"sql_state": "53100"'))],
        # Every other slot is logical, and only those hold back the cleanup.
        "postgres.cleanup": [Planted("pg_replication_slots", (slots + 1) // 2), Planted("pg_prepared_xacts", prepared)],
        TIMESCALE: [Planted("timescale-jobs", size["jobs"], "jobs"),
                    Planted("timescale-jobs", 1, "failed jobs", read_cost.rows_with("timescale-jobs", '"fails"'), even_if_cut=True),
                    # Every tenth run failed.
                    owned("timescale-job-runs", size["runs"] // (10 if stage == WITHOUT_HISTORY else 1), "runs"),
                    owned("timescale-job-runs", 1, "failed runs of the last job", read_cost.rows_with("timescale-job-runs", '"fails"'), even_if_cut=True),
                    Planted("timescale-continuous-aggregates", size["aggregates"], "continuous aggregates"),
                    Planted("timescale-continuous-aggregates", len(LATE_VIEWS), "views with an objective",
                            read_cost.rows_with("timescale-continuous-aggregates", f'"(?:{"|".join(LATE_VIEWS)})"'), even_if_cut=True)],
    }


def lists(value, name):
    """Every list with this name, at any depth."""
    if isinstance(value, dict):
        if isinstance(value.get(name), list):
            yield value[name]
        value = list(value.values())
    for inner in value if isinstance(value, list) else ():
        yield from lists(inner, name)


# pgbench refuses to open more sessions than files.
OPEN_FILES = ("--ulimit", "nofile=65536:65536")
MESSAGE = re.compile(r"^(PARSE MESSAGE|BIND MESSAGE|EXECUTE MESSAGE|QUERY) STATISTICS$")
USED = re.compile(r"([\d.]+) s user, ([\d.]+) s system, ([\d.]+) s elapsed\s+!\s+\[([\d.]+) s user, ([\d.]+) s system total\](?:\s+!\s+(\d+) kB max resident)?")


def log_rows(text):
    """What the server wrote about the reader: the session, the message and its details. The first columns are the same on each release."""
    return [{"session": row[5], "message": row[13], "detail": row[14]} for row in csv.reader(io.StringIO(text)) if len(row) > 14 and row[1] == READER]


def refused_beside(text):
    """What the server wrote about others that had no place for a lock."""
    return [f"{row[1]}: {row[13]}" for row in csv.reader(io.StringIO(text)) if len(row) > 14 and row[1] != READER and row[12] == "53200"]


def crowding(runs):
    """Note each run beside which somebody else had no place for a lock, or that proves nothing, or that failed although it had room."""
    for run in runs:
        used, faults = run["used"], run.setdefault("faults", [])
        if refused := used.get("refused_beside"):
            faults.append(f"{len(refused)} statements of other sessions had no place for their locks, the first: {refused[0]}")
        elif not used.get("locked_beside"):
            faults.append("no other session took a lock meanwhile")
        if run.get("error"):
            faults.append(f"it failed although the server had places for {PLACES_LEFT} more locks")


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
    OPTIONS = ("--shm-size", "2g", "--stop-timeout", "120", *OPEN_FILES)
    # Whose database it is, who runs the programs in the container, and the guide with the rights of the login.
    OWNER, RUNS_AS, GUIDE = "postgres", ("-u", "postgres"), "postgres"

    def __init__(self, image, size):
        super().__init__(memory_gb=size["memory_gb"])
        self.image, self.size = image, size
        self.reader_password = f"Cost!{secrets.token_hex(16)}Aa9"
        self.secrets.append(self.reader_password)
        self.watching, self.from_byte = None, 0
        # How often the session beside the reads had taken its locks before the run.
        self.locked_before = None
        # The ID of the statement that took the most time, once this script has sent it.
        self.costliest = None
        self.log = f"{LOG}/measured.csv"

    def client(self):
        """Inside its container the server trusts its socket."""
        return ["psql"]

    def bench(self):
        """The program that keeps other sessions busy. It has a container of its own."""
        return ["pgbench", "-h", "127.0.0.1"]

    def start(self):
        size, preload = self.size, "pg_stat_statements,auto_explain"
        if "timescale" in self.image:
            preload = f"timescaledb,{preload}"
        settings = {
            "shared_preload_libraries": preload, "pg_stat_statements.max": STATEMENTS_KEPT, "track_io_timing": "on", "shared_buffers": "1GB",
            "max_connections": size["connections"], "wal_level": "logical", "wal_keep_size": "1GB", "max_replication_slots": size["slots"] + 10, "max_wal_senders": 20,
            "max_prepared_transactions": size["prepared"], "logging_collector": "on", "log_destination": "csvlog", "log_directory": LOG, "log_filename": "measured.log",
            "log_rotation_age": 0, "log_rotation_size": 0, "log_connections": "on", "log_disconnections": "on", "auto_explain.log_min_duration": -1,
            "auto_explain.log_analyze": "on", "auto_explain.log_buffers": "on", "auto_explain.log_format": "json"}
        self.begin_with([word for name, value in settings.items() for word in ("-c", f"{name}={value}")])

    def begin_with(self, settings):
        self.run(self.image, *settings, port=5432, environment={"POSTGRES_PASSWORD": self.password, "POSTGRES_DB": DATABASE}, options=self.OPTIONS)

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
        return subprocess.run(["docker", "exec", "-i", *self.RUNS_AS, self.name, *command], capture_output=True, text=True, **options)

    def waits(self):
        """What the sessions of others do now."""
        return self.sql("""SELECT 'now: ' || concat_ws(' ', state, wait_event_type, wait_event) || ': ' || count(*) || ' sessions' FROM pg_stat_activity
 WHERE backend_type = 'client backend' GROUP BY state, wait_event_type, wait_event;""")

    def last_look(self):
        try:
            return f":\n{self.waits()}"
        except (RuntimeError, subprocess.CalledProcessError) as error:
            return f", and the server doesn't say why: {self.redacted(str(error))[-300:]}"

    def sql(self, text, *, database=DATABASE):
        done = self.inside(*self.client(), "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-U", self.OWNER, "-d", database, input=text)
        if done.returncode:
            raise RuntimeError(f"SQL failed: {self.redacted(done.stderr)[-2000:]}")
        return done.stdout.strip()

    def as_the_guide_says(self, block):
        """Run one block of the guide with the names of this server. No image has HypoPG, and no read needs it."""
        text = read_cost.guide_sql("timescale" if "timescale" in self.image else self.GUIDE)[block]
        for theirs, ours in ((r"<strong-password>", self.reader_password), (r"DATABASE \w+", f"DATABASE {DATABASE}"), (r"SCHEMA \w+", "SCHEMA app"),
                             (r"CREATE EXTENSION IF NOT EXISTS hypopg;", ""), (r"\bjob_owner\b", "owner")):
            text = re.sub(theirs, ours, text)
        self.sql(self.for_this_release(text))

    def for_this_release(self, text):
        """The guide says of some lines which releases have what they name."""
        return text

    def reader_may_read(self, view, expected):
        """A stage about a missing right says nothing if the login has the right in another way."""
        may = self.sql(f"SELECT has_table_privilege('{READER}', '{view}', 'SELECT')") == "t"
        if may != expected:
            raise RuntimeError(f"The login may {'' if may else 'not '}read {view}, so this stage would measure something else.")

    def major(self):
        return int(self.sql("SHOW server_version_num")) // 10000

    def prepare_transactions(self):
        self.sql("\n".join(f"BEGIN; INSERT INTO app.t_{i + 10} (customer) VALUES (1); PREPARE TRANSACTION 'measured_{i}';" for i in range(self.size["prepared"])))

    def let_the_reader_in(self):
        """The login gets what the guide gives it, on the objects that are there. In the schema `public` it wouldn't need the right to use it."""
        self.as_the_guide_says(0)
        self.sql(f"""GRANT USAGE ON SCHEMA app TO {READER};
ALTER ROLE {READER} SET log_statement_stats = on;
ALTER ROLE {READER} SET pg_stat_statements.track_planning = on;""")

    def grow(self):
        """Bring the server to its size. Many tables come in several transactions, so their locks fit."""
        size = self.size
        self.sql("""CREATE EXTENSION IF NOT EXISTS pg_stat_statements; CREATE SCHEMA app;
CREATE TABLE app.hot(id int PRIMARY KEY, changes int NOT NULL); INSERT INTO app.hot SELECT i, 0 FROM generate_series(1, 64) i;""")
        self.sql(f"""DO $$ BEGIN FOR i IN 1..{size['tables']} LOOP
 EXECUTE format('CREATE TABLE app.t_%s (id serial PRIMARY KEY, customer int NOT NULL, state smallint, note text DEFAULT ''none'', CHECK (customer > 0))', i);
 EXECUTE format('CREATE INDEX ON app.t_%s (customer, state)', i);
 EXECUTE format('INSERT INTO app.t_%s (customer, state) SELECT n, n %% 4 FROM generate_series(1, 20) n', i);
 IF i % 100 = 0 THEN COMMIT; END IF; END LOOP; END $$;""")
        self.ask_each_table()
        # The other template of TimescaleDB's image has the extension. Each database with it takes one of the server's 16 places for jobs.
        self.sql("\n".join(f"CREATE DATABASE other_{i} TEMPLATE template0;" for i in range(size["databases"])))
        for i in range(size["slots"]):
            self.sql(f"SELECT pg_create_physical_replication_slot('measured_{i}', true);" if i % 2 else
                     f"SELECT pg_create_logical_replication_slot('measured_{i}', 'pgoutput');")
        self.sql("\n".join(f"CREATE SUBSCRIPTION measured_{i} CONNECTION 'host=127.0.0.1' PUBLICATION elsewhere WITH (connect = false);"
                            for i in range(size["subscriptions"])))
        self.prepare_transactions()
        self.sql(f"""CREATE SEQUENCE app.{LAST_SEQUENCE} AS int; SELECT setval('app.{LAST_SEQUENCE}', {LAST_VALUE - 100});
SELECT count(nextval('app.{LAST_SEQUENCE}')) FROM generate_series(1, 100);""")
        if "timescale" in self.image:
            self.grow_jobs()
        self.let_the_reader_in()
        self.sql("VACUUM (ANALYZE);")

    def ask_each_table(self):
        size = self.size
        self.sql(COSTLIEST + ";")
        self.costliest = self.sql("SELECT queryid FROM pg_stat_statements WHERE query LIKE '%takes the most time%' AND query NOT LIKE '%pg_stat_statements%'")
        # A name in a statement is no part of what makes it a new one, but its table and its columns are.
        shapes = ("SELECT customer FROM app.t_%s WHERE id = 1", "SELECT state, note FROM app.t_%s WHERE customer = 7", "SELECT count(*) FROM app.t_%s")
        for shape in shapes[:size["shapes"]]:
            self.sql(f"""SET pg_stat_statements.track = 'all'; DO $$ BEGIN FOR i IN 1..{size['tables']} LOOP
 EXECUTE format('{shape} /* {'x' * 700} */', i); IF i % 100 = 0 THEN COMMIT; END IF; END LOOP; END $$;""")

    def as_owner(self, text):
        self.sql(f"SET ROLE owner;\n{text}")

    def grow_jobs(self):
        """Jobs, continuous aggregates and a long history of runs. The history is written directly, because so many runs take days."""
        size = self.size
        # The jobs belong to an ordinary role, like the database. TimescaleDB 2.32.2 and later run no job of a superuser in such a database.
        # https://github.com/timescale/timescaledb/pull/11213
        self.sql(f"""CREATE EXTENSION IF NOT EXISTS timescaledb;
CREATE ROLE owner LOGIN; ALTER DATABASE {DATABASE} OWNER TO owner; GRANT USAGE, CREATE ON SCHEMA app TO owner;""")
        self.as_owner(f"""CREATE PROCEDURE app.job(job_id int, config jsonb) LANGUAGE sql AS 'SELECT 1';
SELECT count(add_job('app.job', '1 day', initial_start => now() + interval '1 day')) FROM generate_series(1, {size['jobs']});
CREATE TABLE app.metrics(at timestamptz NOT NULL, device int, value float8);
SELECT create_hypertable('app.metrics', by_range('at', interval '1 day'));
INSERT INTO app.metrics SELECT now() - make_interval(days => d), n, d FROM generate_series(1, 200) d, generate_series(1, 20) n;""")
        for i, name in enumerate([*(f"daily_{i}" for i in range(size["aggregates"])), *LATE_VIEWS]):
            self.as_owner(f"CREATE MATERIALIZED VIEW app.{name} WITH (timescaledb.continuous) AS SELECT time_bucket('1 day', at) AS day, device, "
                     f"max(value) + {i} AS value FROM app.metrics GROUP BY 1, 2 WITH NO DATA;")
        apart = size.get("seconds_between_runs", 1)
        history = self.sql("SELECT oid::regclass FROM pg_class WHERE relname = 'bgw_job_stat_history' AND relkind = 'r'")
        self.sql(f"""WITH jobs AS (SELECT array_agg(job_id) AS ids FROM timescaledb_information.jobs WHERE job_id >= 1000)
INSERT INTO {history} (job_id, pid, execution_start, execution_finish, succeeded, data)
SELECT ids[1 + n % cardinality(ids)], 1, now() - make_interval(secs => {apart} * n), now() - make_interval(secs => {apart} * (n - 1)), n % 10 <> 0,
       CASE WHEN n % 10 = 0 THEN jsonb_build_object('error_data', jsonb_build_object('sqlerrcode', '22012', 'message', 'measured')) ELSE '{{}}' END
FROM jobs, generate_series({size['runs']}, 1, -1) n;""")
        # The last job fails for real. An answer that stops at its limit has to show it all the same.
        self.as_owner("""CREATE PROCEDURE app.fails(job_id int, config jsonb) LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'measured'; END $$;
SELECT add_job('app.fails', '1 day', initial_start => now());""")
        self.wait_for(lambda: self.sql("""SELECT count(*) FROM timescaledb_information.jobs JOIN timescaledb_information.job_stats USING (job_id)
WHERE proc_name = 'fails' AND last_run_status = 'Failed'""") == "1", "the failed job")

    def fill_the_log(self):
        """Older files, and more new entries than one read takes, as on a server that writes fast. Each read then has as much as it can."""
        self.sql(LOG_SCRIPT.read_text())
        # What the guide says beside the script. No other read has this right here.
        self.sql(f"GRANT pg_monitor TO {READER};")
        entry = '2026-01-01 00:00:00.000 UTC,,,1,,1.1,1,,2026-01-01 00:00:00 UTC,,0,LOG,00000,"from an older file",,,,,,,,,"","postmaster",,0'
        self.inside("sh", "-c", f"for n in $(seq {self.size['log_files']}); do echo '{entry}' > {LOG}/older-$n.csv; done", check=True)
        self.sql("DO $$ BEGIN FOR n IN 1..10000 LOOP RAISE LOG '%', repeat('x', 1000); END LOOP; END $$;")

    def fail_once(self):
        """The disk isn't full, but the log says so. The start of the server leaves out what an earlier run wrote."""
        try:
            self.sql("DO $$ BEGIN RAISE EXCEPTION USING ERRCODE = '53100', MESSAGE = 'planted'; END $$;")
        except RuntimeError as error:
            if "planted" not in str(error):
                raise

    def log_size(self):
        return int(self.inside("stat", "-c", "%s", self.log, check=True).stdout)

    def log_text(self):
        return self.inside("tail", "-c", f"+{self.from_byte + 1}", self.log, check=True).stdout

    def read_log(self):
        return log_rows(self.log_text())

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
        if self.locked_before is not None:
            self.locked_before = self.locked_beside()
        self.from_byte = self.log_size()

    def counted(self):
        """What the server counted since then."""
        rows = self.settled()
        statements = json.loads(self.sql(f"SELECT coalesce(json_agg(s), '[]') FROM pg_stat_statements s WHERE userid = '{READER}'::regrole"))
        used = {"sessions": len({row["session"] for row in rows}), **from_log(rows), **self.from_statements(statements)}
        if not used["messages"] or not used["statements"]:
            raise RuntimeError(f"the server counted {used['messages']} messages and {used['statements']} statements of a read, so nothing says what it cost")
        if self.watching:
            used |= json.loads(self.sql("""SELECT json_build_object('locks', coalesce(max(locks), 0), 'looks', count(locks),
 'own_memory_kb', max(own_kb), 'shared_memory_kb', max(shared_kb),
 'strong_locks', (SELECT coalesce(json_agg(DISTINCT mode), '[]') FROM measuring.seen, unnest(modes) mode WHERE mode <> 'AccessShareLock')) FROM measuring.seen"""))
        if self.locked_before is not None:
            used |= {"locked_beside": self.locked_beside() - self.locked_before, "refused_beside": refused_beside(self.log_text())}
        return used

    def from_statements(self, rows):
        return from_statements(rows)

    def locked_beside(self):
        """How often the session beside the reads has taken its locks."""
        return int(self.sql(f"SELECT coalesce(sum(calls), 0) FROM pg_stat_statements WHERE query LIKE 'SELECT {BESIDE_THE_READS}%'"))

    def places_left(self):
        """How many more locks the server takes until it says that it has no place. That is more than its settings say, because the table of
        the locks grows into the memory that the server has to spare. It never gives that back, so afterwards the number stays."""
        self.sql("""CREATE SCHEMA IF NOT EXISTS measuring;
CREATE OR REPLACE FUNCTION measuring.places_left() RETURNS bigint LANGUAGE plpgsql AS $$ DECLARE taken bigint := 0; BEGIN LOOP
 BEGIN PERFORM count(pg_advisory_xact_lock(n)) FROM generate_series(taken + 1, taken + 10) n; taken := taken + 10;
 EXCEPTION WHEN out_of_memory THEN RETURN taken; END; END LOOP; END $$;
CREATE OR REPLACE PROCEDURE measuring.fill(most bigint) LANGUAGE plpgsql AS $$ DECLARE taken bigint; BEGIN LOOP taken := 0;
 WHILE taken < most LOOP PERFORM count(pg_advisory_xact_lock(n)) FROM generate_series(taken + 1, least(taken + most / 30, most)) n;
  taken := taken + most / 30; PERFORM pg_sleep(0.002); END LOOP;
 PERFORM pg_sleep(0.1); COMMIT; PERFORM pg_sleep(0.05); END LOOP; END $$;""")
        return int(self.sql("SELECT measuring.places_left();"))

    def has_no_place_for(self, locks):
        """Whether the server refuses so many. Without this, a stage without free places would prove nothing."""
        try:
            self.sql(f"SELECT count(pg_advisory_xact_lock(n)) FROM generate_series(100000001, 100000000 + {locks}) n;")
        except RuntimeError as error:
            return "out of shared memory" in str(error)
        return False

    def nobody_costs_nothing(self):
        """Count once while no read is sent. Whatever is counted then is the script's own work."""
        self.start_counting()
        found = self.sql(f"SELECT count(*) FROM pg_stat_statements WHERE userid = '{READER}'::regrole")
        rows = self.read_log()
        if found != "0" or rows:
            raise RuntimeError(f"the script counts its own work as a read: {found} statements and {len(rows)} lines of the log")
        print("no read costs nothing", flush=True)

    def end_sessions(self, name):
        # The end of a session ends its parallel workers too. YugabyteDB starts the whole node's server again if one of them gets a second signal
        # just then, because a thread that may not handle it can receive that.
        # https://github.com/yugabyte/yugabyte-db/blob/2025.2/src/yb/yql/pggate/ybc_pggate.cc
        self.sql(f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = '{name}' AND leader_pid IS NULL")
        self.wait_for(lambda: self.sql(f"SELECT count(*) FROM pg_stat_activity WHERE application_name = '{name}'") == "0", "the end of other sessions")

    def work(self):
        """How often the steady statement beside the reads ran, and how many milliseconds it took."""
        said = self.sql(f"SELECT sum(calls), sum(total_exec_time) FROM pg_stat_statements WHERE userid = '{self.OWNER}'::regrole "
                        "AND query LIKE 'SELECT customer FROM app.t%'")
        return [float(number or 0) for number in said.split("|")]

    def details(self, on):
        self.sql(f"ALTER ROLE {READER} {'SET auto_explain.log_min_duration = 0' if on else 'RESET auto_explain.log_min_duration'};")


class Standby(Server):
    """A second server that follows the first one by streaming replication. It has the same settings, as a standby needs them."""

    def __init__(self, primary):
        super().__init__(primary.image, primary.size)
        self.primary, self.reader_password = primary, primary.reader_password
        self.secrets = primary.secrets

    def begin_with(self, settings):
        # The first server lets in everybody but those that replicate.
        self.primary.inside("sh", "-ec", 'echo "host replication postgres all scram-sha-256" >> "$PGDATA/pg_hba.conf"', check=True)
        self.primary.sql("SELECT pg_reload_conf();")
        address = subprocess.run(["docker", "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", self.primary.name],
                                 check=True, capture_output=True, text=True).stdout.strip()
        copy = ('install -d -o postgres -g postgres -m 700 "$PGDATA"; '
                f'gosu postgres pg_basebackup -h {address} -U postgres -D "$PGDATA" -X stream -c fast -R; exec docker-entrypoint.sh postgres "$@"')
        self.run(self.image, "-ec", copy, "standby", *settings, port=5432, environment={"PGPASSWORD": self.password},
                 options=(*self.OPTIONS, "--entrypoint", "sh"))

    def wait_until_ready(self):
        super().wait_until_ready()
        until = self.primary.sql("SELECT pg_current_wal_lsn()")
        self.wait_for(lambda: self.sql(f"SELECT pg_is_in_recovery() AND pg_last_wal_replay_lsn() >= '{until}'") == "t", "the standby")


class Sessions:
    """Other sessions beside the reads, from a container of their own, so the server's processors are the server's."""

    def __init__(self, server, script, clients, *options, rate=None):
        self.server, self.name, self.clients = server, f"{server.name}-{secrets.token_hex(3)}", clients
        self.arguments = ["-c", str(clients), "-j", str(min(clients, 4)), "-T", "86400", *(["-R", str(rate)] if rate else []), *options]
        self.script = script

    def __enter__(self):
        subprocess.run(["docker", "run", "--detach", "--name", self.name, "--network", f"container:{self.server.name}", *OPEN_FILES, "-e", "PGPASSWORD",
                        "-e", "PGAPPNAME", "-e", "SCRIPT", self.server.image, "sh", "-ec", 'printf "%s\\n" "$SCRIPT" > /tmp/script.sql; '
                        f'exec {" ".join(self.server.bench())} -n -U {self.server.OWNER} -f /tmp/script.sql "$@" {DATABASE}', "sessions", *self.arguments],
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
        self.process = subprocess.Popen(["docker", "exec", "-i", *self.server.RUNS_AS, "-e", f"PGAPPNAME={self.name}", self.server.name, *self.server.client(),
                                         "-X", "-q", "-U", self.server.OWNER, "-d", DATABASE],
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
ASLEEP_SQL = "SELECT 1;\n\\sleep 86400 s"


def memory_of(status, kind):
    """The kilobytes of one kind of memory, from the status that Linux gives of a process."""
    return f"substring({status} from '{kind}:[[:space:]]+([0-9]+) kB')::int"


class Watch(Statement):
    """Looks every few milliseconds at the locks that the reader holds, and at the memory of its process. The server's log has only the sum of
    what belongs to the session and the shared pages that it touched. Its own work would slow a read down, so only the stage with details has
    it."""

    def __init__(self, server):
        server.sql(f"""CREATE SCHEMA IF NOT EXISTS measuring;
CREATE UNLOGGED TABLE IF NOT EXISTS measuring.seen(locks int, modes text[], own_kb int, shared_kb int);
-- A process that has just ended has no such file any more.
CREATE OR REPLACE FUNCTION measuring.status(pid int) RETURNS text LANGUAGE plpgsql AS $$ BEGIN
 RETURN pg_read_file(format('/proc/%s/status', pid), 0, 4096); EXCEPTION WHEN OTHERS THEN RETURN NULL; END $$;
CREATE OR REPLACE PROCEDURE measuring.watch() LANGUAGE plpgsql AS $$ BEGIN LOOP
 INSERT INTO measuring.seen(locks, modes) SELECT count(*), array_agg(DISTINCT l.mode) FROM pg_locks l
  WHERE l.pid IN (SELECT pid FROM pg_stat_activity WHERE usename = '{READER}') AND l.locktype = 'relation' HAVING count(*) > 0;
 INSERT INTO measuring.seen(own_kb, shared_kb) SELECT {memory_of("s", "RssAnon")}, {memory_of("s", "RssShmem")}
  FROM (SELECT measuring.status(pid) AS s FROM pg_stat_activity WHERE usename = '{READER}') seen WHERE s IS NOT NULL;
 COMMIT; PERFORM pg_sleep(0.004); END LOOP; END $$;""")
        super().__init__(server, "CALL measuring.watch();\n", holds="query LIKE 'CALL measuring.watch%'")

    def __enter__(self):
        self.server.watching = self
        return super().__enter__()

    def __exit__(self, *_):
        self.server.watching = None
        super().__exit__()


def workload(server):
    """Sessions that wait for one row, and short statements at a steady rate."""
    size = server.size
    holder = Statement(server, "BEGIN; UPDATE app.hot SET changes = changes + 1 WHERE id = 1; SELECT pg_sleep(86400);\n", holds=ASLEEP)
    waiting = Sessions(server, "BEGIN;\nUPDATE app.hot SET changes = changes + 1 WHERE id = 1;\nCOMMIT;", size["waiting"])
    steady = Sessions(server, f"\\set n random(1, {min(size['tables'], 100)})\nSELECT customer FROM app.t_:n WHERE id = 1;\n"
                      "\\set h random(2, 64)\nUPDATE app.hot SET changes = changes + 1 WHERE id = :h;", 8, rate=400)
    return holder, waiting, steady


def long_copy(server):
    """It computes all the time. A statement that only sleeps is no long request."""
    tables = ", ".join(f"app.t_{number} AS t{number}" for number in range(1, 13))
    return Statement(server, f"COPY (SELECT t1.id FROM {tables}) TO '/dev/null';\n", holds="query LIKE 'COPY (SELECT t1.id%' AND state = 'active'")


def many_parts(server, release):
    """A transaction with more parts than the server keeps at hand, and sessions that have to look up for each row whose part changed it."""
    if release >= 17:
        # From 17 on it keeps more of them if it has more memory. This is what it has without that.
        server.sql("ALTER SYSTEM SET subtransaction_buffers = 32;")
        server.restart()
        server.wait_until_ready()
    server.sql(f"CREATE TABLE IF NOT EXISTS app.parts AS SELECT i AS id, 0 AS changes FROM generate_series(1, {PARTS}) i; "
               "CREATE UNIQUE INDEX IF NOT EXISTS parts_id ON app.parts(id);")
    changes = Statement(server, f"BEGIN; DO $$ BEGIN FOR i IN 1..{PARTS} LOOP BEGIN UPDATE app.parts SET changes = 1 WHERE id = i; "
                        "EXCEPTION WHEN division_by_zero THEN RAISE; END; END LOOP; END $$; SELECT pg_sleep(86400);\n", holds=ASLEEP)
    looks = Sessions(server, f"SELECT count(*) FROM generate_series(1, 10000) a, generate_series(1, 10000) b, LATERAL (SELECT changes FROM app.parts "
                     f"WHERE id = (a * 7919 + b * 104729) % {PARTS} + 1 OFFSET 0) looked;", WAIT_FOR_PARTS)
    return changes, looks


class StoppedSubscription:
    """A subscription to another database of the same server. Its first row is there already, so its worker starts every 5 seconds and fails
    again. Other subscriptions fill ten of its tables, and sessions with an open transaction write to one each."""

    SOURCE, FILLED = "measured_source", 10

    def __init__(self, server):
        self.server = server
        self.writers = Sessions(server, f"BEGIN;\n\\set n :client_id % {server.size['tables'] - 1} + 2\nINSERT INTO app.t_:n (customer) VALUES (1);\n"
                                "\\sleep 86400 s\nCOMMIT;", server.size["waiting"])

    def subscribe(self, name, publication, *options):
        self.server.sql(f"CREATE SUBSCRIPTION {name} CONNECTION 'host=127.0.0.1 user=postgres dbname={self.SOURCE}' PUBLICATION {publication} "
                        f"WITH ({', '.join(('create_slot = false', 'copy_data = false', *options))});")

    def __enter__(self):
        server, size = self.server, self.server.size
        server.sql(f"CREATE DATABASE {self.SOURCE} TEMPLATE template0;")
        # A logical slot waits for the end of every transaction that has changed something, in whichever database.
        server.sql("\n".join(f"ROLLBACK PREPARED 'measured_{i}';" for i in range(size["prepared"])))
        server.sql(f"""CREATE SCHEMA app; DO $$ BEGIN FOR i IN 1..{size['tables']} LOOP
 EXECUTE format('CREATE TABLE app.t_%s (id int PRIMARY KEY, customer int NOT NULL)', i); IF i % 100 = 0 THEN COMMIT; END IF; END LOOP; END $$;
CREATE PUBLICATION all_of_them FOR ALL TABLES; CREATE PUBLICATION some_of_them FOR TABLE {', '.join(f'app.t_{i + 1}' for i in range(self.FILLED))};
SELECT pg_create_logical_replication_slot('stopped', 'pgoutput');""", database=self.SOURCE)
        server.prepare_transactions()
        for i in range(size["subscriptions"]):
            self.subscribe(f"filled_{i}", "some_of_them", "enabled = false", "slot_name = 'stopped'")
        self.subscribe("stopped", "all_of_them", "slot_name = 'stopped'")
        self.writers.__enter__()
        try:
            server.sql("INSERT INTO app.t_1 VALUES (1, 1);", database=self.SOURCE)
            counted = "SELECT count(*) FROM pg_stat_subscription_stats WHERE subname = 'stopped' AND apply_error_count > 0 AND confl_insert_exists > 0"
            server.wait_for(lambda: server.sql(counted) == "1", "the first error of the subscription")
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        self.writers.__exit__()
        self.server.sql("ALTER SUBSCRIPTION stopped DISABLE;")


def ask_about_cases(server, stage, reads, rounds, release):
    """The collector asks these questions while the trouble goes on."""
    def ask(read, on=server):
        stage("open_case", [read], rounds, polls=CASE_POLLS, on=on)
        if on is server:
            server.details(True)
            try:
                with Watch(server):
                    stage("detail", [read], 1, polls=CASE_POLLS)
            finally:
                server.details(False)

    if SUBTRANSACTIONS in reads:
        changes, looks = many_parts(server, release)
        with changes:
            # Only if a later transaction has ended does anybody have to look up the parts of this one.
            server.sql("UPDATE app.hot SET changes = changes + 1 WHERE id = 64;")
            with looks, Sessions(server, ASLEEP_SQL, server.size["sessions"]):
                time.sleep(SHORT_WAIT_SECONDS)
                ask(SUBTRANSACTIONS)
    with ExitStack() as others:
        others.enter_context(Sessions(server, ASLEEP_SQL, server.size["sessions"]))
        long = {CURRENT_WORK: server} if CURRENT_WORK in reads else {}
        if RECOVERY in reads:
            long[RECOVERY] = others.enter_context(Standby(server))
        for on in long.values():
            others.enter_context(long_copy(on))
        began = time.monotonic()
        if BLOCKING in reads:
            holder, waiting, _ = workload(server)
            with holder, waiting:
                time.sleep(SHORT_WAIT_SECONDS)
                ask(BLOCKING)
        for read, on in long.items():
            time.sleep(max(0, began + LONG_REQUEST_SECONDS - time.monotonic()))
            ask(read, on)
        if WRITERS in reads:
            with StoppedSubscription(server):
                ask(WRITERS)


def send_the_log(server):
    size = server.size
    for i in range(size["senders"]):
        subprocess.run(["docker", "exec", "-d", "-u", "postgres", server.name, "sh", "-c", f"mkdir -p /tmp/wal{i} && pg_receivewal -U postgres -D /tmp/wal{i} --slot=measured_{2 * i + 1}"
                        if 2 * i + 1 < size["slots"] else f"mkdir -p /tmp/wal{i} && pg_receivewal -U postgres -D /tmp/wal{i}"], check=True)


def change_of_a_table(server):
    """A migration that has changed a table and its sequence and doesn't commit."""
    return Statement(server, "BEGIN; ALTER TABLE app.t_1 ADD COLUMN later int; ALTER SEQUENCE app.t_1_id_seq INCREMENT 2; SELECT pg_sleep(86400);\n",
                     holds=ASLEEP)


def places_for_locks(size):
    """https://www.postgresql.org/docs/current/runtime-config-locks.html. The server has more only while it has memory to spare."""
    return 64 * (size["connections"] + size["prepared"])


class Crowded:
    """Somebody has nearly all places for locks, and a session beside the reads takes and leaves some of the last ones all the time. It may
    not fail because of a read."""

    def __init__(self, server, stage):
        self.server = server
        most = server.places_left() - PLACES_LEFT
        self.holder = {
            "locks_nearly_all_taken": lambda: Statement(server, f"BEGIN; SELECT count(pg_advisory_xact_lock(n)) FROM generate_series(1, {most}) n; "
                                                        "SELECT pg_sleep(86400);\n", holds=ASLEEP),
            "locks_fill_up": lambda: Statement(server, f"CALL measuring.fill({most});\n", holds="query LIKE 'CALL measuring.fill%'"),
        }[stage]()
        self.beside = Sessions(server, f"BEGIN;\nSELECT {BESIDE_THE_READS} count(pg_advisory_xact_lock(-1000 * (:client_id + 1) - n)) FROM generate_series(1, {LOCKS_BESIDE}) n;\nCOMMIT;",
                               1, rate=1000)

    def __enter__(self):
        self.holder.__enter__()
        try:
            if self.holder.holds == ASLEEP and not self.server.has_no_place_for(2 * PLACES_LEFT):
                raise RuntimeError("the server still has places for locks, so this stage would prove nothing")
            self.beside.__enter__()
        except BaseException:
            self.holder.__exit__()
            raise
        self.server.locked_before = 0
        return self

    def __exit__(self, *_):
        self.server.locked_before = None
        self.beside.__exit__()
        self.holder.__exit__()


def per_call(before, after):
    calls, took = (later - earlier for earlier, later in zip(before, after))
    return round(took / max(calls, 1), 4)


def measure(server, harness, reads, rounds, release, limits, keep, locks_only=False):
    """All stages of one size, or only the last ones. `limits` says how many locks each read may have at once."""
    found = {}
    now = time.time()
    window = [time.strftime("%Y-%m-%dT%H:%M:00Z", time.gmtime(at)) for at in (now - 3600, now)]

    def stage(name, some, times, on=server, polls=0):
        there = planted(server.size | {"costliest": server.costliest}, release, name)
        if LOG_READ in some:
            on.fail_once()
        connection = {"engine": "postgres", "port": on.port, "database": DATABASE, "user": READER, "case_polls": polls, "options": {
            "sslmode": "disable",
            "culprit_aggregate_freshness": json.dumps([{"schema": "app", "view": view, "max_lag_minutes": 60} for view in LATE_VIEWS])}}
        for read, runs in read_cost.send(on, harness, connection, some, times, window, there).items():
            read_cost.too_many_locks(read, runs, limits)
            if name in CROWDED:
                crowding(runs)
            found.setdefault(read, {})[name] = runs
            print(read_cost.told(name, read, runs), flush=True)
        keep(found)

    def ordinary():
        if TIMESCALE in reads:
            stage(WITHOUT_MEMBERSHIP, [TIMESCALE], 1)
            # Only a member sees every run, and only then each of them has its cost.
            server.as_the_guide_says(membership(release))
            server.sql(f"REVOKE SELECT ON {RUNS} FROM PUBLIC;")
            try:
                # The rights of the role that it belongs to could still show it the history.
                server.reader_may_read(RUNS, False)
                stage(WITHOUT_HISTORY, [TIMESCALE], rounds)
            finally:
                server.sql(f"GRANT SELECT ON {RUNS} TO PUBLIC;")
            server.reader_may_read(RUNS, True)
        for read in reads:
            # After a restart the server has no page in its own memory. The machine's cache of its files stays.
            server.restart()
            server.wait_until_ready()
            stage("cold", [read], 1)
        if server.size.get("standby"):
            with Standby(server) as standby, Sessions(standby, ASLEEP_SQL, server.size["sessions"]):
                stage("standby", reads, rounds, on=standby)
        with Sessions(server, ASLEEP_SQL, server.size["sessions"]):
            stage("quiet", reads, rounds)
            send_the_log(server)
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
        return {"cpu_percent_without_reads": round(busy), "steady_statement_ms": workload_took}

    questions, reads = [read for read in reads if read in QUESTIONS], [read for read in reads if read not in QUESTIONS]
    if LOG_READ in reads:
        server.fill_the_log()
    more = ordinary() if reads and not locks_only else {}
    if questions and not locks_only:
        ask_about_cases(server, stage, questions, rounds, release)
    # The last ones, because the server is never the same again after them, see `places_left`.
    for name in CROWDED if reads else ():
        with Crowded(server, name):
            stage(name, reads, 3)
    return more | {"reads": found}


def rehearse(image, reads, locks_only=False):
    """All stages of a small server without a read. Every read has the same ones, so one of them is enough. Each question has its own."""
    with Server(image, SIZES["small"] | {"standby": True}) as server:
        server.grow()
        server.nobody_costs_nothing()
        release = server.major()
        played = [read for read in reads if read not in QUESTIONS][:1] + [read for read in reads if FIRST_RELEASE.get(read, 99) <= release]
        measure(server, None, [*dict.fromkeys(played)], 1, release, {}, lambda *_: None, locks_only)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("output", type=Path)
    images = parser.add_mutually_exclusive_group()
    images.add_argument("--image", default=IMAGE)
    images.add_argument("--timescale", dest="image", action="store_const", const=timescale_image(), help="with TimescaleDB, and only its read")
    parser.add_argument("--sizes", type=lambda text: text.split(","), help="only these. Without it, all that this server has")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--reads", type=lambda text: text.split(","), help="only these. Without it, all that a schedule could send and all that an incident asks")
    parser.add_argument("--memory-gb", type=int, help="of the container at every size, instead of its own")
    parser.add_argument("--record", action="store_true", help="write the worst numbers to the file of this release")
    parser.add_argument("--record-only", action="store_true", help="do that with an OUTPUT.json that is there already")
    parser.add_argument("--locks-only", action="store_true", help="only the stages in which the server has few places for locks. They give no numbers to record")
    parser.add_argument("--harness", help="the built test program of culprit-workspace")
    chosen = parser.parse_args()
    sizes = SIZES_OF_TIMESCALE if "timescale" in chosen.image else SIZES
    chosen.sizes = chosen.sizes or list(sizes)
    if unknown := set(chosen.sizes) - set(sizes):
        parser.error(f"no such size: {', '.join(sorted(unknown))}")
    if chosen.locks_only and (chosen.record or chosen.record_only or "timescale" in chosen.image):
        parser.error("--locks-only has nothing to record, and TimescaleDB's read needs the other stages before it")
    if chosen.record_only:
        result = json.loads(chosen.output.read_text())
    else:
        reads = chosen.reads or [TIMESCALE] if "timescale" in chosen.image else chosen.reads or [*READS, *QUESTIONS]
        read_cost.expect_something(reads, planted(SIZES["small"], 18, "quiet"))
        harness = read_cost.rehearsed(chosen.harness, lambda: rehearse(chosen.image, reads, chosen.locks_only))
        result = {"image": chosen.image, "measured_on": time.strftime("%Y-%m-%d"), "emulated_cpu": False,
                  "budget": read_cost.BUDGET, "sizes": {}}
        for name in chosen.sizes:
            size = sizes[name] | ({"memory_gb": chosen.memory_gb} if chosen.memory_gb else {})
            started = time.monotonic()
            with Server(chosen.image, size) as server:
                result["server"] = server.sql("SHOW server_version")
                result["release"] = server.major()
                reads = [read for read in reads if FIRST_RELEASE.get(read, 0) <= result["release"]]
                result.setdefault("statements", read_cost.fingerprints(PACKAGE, result["release"], reads))
                server.grow()
                print(f"{name}: grown in {time.monotonic() - started:.0f} s", flush=True)
                server.nobody_costs_nothing()

                def keep(found, more=None):
                    result["sizes"][name] = {"size": size, "reads": found, **(more or {})}
                    chosen.output.write_text(json.dumps(result, indent=1) + "\n")

                limits = read_cost.lock_limits(PACKAGE, result["release"], places_for_locks(size))
                measured = measure(server, harness, reads, chosen.rounds, result["release"], limits, keep, chosen.locks_only)
                keep(measured.pop("reads"), measured)
            print(f"{name}: measured after {time.monotonic() - started:.0f} s", flush=True)
        result["asked"] = sorted(reads)
        chosen.output.write_text(json.dumps(result, indent=1) + "\n")
    if chosen.record or chosen.record_only:
        read_cost.record(result, RECORDS / f"{result['release']}.json")
    # Every read has had its turn by now, and the numbers of the others are written.
    if lost := (read_cost.faults_beside if chosen.locks_only else read_cost.without_answer)(result["asked"], result):
        sys.exit("no numbers for:\n" + "\n".join(lost))


if __name__ == "__main__":
    sys.exit(main())
