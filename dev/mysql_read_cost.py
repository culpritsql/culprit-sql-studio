#!/usr/bin/env python3
"""Measure what each read of MySQL and MariaDB costs the server, at several sizes, on a disposable server of its own.

usage: python3 -B dev/mysql_read_cost.py OUTPUT.json [--image mysql:8.4] [--sizes small,medium,large,sequences,cluster,group]
       [--rounds 5] [--reads ID,...] [--memory-gb N] [--record]
       python3 -B dev/mysql_read_cost.py OUTPUT.json --record-only

The numbers are the server's own. The Performance Schema counts for each login how long its statements took, how many rows they looked
at, and which temporary tables they made. The processor time comes from there too on MySQL, and from `userstat` on MariaDB. Neither has
what it takes to open a connection. One stage lists the locks on tables that a read holds, and its dearest statements. `--record` writes
the worst numbers to the file of this release, and `--record-only` does that later from an OUTPUT.json, on a machine without Docker.

The sizes with `answers` also keep what the server itself says to each statement of a read, before the troubles and with them. A test
that needs a real answer finds it there. All names in it are the script's own.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import secrets
import socket
import statistics
import subprocess
import sys
import threading
import time
from xml.etree import ElementTree

import read_cost
from read_cost import Planted

IMAGE = "mysql:8.4"
# The other sessions come from this image for every server, because MySQL's own images don't have such a client.
OTHERS_IMAGE, OTHERS_PROGRAM = "mariadb:11.8", "mariadb-slap"
PACKAGE = "culprit-mysql-knowledge"
KNOWLEDGE = read_cost.ROOT / "crates/engines/mysql/knowledge/src"
RECORDS = KNOWLEDGE / "reads/capture/recipes/measured_cost"
READER, DATABASE = "culprit_reader", "measured"
# The image lets the server write there, and it isn't the data directory, which has to be empty at the first start.
ERROR_LOG = "/var/lib/mysql-files/measured.err"
# The reads that a schedule can send without the name of a session, a member or a statement.
READS = ("mysql.activity", "mysql.deadlock-history", "mysql.statement-counters", "mysql.operational", "mysql.replication", "mysql.settings",
         "mysql.tables", "mysql.indexes", "mysql.sequences")
# Those that only one of the two products has.
OWN_READS = {"mysql": ("mysql.native-failures", "mysql.group-replication"), "mariadb": ("mariadb.galera", "mariadb.thread-pool")}
# These need the name of a session or a member, so the collector asks them about an open incident. The script makes the trouble.
QUESTIONS = ("mysql.blocking", "mysql.metadata-lock-context", "mysql.current-request-work", "mysql.replica-writers")
GROUP_READS = ("mysql.group-replication", "mysql.group-member-log")
# Only where several members take writes can one lose against another.
CONFLICTS = "mysql.conflict-losers"
# These look into files. All others only ask what the server has in its memory anyway.
CATALOGS = ("mysql.tables", "mysql.indexes", "mysql.sequences")
# `digests` are the statements that the server knows apart, and `places` how many it has room for. By default it's 10,000 or fewer. Each
# table has a column that counts by itself. `log` is the number of lines in the error log. The last two sizes are for what needs other
# options of the server, and for its reads only. MariaDB is one member of a Galera cluster there and has a pool of threads, and MySQL is
# one of three members of a group. `logins` have changed rows, because the server counts that for each. With 1,000 of them and as many
# sessions, the question about them reaches its time limit.
SIZES = {
    "small": dict(tables=100, digests=500, places=10000, sessions=20, others=100, waiting=4, connections=151, channels=2, log=200, memory_gb=4, logins=20, answers=True),
    "medium": dict(tables=2000, digests=9000, places=10000, sessions=200, others=1000, waiting=40, connections=1500, channels=6, log=5000, memory_gb=4, logins=200),
    "large": dict(tables=10000, digests=45000, places=50000, sessions=1000, others=4000, waiting=200, connections=5500, channels=30, log=30000, memory_gb=8, logins=200),
    "sequences": dict(tables=20000, digests=500, places=10000, sessions=20, others=100, waiting=4, connections=151, channels=0, log=200, memory_gb=4, logins=20),
    "cluster": dict(tables=100, digests=500, places=10000, sessions=1000, waiting=200, connections=1500, channels=0, log=200, memory_gb=8, logins=200,
                    groups=128, product="mariadb", reads=(*OWN_READS["mariadb"], CONFLICTS), answers=True),
    "group": dict(tables=100, digests=500, places=10000, sessions=20, waiting=4, connections=151, channels=0, log=30000, memory_gb=4, logins=1000,
                  members=3, product="mysql", reads=(*GROUP_READS, CONFLICTS), answers=True),
}
# A request that runs this long opens an incident by itself.
LONG_REQUEST_SECONDS = 310
# After this time everybody sees who has a row and who waits for it.
SHORT_WAIT_SECONDS = 15
# The stages in which other sessions work and wait, and those before the script has made its troubles and opened its sessions.
BUSY, EARLY = ("beside", "detail"), ("cold", "before")
# The same question can be about a row or about a table. The server answers it from different lists.
TABLE_CASE = "table_case"
# A trouble that lasts shows in the first look, or a minute later. A group needs three lists before it lacks a member.
CASE_POLLS, GROUP_POLLS = 2, 4
# One trouble behind each list that has no room for everything, last by its name and by its number. Nobody may miss it.
FULL_TABLE, FIRST_NUMBER, LAST_NUMBERS = "z_last", 100, 254
ONLY_ONCE = "MY-012899"
# More than the ten new ones from which on an incident opens, and more than the tenth of an hour for a heavy statement.
FAILED_RUNS, REFUSED = 12, 12
HEAVY_RUNS, HEAVY_SECONDS = 8, 50
# Each of them takes nothing.
STOPPED_CLIENTS = 25
# A poll only asks who waits for a client once a request has run for 50 seconds. Every poll after that asks.
STOPPED_SECONDS = 52
# Enough polls that somebody else connects while the server lists its sessions, and as long without a poll.
POLLS_BESIDE_OTHERS, SECONDS_WITHOUT_POLLS = 20, 10
# Somebody new comes at most this often. A connection that ended keeps its port for a minute, and a Linux machine has 28,232 of them. Without a
# pause all were taken after half a minute, and Docker closed each new connection before it reached the server. From half of them on, looking
# for a free port already took longer than the server's greeting. Now somebody comes at most 200 times a second, so 12,000 times a minute.
# Each size opens 5,300 connections on MariaDB 10.11 and 6,250 on MySQL 8.4, within half a minute.
SECONDS_BETWEEN_NEWCOMERS = 0.005
# What MySQL and MariaDB call it while a statement sends its rows.
SENDS_ROWS = ("Sending to client", "Writing to net")
# The server may keep so many old row versions. It only looks for whoever keeps them when there are more.
KEPT_VERSIONS = 100
# Between the statements of a read, and as much as anybody needs of each answer.
NEXT_STATEMENT, KEPT_ROWS, KEPT_CHARACTERS = "next_statement", 40, 20_000
STALLED_QUEUE = 6
OPEN_FILES = ("--ulimit", "nofile=65536:65536")
# So many connections may wait at once until the server takes them. The other sessions all come in the same moment, and MariaDB has room for 900 at
# most by itself. Linux drops whatever comes on top, and a client whose last packet it dropped waits for a greeting that never comes: with 4,000 of
# them, some were still missing after five minutes.
ROOM_TO_CONNECT = 8192
# A migration holds so many tables for itself while it waits for one more.
RENAMED = 20
# Whoever changes a row or adds a column to a table doesn't wait for one of these.
WEAK_LOCKS = ("INTENTION_EXCLUSIVE", "SHARED", "SHARED_HIGH_PRIO", "SHARED_READ")
FILE_WAITS = "performance_schema.events_waits_summary_by_account_by_event_name"
# What the whole server counted, so it's only about a read while nothing else runs.
SERVER_COUNTERS = {"Innodb_buffer_pool_read_requests": "logical_reads", "Innodb_buffer_pool_reads": "physical_reads", "Innodb_os_log_written": "log_bytes",
                   "Opened_tables": "tables_opened"}


def planted(size, stage, product="mysql"):
    """What each read has to show in a stage, because this script put it there. A list of sessions or statements that has no room for all
    of them says so."""
    busy, changing = stage in BUSY, stage == "waits_for_a_change"
    # Migrations have some of the tables locked then, and nobody can open those.
    tables, used = size["tables"] - changing * (1 + RENAMED), min(size["tables"], size["digests"])
    names, rows_with, bodies = read_cost.names, read_cost.rows_with, read_cost.bodies
    sessions = lambda fits: lambda records: len({record["data"]["key"]["session"]["id"] for record in records if fits(record["data"])})
    # Nobody else here has a transaction for so long.
    holds = lambda session: not session["waiting_on_lock"] and int(session["transaction_age_ms"] or 0) > 10_000
    waits = lambda session: session["waiting_on_lock"]
    runs_alone = lambda session: not session["idle"] and session["transaction_age_ms"] is None
    # It has opened a transaction and does nothing. That's who keeps the server from cleaning up.
    left_open = lambda session: session["idle"] and session["transaction_age_ms"] is not None
    # Culprit asks for these two only if somebody waits for its client.
    part = lambda session, name: session.get(name) or {}
    stopped = lambda session: (part(session, "wait").get("native_type") in SENDS_ROWS and bool(part(session, "client").get("application"))
                               and part(session, "request_counters").get("rows_sent") is not None)
    crowd, asked, late = stage == "open_transactions", int(stage in ("open_case", "detail", TABLE_CASE)), int(stage not in EARLY)
    members = size.get("members", 0)
    activity, digests = "mysql-current-activity", "performance_schema.events_statements_summary_by_digest"
    return {
        "mysql.activity": [
            Planted(activity, STOPPED_CLIENTS if stage == "stopped_clients" else late * size["sessions"] + busy * (size["waiting"] + 1), "sessions", sessions(lambda _: True)),
            Planted(activity, busy * size["waiting"], "sessions that wait", sessions(waits)),
            Planted(activity, int(busy), "session that waits", sessions(waits), even_if_cut=True),
            Planted(activity, int(busy), "session that has the row", sessions(holds), even_if_cut=True),
            Planted(activity, int(crowd), "long statement without a transaction", sessions(runs_alone), even_if_cut=True),
            Planted(activity, int(crowd), "session that left a transaction open", sessions(left_open), even_if_cut=True),
            Planted(activity, STOPPED_CLIENTS * (stage == "stopped_clients"), "clients that take no rows, with their application and the rows sent", sessions(stopped))],
        "mysql.deadlock-history": [Planted("the latest deadlock", 1, "deadlock", lambda records: sum(record["stream"] == "deadlock-events" for record in records))],
        "mysql.statement-counters": [
            Planted(digests, size["digests"], "statements", lambda records: max((found["statements"] for found in bodies(records, "statement-population")), default=0)),
            Planted(digests, 100, "statements with their counters", lambda records: sum(len(block["statements"]) for block in bodies(records, "statement-counter-block"))),
            Planted(digests, late, "statement that always fails", lambda records: sum(map(always_fails, bodies(records, "statement-counter-block"))), even_if_cut=True),
            Planted(digests, late, "heavy statement", lambda records: sum(map(is_heavy, bodies(records, "statement-counter-block"))), even_if_cut=True)],
        "mysql.operational": [
            Planted("global-status", 1), Planted("information_schema.innodb_metrics", 1), Planted("performance_schema.file_summary_by_instance", 1),
            Planted("performance_schema.table_io_waits_summary_by_table", used, "used tables"),
            Planted("connections-by-client", late, "login with the most connections", rows_with("connections-by-client", '"login": "idle"'), even_if_cut=True),
            Planted("oldest-read-view", int(crowd), "session that holds up the purge", rows_with("oldest-read-view", '"login": "root".*"surely": "1"'), even_if_cut=True)],
        "mysql.replication": [Planted("replication-channels", size["channels"], "channels")],
        # Those that the script sets itself.
        "mysql.settings": [Planted("global-variables", 4, "settings", names(r'"(?:max_connections|innodb_buffer_pool_size|innodb_flush_log_at_trx_commit|'
                                                                          r'performance_schema_digests_size)"'))],
        "mysql.tables": [Planted("information_schema.tables", tables, "tables", names(r"\bt_\d+\b"))],
        # The key of each table, and one more.
        "mysql.indexes": [Planted("information_schema.statistics", 2 * tables, "indexes", rows_with(None, r"\bt_\d+\b"))],
        # The script put 20 rows into each table. The full one fills up only after the server has kept its earlier number for others. MySQL's
        # list begins with the fullest columns, so even a cut one has it. MariaDB gives its list in parts, by the names of the tables. A cut
        # one can end before the full column, so there only a complete one has to show it.
        "mysql.sequences": [Planted("information_schema.tables", tables, "columns", names(r"\bt_\d+\b")),
                            Planted("information_schema.tables", tables, "columns with their value", rows_with(None, r'"2[01]"'), value=True),
                            Planted("information_schema.tables", late, "nearly full column", rows_with(None, rf"\b{FULL_TABLE}\b.*\b{LAST_NUMBERS}\b"),
                                    even_if_cut=product == "mysql")],
        # Every third line that the script wrote is an error, and one of them is there only once, before many others.
        "mysql.native-failures": [Planted("native failures", 20, "errors", rows_with(None, "MY-013183"), even_if_cut=True),
                                  Planted("native failures", 1, "error that is there once", rows_with(None, ONLY_ONCE), even_if_cut=True)],
        "mysql.group-replication": [Planted("group-replication-members", max(0, members - (stage == "after_one_left")), "members")],
        # Whoever locks a table has no open transaction, but nobody else in this answer doesn't wait.
        "mysql.blocking": [Planted("mysql-blocking", asked, "session that is in the way", sessions(lambda session: not waits(session)), even_if_cut=True),
                           Planted("mysql-blocking", asked, "session that waits", sessions(waits), even_if_cut=True)],
        "mysql.metadata-lock-context": [Planted("mysql-metadata-lock-context", 2 * asked, "sessions at the locked table", sessions(lambda _: True))],
        "mysql.current-request-work": [Planted("mysql-current-request-work", asked, "request")],
        # Those with the most rows come first, and the answer says so if it has no room for more.
        "mysql.replica-writers": [Planted("mysql-replica-writers", asked, "login that changed rows", rows_with(None, r'"app_\d+"'), even_if_cut=True)],
        CONFLICTS: [Planted("mysql-conflict-losers", asked, "login that had to give up a change", rows_with(None, r'"app_\d+"'), even_if_cut=True)],
        "mysql.group-member-log": [Planted("mysql-group-member-log", int(stage == "open_case"), "member that left", rows_with(None, '"removed"'))],
        "mariadb.galera": [Planted("mariadb-galera", int("groups" in size), "member")],
        # A group that takes its work isn't in the list.
        "mariadb.thread-pool": [Planted("information_schema.thread_pool_groups", int(stage == "stalled"), "stalled group", even_if_cut=True),
                                Planted("thread-pool-sessions", int(stage == "stalled"), "session that computes in it")],
    }


def source_text(file, name):
    """The text of a constant of Culprit, so that the script measures what Culprit sends."""
    return re.search(rf'pub const {name}: &str =\s*"([^"]+)";', (KNOWLEDGE / file).read_text(encoding="utf-8"))[1]


def own_session():
    return source_text("reads/session.rs", "OWN_SESSION")


def with_totals(block, fits):
    """How many statements of a block have such totals, by the names of the counters."""
    names = [counter["key"]["kind"] for counter in block["totals"]]
    return sum(fits(dict(zip(names, numbers))) for _, _, _, numbers, *_ in block["statements"])


def always_fails(block):
    """The statement that the script let fail so often, and in each of its runs."""
    return with_totals(block, lambda totals: totals.get("executions") == totals.get("errors") == FAILED_RUNS)


def is_heavy(block):
    """The statement that took so much time in a few runs. The server counts it in picoseconds."""
    return with_totals(block, lambda totals: totals.get("executions") == HEAVY_RUNS and int(totals.get("duration") or 0) >= HEAVY_RUNS * HEAVY_SECONDS * 1e12)


def product_of(image):
    return "mariadb" if "mariadb" in image else "mysql"


def release_of(version):
    """The name of the file with the numbers of a release, as the test beside it has it."""
    return f"{product_of(version.lower())}-{'.'.join(version.split('.')[:2])}"


def table(text):
    """The rows of an answer of the client, by the names of its columns."""
    head, *rows = [line.split("\t") for line in text.splitlines()] or [[]]
    return [{name.upper(): None if value == "NULL" else value for name, value in zip(head, row, strict=True)} for row in rows]


def result_sets(text):
    """Every result set in the XML of the client: the rows with their values by name."""
    name_of_nil = "{http://www.w3.org/2001/XMLSchema-instance}nil"
    # A value can have characters that XML doesn't know.
    documents = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "?", text).split('<?xml version="1.0"?>')[1:]
    value = lambda field: None if field.get(name_of_nil) == "true" else (field.text or "")[:KEPT_CHARACTERS]
    return [[{field.get("name"): value(field) for field in row} for row in ElementTree.fromstring(document.strip())] for document in documents]


def column_types(text):
    """The columns of every result set, as the client lists them before its rows: the name, the type and what else the server says."""
    sets = []
    for number, name, kind, flags in re.findall(r"^Field +(\d+): +`(.*)`\n(?:(?!Field ).*\n)*?Type: +(\w+).*\n(?:(?!Field ).*\n)*?Flags: *(.*?) *$", text, re.M):
        if number == "1":
            sets.append([])
        sets[-1].append([name, kind, flags])
    return sets


def read_answers(rows, types, blocks, redacted):
    """What belongs to each block of statements. A line of the script's own stands before each of them."""
    found = [[] for _ in range(blocks)]
    here = None
    for columns, answer in zip(column_types(types), result_sets(redacted(rows)), strict=True):
        if [name for name, *_ in columns] == [NEXT_STATEMENT]:
            here = found[int(answer[0][NEXT_STATEMENT])]
        else:
            here.append({"columns": columns, "rows": answer[:KEPT_ROWS], "all_rows": len(answer)})
    return [{"answers": answers} for answers in found]


def from_statements(rows):
    """What the statements of one read cost together. The server counts times in picoseconds."""
    total = lambda field: sum(int(row.get(field) or 0) for row in rows)
    most = lambda field: max((int(row.get(field) or 0) for row in rows), default=0)
    numbers = {"statements": total("COUNT_STAR"), "duration_ms": round(total("SUM_TIMER_WAIT") / 1e9), "slowest_ms": round(most("MAX_TIMER_WAIT") / 1e9),
               "lock_ms": round(total("SUM_LOCK_TIME") / 1e9), "rows_examined": total("SUM_ROWS_EXAMINED"), "rows_sent": total("SUM_ROWS_SENT"),
               "temp_tables": total("SUM_CREATED_TMP_TABLES"), "disk_temp_tables": total("SUM_CREATED_TMP_DISK_TABLES"),
               "sorted_rows": total("SUM_SORT_ROWS")}
    if any("SUM_CPU_TIME" in row for row in rows):
        numbers["cpu_ms"] = round(total("SUM_CPU_TIME") / 1e9)
    if any("MAX_TOTAL_MEMORY" in row for row in rows):
        numbers["session_kb"] = most("MAX_TOTAL_MEMORY") // 1024
    return numbers


def without_tags(statement):
    """The beginning of a statement, without the comments that the collector puts before it."""
    return re.sub(r"\s+", " ", re.sub(r"/\*.*?\*/", " ", statement)).strip()[:160]


def told(name, read, runs):
    """One line for people about a read in one stage."""
    most = lambda field: max(run["used"].get(field) or 0 for run in runs)
    without = sorted({reason for reason in map(read_cost.why_not, runs) if reason})
    rows = "/".join(map(str, sorted({run.get("rows", 0) for run in runs})))
    # What a read costs without a page in the server's memory is often the wait of one statement.
    dearest = max((one for run in runs for one in run["used"].get("dearest", ())), key=lambda one: one[1], default=None) if name == "cold" else None
    return (f"  {name}: {read}: {most('cpu_ms')} ms of processor, {most('duration_ms')} ms, {most('file_ms')} of them for files, slowest statement {most('slowest_ms')} ms, "
            f"{most('rows_examined')} rows "
            f"looked at, {most('disk_temp_tables')} temporary tables on disk, {rows} records" + (f", NO ANSWER: {'; '.join(without)}" if without else "")
            + (f", not all of {', '.join(lost)}" if (lost := read_cost.incomplete(runs)) else "")
            + (f"\n    {dearest[1]} ms: {dearest[0]}" if dearest else ""))


def log_lines(count, now):
    """Older lines of an error log, as MySQL writes them. It reads them again when it starts."""
    kinds = ("[Warning] [MY-010055] [Server] IP address '10.0.0.1' could not be resolved: Name or service not known",
             "[Note] [MY-010914] [Server] Aborted connection 12 to db: 'measured' user: 'nobody' host: '10.0.0.1' (Got an error reading communication packets).",
             "[ERROR] [MY-013183] [InnoDB] Assertion failure: measured.cc:1 thread 1")
    once = f"[ERROR] [{ONLY_ONCE}] [InnoDB] Operating system error number 28 in a file operation."
    at = lambda line: time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now - (count - line)))
    # The server keeps the newest 5 MB. This one is among them, and three quarters of the others are newer.
    return "".join(f"{at(line)}.{line % 1000000:06d}Z {line % 900} {once if line == count // 4 else kinds[line % len(kinds)]}\n" for line in range(count))


def without_program(done):
    """Docker's own way to say that a container doesn't have the program that it should start."""
    return done.returncode in (126, 127)


def while_it_runs(container, answers):
    """Asks until there is an answer, but not after the container has ended by itself."""
    def asks():
        if answers():
            return True
        state = subprocess.run(["docker", "inspect", "--format", "{{.State.Running}}", container], check=False, capture_output=True, text=True)
        if state.stdout.strip() != "true":
            raise RuntimeError(f"{container} has ended by itself")
        return False

    return asks


def galera_image(image):
    """The image, or its variant that brings the library of Galera along, and where the library is."""
    for candidate in (image, f"{image}-ubi"):
        found = subprocess.run(["docker", "run", "--rm", "--entrypoint", "sh", candidate, "-c", "find /usr -name libgalera_smm.so | head -1"],
                               check=False, capture_output=True, text=True).stdout.strip()
        if found:
            return candidate, found
    raise RuntimeError(f"neither {image} nor its variant has the library of Galera")


class Server(read_cost.Container):
    def __init__(self, image, size):
        # The password of a login that copies changes may have 32 characters at most.
        super().__init__(memory_gb=size["memory_gb"], password=f"Cost!{secrets.token_hex(10)}Aa9")
        self.image, self.size, self.product = image, size, product_of(image)
        self.reader_password = f"Cost!{secrets.token_hex(16)}Aa9"
        self.secrets.append(self.reader_password)
        self.program = "mariadb" if self.product == "mariadb" else "mysql"
        # Whether nothing but the reads runs, and whether the stage lists statements and locks.
        self.alone, self.listing, self.watching, self.before = False, False, False, {}
        self.has_to_be_there = None
        # Since when the server's own log has every statement of the latest run, or nothing while it doesn't log.
        self.logging, self.counting_since = False, None

    def options(self):
        size = self.size
        # A connection that ends before its login counts as an error of the client, and after a hundred of them the server refuses its address.
        options = {"max-connect-errors": 1000000, "performance-schema": "ON", "performance-schema-instrument": "wait/lock/metadata/sql/mdl=ON", "performance-schema-digests-size": size["places"],
                   "performance-schema-consumer-events-statements-current": "ON",
                   "max-connections": size["connections"], "back-log": ROOM_TO_CONNECT, "innodb-buffer-pool-size": "1G", "innodb-flush-log-at-trx-commit": 2, "server-id": 1}
        if self.product == "mysql":
            options |= {"log-error": ERROR_LOG, "log-error-verbosity": 3, "performance-schema-consumer-events-statements-cpu": "ON"}
        else:
            options |= {"userstat": "ON"}
        if size.get("members"):
            words = [*Group.options(1), *(f"--{name}={value}" for name, value in options.items())]
        else:
            words = ["--skip-log-bin", *(f"--{name}={value}" for name, value in options.items())]
        if groups := size.get("groups"):
            self.image, self.library = galera_image(self.image)
            print(f"the cluster runs in {self.image}", flush=True)
            words += ["--thread-handling=pool-of-threads", f"--thread-pool-size={groups}", *ClusterMember.options(self.library), "--wsrep-cluster-address=gcomm://", "--wsrep-new-cluster"]
        return words

    def start(self):
        self.run(self.image, *self.options(), port=3306, environment={"MYSQL_ROOT_PASSWORD": self.password, "MYSQL_DATABASE": DATABASE},
                 options=("--stop-timeout", "120", "--sysctl", f"net.core.somaxconn={ROOM_TO_CONNECT}", *OPEN_FILES))

    def wait_until_ready(self):
        # While the image prepares its data, the server only listens on its socket.
        try:
            self.wait_for(while_it_runs(self.name, self.answers), self.product)
        except (RuntimeError, TimeoutError):
            self.show(["docker", "logs", "--tail", "40", self.name], ["docker", "exec", self.name, "tail", "-n", "40", ERROR_LOG])
            raise
        self.port = self.published(3306)

    def answers(self):
        done = self.client("SELECT 1;")
        if without_program(done):
            raise RuntimeError(f"{self.image} can't start {self.program}: {self.redacted(done.stderr)}")
        return done.returncode == 0

    def show(self, *commands):
        """What these say, for whoever reads why a run stopped."""
        for command in commands:
            said = subprocess.run(command, check=False, capture_output=True, text=True)
            print(self.redacted(said.stdout + said.stderr), flush=True)

    def client(self, text, *options, password=None):
        """Send SQL with the server's own client. The password comes through the environment."""
        command = ["docker", "exec", "-i", "-e", "MYSQL_PWD", self.name, self.program, "--protocol=TCP",
                   "--host=127.0.0.1", "--user=root", "--batch", "--default-character-set=utf8mb4", *options, DATABASE]
        # A value of a table can have bytes that are no text.
        return subprocess.run(command, input=text, capture_output=True, text=True, errors="backslashreplace", env={**os.environ, "MYSQL_PWD": password or self.password})

    def sql(self, text, *options):
        done = self.client(text, *options)
        if done.returncode:
            raise RuntimeError(f"SQL failed: {self.redacted(done.stderr)[-2000:]}")
        return done.stdout

    def table(self, query):
        return table(self.sql(query))

    def number(self, query):
        return int(self.sql(query, "--skip-column-names").strip())

    def many(self, statements):
        """Send many short statements through several sessions, in any order."""
        parts = [statements[part::read_cost.PROCESSORS] for part in range(read_cost.PROCESSORS)]
        with ThreadPoolExecutor(len(parts)) as sessions:
            for _ in sessions.map(lambda part: self.sql("\n".join(part)) if part else None, parts):
                pass

    def let_the_reader_in(self):
        """The login gets what the guide gives it. Another one would show what nobody has."""
        guide = read_cost.guide_sql(self.product)[0]
        for theirs, ours in (("<strong-password>", self.reader_password), ("`shop`", f"`{DATABASE}`")):
            if theirs not in guide:
                raise RuntimeError(f"the guide of {self.product} doesn't have {theirs} any more")
            guide = guide.replace(theirs, ours)
        self.sql(guide)

    def prepare(self):
        """The login of the reads, others beside it with the rights that their statements need, and the rows that they want."""
        if self.size.get("members"):
            Group(self).forget(1)
        self.let_the_reader_in()
        self.sql("\n".join(f"CREATE USER '{name}'@'%' IDENTIFIED BY '{self.password}'; GRANT SELECT, UPDATE ON {DATABASE}.* TO '{name}'@'%';"
                           for name in ("idle", "waiter", "worker")) + f"""
CREATE TABLE hot(id INT PRIMARY KEY, changes INT NOT NULL);
INSERT INTO hot VALUES {', '.join(f'({row}, 0)' for row in range(1, 65))};
SET GLOBAL innodb_lock_wait_timeout = 1000000;""")
        # Growing takes minutes, so a program that is missing or a login that fails shows before it.
        with Sessions(self, "idle", "SELECT SLEEP(86400)", 1):
            pass

    def grow(self):
        """Bring the files of the server to their size. What it has only in its memory comes after the last restart."""
        rows = ", ".join(f"({row}, {row % 4})" for row in range(1, 21))
        self.many([f"CREATE TABLE t_{i} (id INT AUTO_INCREMENT PRIMARY KEY, customer INT NOT NULL, state SMALLINT, note VARCHAR(100) DEFAULT 'none', "
                   f"KEY (customer, state)); INSERT INTO t_{i} (customer, state) VALUES {rows};" for i in range(1, self.size["tables"] + 1)])
        self.sql(f"CREATE TABLE {FULL_TABLE}(id TINYINT UNSIGNED AUTO_INCREMENT PRIMARY KEY); INSERT INTO {FULL_TABLE} VALUES ({FIRST_NUMBER});")
        if self.product == "mysql":
            subprocess.run(["docker", "exec", "-i", self.name, "sh", "-c", f"cat >> {ERROR_LOG}"], input=log_lines(self.size["log"], time.time()), check=True, text=True)

    def begin_again(self):
        """After a restart the server has no page and no table in its own memory. The machine's cache of its files stays."""
        self.restart()
        self.listing = False
        self.wait_until_ready()
        self.sql("SET GLOBAL innodb_lock_wait_timeout = 1000000;")

    def fill_memory(self):
        """What the server forgets when it stops: which tables were used, the statements that it knows apart, and the channels."""
        size = self.size
        used = min(size["tables"], size["digests"])
        self.many([f"SELECT customer FROM t_{i} WHERE id = 1;" for i in range(1, used + 1)])
        # A name of a column is a part of what makes a statement a new one.
        wide = ", ".join(f"changes + {column} AS column_{column}" for column in range(20))
        self.many([f"SELECT id AS statement_{i}, {wide} FROM hot WHERE id = 1;" for i in range(size["digests"] - used)])
        # More statements than a list has places for run more often than the one that fails.
        self.many([f"SELECT id AS often_{i} FROM hot WHERE id = 1;" for i in range(40)] * (FAILED_RUNS + 3))
        # MySQL keeps what it says to such a question for a day, and says the same to everybody who asks after that.
        self.sql(f"SELECT AUTO_INCREMENT, TABLE_ROWS FROM information_schema.TABLES WHERE TABLE_SCHEMA = '{DATABASE}' AND TABLE_NAME = '{FULL_TABLE}';")
        for i in range(size["channels"]):
            # Every second one tries to reach a source that isn't there. The others were never started. MariaDB wants a source of its own for each.
            starts = i % 2 == 0
            if self.product == "mysql":
                self.sql(f"CHANGE REPLICATION SOURCE TO SOURCE_HOST='127.0.0.1', SOURCE_PORT={i + 1}, SOURCE_USER='nobody' FOR CHANNEL 'c_{i}';"
                         + (f"START REPLICA FOR CHANNEL 'c_{i}';" if starts else ""))
            else:
                self.sql(f"CHANGE MASTER 'c_{i}' TO MASTER_HOST='127.0.0.1', MASTER_PORT={i + 1}, MASTER_USER='nobody';" + (f"START SLAVE 'c_{i}';" if starts else ""))
        self.have_a_deadlock()
        known = self.number("SELECT COUNT(*) FROM performance_schema.events_statements_summary_by_digest")
        if known < size["digests"]:
            raise RuntimeError(f"the server knows only {known} of {size['digests']} statements apart")
        if self.product == "mysql" and (lines := self.number("SELECT COUNT(*) FROM performance_schema.error_log")) < min(size["log"], 5000):
            raise RuntimeError(f"the server lists only {lines} of {size['log']} lines of its error log")

    def make_troubles(self):
        """What happens after the first look at the server: a column that fills up, a statement that always fails, one that is heavy, and
        connections for which there is no place."""
        self.sql(f"INSERT INTO {FULL_TABLE} VALUES ({LAST_NUMBERS - 1});")
        failed = [self.client("SELECT 1 AS always_fails FROM hot WHERE id = (SELECT id FROM hot);").returncode for _ in range(FAILED_RUNS)]
        if not all(failed):
            raise RuntimeError("the statement that always fails has not failed")
        self.run_the_heavy_statement()
        self.refuse_connections()

    def run_the_heavy_statement(self):
        """The server doesn't lock its counters, so it can lose one of two runs that end at the same moment. One session begins after the other."""
        def run(place):
            time.sleep(place * 0.25)
            self.sql(f"SELECT SLEEP({HEAVY_SECONDS}) AS is_heavy;")
        with ThreadPoolExecutor(HEAVY_RUNS) as sessions:
            list(sessions.map(run, range(HEAVY_RUNS)))
        counted = self.number("SELECT COALESCE(MAX(COUNT_STAR), 0) FROM performance_schema.events_statements_summary_by_digest WHERE DIGEST_TEXT LIKE 'SELECT `SLEEP` (?) AS `is_heavy`%';")
        if counted != HEAVY_RUNS:
            raise RuntimeError(f"the server counts only {counted} of the {HEAVY_RUNS} runs of the heavy statement, so no read can show them")

    def refuse_connections(self):
        """An administrator has a place beside the last one. No server goes below ten places."""
        with Sessions(self, "waiter", "SELECT SLEEP(86400)", 10):
            places = len(self.sessions_of("USER <> 'system user' AND COMMAND <> 'Daemon'"))
            self.sql(f"SET GLOBAL max_connections = {places};")
            try:
                refused = [self.client("SELECT 1;", "--user=worker").stderr for _ in range(REFUSED)]
            finally:
                self.sql(f"SET GLOBAL max_connections = {self.size['connections']};")
        if not all("Too many connections" in error for error in refused):
            raise RuntimeError(f"the server refused no connection: {self.redacted(' '.join(refused))}")

    def fall_behind_with_the_purge(self):
        """More old row versions than the server is configured to keep, while an open transaction needs them. By itself the server then holds
        up every change more and more, so it gets a limit for that."""
        self.sql(f"SET GLOBAL innodb_max_purge_lag_delay = 1; SET GLOBAL innodb_max_purge_lag = {KEPT_VERSIONS};")
        self.sql("UPDATE hot SET changes = changes + 1 WHERE id = 61;\n" * (2 * KEPT_VERSIONS))
        kept = self.number("SELECT COUNT FROM information_schema.INNODB_METRICS WHERE NAME = 'trx_rseg_history_len'")
        if kept <= KEPT_VERSIONS:
            raise RuntimeError(f"the server keeps only {kept} old row versions")

    def have_a_deadlock(self):
        """Two sessions want the row that the other one has. The server ends one of them, and remembers the latest such case."""
        change = lambda row: f"UPDATE hot SET changes = changes + 1 WHERE id = {row};"
        with ThreadPoolExecutor(2) as sessions:
            ended = list(sessions.map(lambda rows: self.client(f"BEGIN; {change(rows[0])} DO SLEEP(3); {change(rows[1])} ROLLBACK;"), ((62, 63), (63, 62))))
        if sum("Deadlock found" in one.stderr for one in ended) != 1:
            raise RuntimeError(f"no deadlock: {self.redacted(' '.join(one.stderr for one in ended))}")
        # A question about a time leaves out the second in which it ends.
        time.sleep(1)

    def settle(self):
        """Wait until all sessions of the reader have ended. Before that no number is complete."""
        until = time.monotonic() + 15
        while left := self.number(f"SELECT COUNT(*) FROM performance_schema.threads WHERE PROCESSLIST_USER = '{READER}'"):
            if time.monotonic() > until:
                who = self.who_is_left()
                # The next read starts without them.
                self.end_sessions(f"USER = '{READER}'")
                raise RuntimeError(f"{left} sessions of the reader are still open:\n{who}")
            time.sleep(0.1)

    def who_is_left(self):
        """Each session of the reader, and what it does or did last."""
        rows = self.table("SELECT t.PROCESSLIST_ID AS id, t.PROCESSLIST_COMMAND AS command, t.PROCESSLIST_TIME AS seconds, t.PROCESSLIST_STATE AS state, "
                          "LEFT(s.SQL_TEXT, 200) AS statement FROM performance_schema.threads t LEFT JOIN performance_schema.events_statements_current s "
                          f"ON s.THREAD_ID = t.THREAD_ID WHERE t.PROCESSLIST_USER = '{READER}'")
        return "\n".join(f"  session {row['ID']}, {row['COMMAND']} for {row['SECONDS']} s, {row['STATE'] or 'no state'}: {row['STATEMENT']}" for row in rows)

    def server_counters(self):
        names = ", ".join(f"'{name}'" for name in SERVER_COUNTERS)
        rows = self.table(f"SHOW GLOBAL STATUS WHERE Variable_name IN ({names})")
        by_name = {name.lower(): kept for name, kept in SERVER_COUNTERS.items()}
        return {by_name[row["VARIABLE_NAME"].lower()]: int(row["VALUE"]) for row in rows}

    def statements(self):
        return self.table(f"SELECT * FROM performance_schema.events_statements_summary_by_account_by_event_name WHERE USER = '{READER}' AND COUNT_STAR > 0")

    def file_ms(self):
        """How long the reader's sessions waited for files. The rest of the time that isn't the processor's was another wait."""
        return round(self.number(f"SELECT COALESCE(SUM(SUM_TIMER_WAIT), 0) FROM {FILE_WAITS} WHERE USER = '{READER}' AND EVENT_NAME LIKE 'wait/io/file/%'") / 1e9)

    def start_counting(self):
        self.settle()
        # The numbers of the other logins are in another table, and stay. Only MariaDB's question about conflicts asks for the ones in this table.
        # The other members of a group don't have the script's own tables.
        self.sql(f"SET sql_log_bin = 0; TRUNCATE performance_schema.events_statements_summary_by_account_by_event_name; TRUNCATE {FILE_WAITS};"
                 + ("FLUSH USER_STATISTICS;" if self.product == "mariadb" else "")
                 + ("TRUNCATE performance_schema.events_statements_history_long;" if self.listing else "")
                 + ("TRUNCATE measuring.seen;" if self.watching else ""))
        if self.has_to_be_there:
            self.wait_for(self.has_to_be_there, "the trouble that the read asks about")
        self.before = self.server_counters()
        self.counting_since = self.sql("SELECT NOW(6)", "--skip-column-names").strip()

    def counted(self):
        """What the server counted since then."""
        self.settle()
        after = self.server_counters()
        used = from_statements(self.statements())
        used["file_ms"] = self.file_ms()
        if self.product == "mariadb":
            seconds = self.sql(f"SELECT CPU_TIME FROM information_schema.USER_STATISTICS WHERE USER = '{READER}'", "--skip-column-names").strip()
            used["cpu_ms"] = round(float(seconds) * 1000)
        # The load of a case writes at the same time, so nobody knows then how much of this the read did.
        used |= {name: after[name] - self.before[name] if self.alone else None for name in after}
        if self.watching:
            seen = self.table("SELECT COALESCE(MAX(locks), 0) AS locks, COUNT(*) AS looks, COALESCE(GROUP_CONCAT(DISTINCT modes), '') AS modes FROM measuring.seen")[0]
            used |= {"locks": int(seen["LOCKS"]), "looks": int(seen["LOOKS"]), "strong_locks": sorted(set(filter(None, seen["MODES"].split(","))) - set(WEAK_LOCKS))}
        if self.listing:
            # MariaDB has no text of a statement with values, and nobody else here sends one.
            dearest = self.table("SELECT COALESCE(REPLACE(REPLACE(SQL_TEXT, '\\n', ' '), '\\t', ' '), EVENT_NAME) AS statement, TIMER_WAIT, ROWS_EXAMINED, "
                                 "CREATED_TMP_DISK_TABLES FROM performance_schema.events_statements_history_long "
                                 "WHERE SQL_TEXT LIKE '/* culprit */%' OR EVENT_NAME = 'statement/com/Execute' ORDER BY TIMER_WAIT DESC LIMIT 5")
            used["dearest"] = [[without_tags(row["STATEMENT"]), round(int(row["TIMER_WAIT"]) / 1e9, 1), int(row["ROWS_EXAMINED"]),
                                int(row["CREATED_TMP_DISK_TABLES"])] for row in dearest]
        return used

    def nobody_costs_nothing(self):
        """Count once while no read is sent. Whatever is counted then is the script's own work."""
        self.start_counting()
        time.sleep(1)
        if rows := self.statements():
            raise RuntimeError(f"the script counts its own work as a read: {len(rows)} kinds of statements")
        after = self.server_counters()
        print(f"no read costs nothing, and by itself the server counts {({name: after[name] - self.before[name] for name in after})} in a second", flush=True)

    def sessions_of(self, condition):
        return self.sql(f"SELECT ID FROM information_schema.PROCESSLIST WHERE {condition} AND ID <> CONNECTION_ID()", "--skip-column-names").split()

    def end_sessions(self, condition):
        def ended():
            # One can end by itself in between, and then the server refuses to end it.
            self.client("\n".join(f"KILL {session};" for session in self.sessions_of(condition)), "--force")
            return not self.sessions_of(condition)

        self.wait_for(ended, "the end of other sessions")

    def work(self):
        """How often the steady statements beside the reads ran, and how many milliseconds they took."""
        row = self.table("SELECT COALESCE(SUM(COUNT_STAR), 0) AS calls, COALESCE(SUM(SUM_TIMER_WAIT), 0) AS took FROM "
                         "performance_schema.events_statements_summary_by_user_by_event_name WHERE USER = 'worker' "
                         "AND EVENT_NAME IN ('statement/sql/select', 'statement/sql/update')")[0]
        return [float(row["CALLS"]), float(row["TOOK"]) / 1e9]

    def count_own_sessions(self, times):
        """How long the server needs for what a scan asks to know which connections are Culprit's own."""
        counted = source_text("scan/pressure.rs", "OWN_SESSIONS_MARKED_SQL").replace("?", f"'{own_session()}'")
        rows = self.sql(f"""SET @began = SYSDATE(6);
SET @counted = ({counted});
SELECT @counted, TIMESTAMPDIFF(MICROSECOND, @began, SYSDATE(6));
DO SLEEP(0.25);
""" * times, "--skip-column-names").split("\n")
        counts, took = zip(*(map(int, row.split("\t")) for row in rows if row))
        return {"sessions": min(counts), "median_ms": round(statistics.median(took) / 1000, 2), "worst_ms": round(max(took) / 1000, 2)}

    def log_statements(self, on):
        """The server's own log has a statement as the read sent it, with its values. It goes into a table and not into a file."""
        self.sql(f"SET GLOBAL log_output = 'TABLE'; SET GLOBAL general_log = {'ON' if on else 'OFF'};")
        self.logging = on

    def logged(self):
        """The statements of the latest run, without those of the reads that came before it."""
        rows = self.table(f"SELECT HEX(argument) AS statement FROM mysql.general_log WHERE user_host LIKE '{READER}[%' AND command_type IN ('Query', 'Execute') "
                          f"AND event_time >= '{self.counting_since}' ORDER BY event_time")
        return [bytes.fromhex(row["STATEMENT"]).decode() for row in rows]

    def answers_to(self, statements):
        """What the server says to these statements, one after the other in one session of the reader: the columns with their types, and
        the first rows. A question about the warnings of a statement has to come right after it, so both are together there."""
        blocks = []
        for statement in statements:
            if blocks and re.search(r"\bSHOW (COUNT\(\*\) )?WARNINGS\b", statement):
                blocks[-1].append(statement)
            else:
                blocks.append([statement])
        text = "DELIMITER $$\n" + "".join(f"SELECT {number} AS {NEXT_STATEMENT}$$\n" + "".join(f"{statement}$$\n" for statement in block)
                                          for number, block in enumerate(blocks))
        login = (f"--user={READER}", "--force", "--comments")
        rows, types = (self.client(text, *login, *way, password=self.reader_password) for way in (("--xml",), ("--table", "--column-type-info")))
        return [{"statement": statement, **answer} for statement, answer in
                zip(map("\n".join, blocks), read_answers(rows.stdout, types.stdout, len(blocks), self.redacted), strict=True)]

    def list_statements(self, on):
        """The statements themselves, and not only what all of them cost together."""
        self.listing = on
        self.sql(f"UPDATE performance_schema.setup_consumers SET ENABLED = '{'YES' if on else 'NO'}' WHERE NAME = 'events_statements_history_long'")


class Sessions:
    """Other sessions beside the reads, from a container of their own, so the server's processors are the server's."""

    def __init__(self, server, user, statements, clients):
        self.server, self.user, self.clients, self.name = server, user, clients, f"{server.name}-{user}"
        # A read of a database lists the sessions that use it. Without `no-drop` this client deletes that database. It would also refuse
        # the certificate that a server has made for itself.
        self.arguments = ["--protocol=TCP", "--host=127.0.0.1", "--disable-ssl-verify-server-cert", f"--user={user}", f"--create-schema={DATABASE}", "--no-drop", f"--concurrency={clients}", "--iterations=1",
                          "--number-of-queries=1000000000", "--delimiter=;", f"--query={statements}"]

    def __enter__(self):
        started = subprocess.run(["docker", "run", "--detach", "--name", self.name, "--network", f"container:{self.server.name}", *OPEN_FILES, "-e", "MYSQL_PWD",
                                  "--entrypoint", OTHERS_PROGRAM, OTHERS_IMAGE, *self.arguments],
                                 check=False, capture_output=True, text=True, env={**os.environ, "MYSQL_PWD": self.server.password})
        try:
            if started.returncode:
                raise RuntimeError(f"{OTHERS_IMAGE} can't start {OTHERS_PROGRAM}: {self.server.redacted(started.stderr)}")
            self.server.wait_for(while_it_runs(self.name, self.are_there), f"{self.clients} sessions of {self.user}")
        except (RuntimeError, TimeoutError) as error:
            if isinstance(error, TimeoutError):
                print(f"  {self.count()} sessions of {self.user} are there", flush=True)
            self.server.show(["docker", "logs", "--tail", "20", self.name])
            self.__exit__()
            raise
        return self

    def count(self):
        return len(self.server.sessions_of(f"USER = '{self.user}'"))

    def are_there(self):
        return self.count() >= self.clients

    def __exit__(self, *_):
        subprocess.run(["docker", "rm", "--force", "--volumes", self.name], check=False, stdout=subprocess.DEVNULL)
        # A session that waits for a lock doesn't notice that its client is gone.
        self.server.end_sessions(f"USER = '{self.user}'")


class Statement:
    """One session that holds something until the block ends. With `name` it's one that does nothing any more, so its statement can't find it."""

    def __init__(self, server, sql, *, runs="", name=None):
        self.server, self.sql, self.found, self.is_idle = server, sql, f"INFO LIKE '{runs}%'", bool(name)
        if name:
            self.sql, self.found = f"SELECT GET_LOCK('{name}', 0);\n{sql}", f"ID = IS_USED_LOCK('{name}') AND COMMAND = 'Sleep'"

    def __enter__(self):
        self.process = subprocess.Popen(["docker", "exec", "-i", "-e", "MYSQL_PWD", self.server.name, self.server.program,
                                         "--protocol=TCP", "--host=127.0.0.1", "--user=root", DATABASE], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, text=True, env={**os.environ, "MYSQL_PWD": self.server.password})
        self.process.stdin.write(self.sql)
        self.process.stdin.flush()
        if not self.is_idle:
            self.process.stdin.close()
        self.server.wait_for(lambda: len(self.server.sessions_of(self.found)) == 1, "the session beside the reads")
        return self

    def __exit__(self, *_):
        self.server.end_sessions(self.found)
        if self.is_idle:
            self.process.stdin.close()
        self.process.wait()


class StoppedClients:
    """Clients that ask for much and take nothing of it. They are the server's own programs, whose names it always gets. Each of
    their sessions has a higher `net_write_timeout` than usual."""

    def __init__(self, server, clients):
        self.server, self.clients = server, clients

    def __enter__(self):
        # Otherwise the server ends such a statement after a minute.
        self.before = self.server.number("SELECT @@GLOBAL.net_write_timeout")
        self.server.sql("SET GLOBAL net_write_timeout = 86400;")
        # Nobody reads the other end of the pipe, so the program stops when it's full.
        one = (f"{self.server.program} --protocol=TCP --host=127.0.0.1 --user=root --quick --execute=\"SELECT REPEAT('x', 1048576) AS takes_nothing "
               f"FROM t_1 a CROSS JOIN t_1 b\" {DATABASE} | sleep 86400 &")
        self.process = subprocess.Popen(["docker", "exec", "-e", "MYSQL_PWD", self.server.name, "sh", "-c", f"{one * self.clients} wait"],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={**os.environ, "MYSQL_PWD": self.server.password})
        states = ", ".join(f"'{state}'" for state in SENDS_ROWS)
        self.found = f"STATE IN ({states}) AND INFO LIKE '%takes_nothing%'"
        self.server.wait_for(lambda: len(self.server.sessions_of(self.found)) == self.clients, "clients that take no rows")
        return self

    def __exit__(self, *_):
        self.server.end_sessions(self.found)
        # Each program is gone now, and the other end of its pipe still waits.
        subprocess.run(["docker", "exec", self.server.name, "sh", "-c", "kill $(grep -l '^sleep$' /proc/[0-9]*/comm | cut -d/ -f3)"], check=False, capture_output=True)
        self.process.wait()
        self.server.sql(f"SET GLOBAL net_write_timeout = {self.before};")


class Newcomers:
    """Somebody who connects and leaves again, all the time. While the server lists its sessions, MariaDB lets nobody in, and MySQL and
    MariaDB let nobody go. Others see that as a slow login, and as a place that isn't free yet."""

    def __init__(self, server):
        self.server, self.greeted, self.gone, self.ended, self.failed = server, [], [], threading.Event(), None

    def __enter__(self):
        self.asks = subprocess.Popen(["docker", "exec", "-i", "-e", "MYSQL_PWD", self.server.name, self.server.program, "--protocol=TCP", "--host=127.0.0.1", "--user=root",
                                      "--unbuffered", "--batch", "--skip-column-names"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                     env={**os.environ, "MYSQL_PWD": self.server.password})
        self.thread = threading.Thread(target=self.come_and_go, daemon=True)
        self.thread.start()
        return self

    def come_and_go(self):
        try:
            while not self.ended.is_set():
                began = time.monotonic()
                with socket.create_connection(("127.0.0.1", self.server.port), timeout=60) as connection:
                    number = session_number(connection.recv(512))
                    self.greeted.append(1000 * (time.monotonic() - began))
                left = time.monotonic()
                while self.is_there(number):
                    if time.monotonic() - left > 60:
                        raise TimeoutError("a session is still there a minute after its client has left")
                self.gone.append(1000 * (time.monotonic() - left))
                self.ended.wait(max(0, began + SECONDS_BETWEEN_NEWCOMERS - time.monotonic()))
        except (OSError, RuntimeError, ValueError) as error:
            self.failed = error

    def is_there(self, number):
        """This table can be read without the lock on the list of sessions."""
        self.asks.stdin.write(f"SELECT COUNT(*) FROM performance_schema.threads WHERE PROCESSLIST_ID = {number};\n")
        self.asks.stdin.flush()
        return int(self.asks.stdout.readline()) > 0

    def __exit__(self, *_):
        self.ended.set()
        self.thread.join()
        self.asks.stdin.close()
        self.asks.wait()

    def took(self):
        if self.failed or not self.gone:
            raise RuntimeError(f"nobody else could connect and leave: {self.failed}")
        middle_and_worst = lambda times: {"median": round(statistics.median(times), 2), "worst": round(max(times), 2)}
        return {"times": len(self.gone), "until_greeted_ms": middle_and_worst(self.greeted), "until_gone_ms": middle_and_worst(self.gone)}


def session_number(greeting):
    """The server says it right behind its version, before anybody logs in."""
    if len(greeting) < 5 or greeting[4] != 10:
        raise ValueError(f"the server didn't greet a new connection, it said {greeting[7:].decode(errors='replace') or 'nothing'}")
    behind = greeting.index(0, 5) + 1
    return int.from_bytes(greeting[behind:behind + 4], "little")


class Watch(Statement):
    """Looks every few milliseconds at the locks on tables that the reader holds. Its own work would slow a read down, so only the stage
    with details has it."""

    def __init__(self, server):
        server.sql(f"""SET sql_log_bin = 0;
CREATE DATABASE IF NOT EXISTS measuring;
CREATE TABLE IF NOT EXISTS measuring.seen(locks INT, modes VARCHAR(500)) ENGINE=MEMORY;
DROP PROCEDURE IF EXISTS measuring.watch;
DELIMITER //
CREATE PROCEDURE measuring.watch() BEGIN
 WHILE TRUE DO
  INSERT INTO measuring.seen SELECT COUNT(*), GROUP_CONCAT(DISTINCT l.LOCK_TYPE) FROM performance_schema.metadata_locks l
   JOIN performance_schema.threads t ON t.THREAD_ID = l.OWNER_THREAD_ID WHERE t.PROCESSLIST_USER = '{READER}' AND l.OBJECT_TYPE = 'TABLE' HAVING COUNT(*) > 0;
  DO SLEEP(0.004);
 END WHILE;
END//
""")
        # The list of sessions shows the statement of the procedure that runs right now, so the session is found by its number.
        super().__init__(server, "SET sql_log_bin = 0; SELECT GET_LOCK('measuring', 0); CALL measuring.watch();\n")
        self.found = "ID = IS_USED_LOCK('measuring')"

    def __enter__(self):
        super().__enter__()
        self.server.list_statements(True)
        self.server.watching = True
        return self

    def __exit__(self, *_):
        self.server.watching = False
        self.server.list_statements(False)
        super().__exit__()


class Group:
    """Two more members beside the measured server. The last one leaves as soon as the reader has seen it in a list. The other one stays, because
    the collector doesn't believe a server that lists nobody but itself."""

    NAME = "5f0a1c1e-7d55-4b53-9d0f-3f6f1f2b8a10"

    def __init__(self, server):
        self.server, self.names = server, {number: f"{server.name}-member-{number}" for number in range(2, server.size["members"] + 1)}

    @staticmethod
    def port(number):
        return 3305 + number

    @classmethod
    def options(cls, number):
        """All members share one address, so each has its own ports."""
        talks_at = lambda number: f"127.0.0.1:{33070 + number}"
        return ["--log-bin=members", "--gtid-mode=ON", "--enforce-gtid-consistency=ON", "--report-host=127.0.0.1", f"--report-port={cls.port(number)}",
                "--plugin-load-add=group_replication.so", f"--loose-group-replication-group-name={cls.NAME}", "--loose-group-replication-start-on-boot=OFF",
                f"--loose-group-replication-local-address={talks_at(number)}", f"--loose-group-replication-group-seeds={talks_at(1)}",
                "--loose-group-replication-ip-allowlist=127.0.0.1", "--loose-group-replication-recovery-get-public-key=ON"]

    def client(self, number, text):
        return self.server.sql(text, f"--port={self.port(number)}")

    def forget(self, number):
        """What a server did before it was a member isn't known to the others, and then the group refuses it."""
        self.client(number, "RESET MASTER;" if release_of(self.server.sql("SELECT VERSION()", "--skip-column-names").strip()) == "mysql-8.0" else "RESET BINARY LOGS AND GTIDS;")

    def join(self, number, first=False):
        self.client(number, ("SET GLOBAL group_replication_bootstrap_group = ON;" if first else "")
                    + f"START GROUP_REPLICATION USER='root', PASSWORD='{self.server.password}';" + "SET GLOBAL group_replication_bootstrap_group = OFF;")
        self.server.wait_for(lambda: self.online() == number, f"member {number} of the group")

    def online(self):
        return self.server.number("SELECT COUNT(*) FROM performance_schema.replication_group_members WHERE MEMBER_STATE = 'ONLINE'")

    def __enter__(self):
        self.join(1, first=True)
        try:
            for number, name in self.names.items():
                subprocess.run(["docker", "run", "--detach", "--name", name, "--network", f"container:{self.server.name}", "--memory", "2g", "-e", "MYSQL_ROOT_PASSWORD",
                                "-e", f"MYSQL_DATABASE={DATABASE}", self.server.image, *self.options(number), f"--port={self.port(number)}", f"--server-id={number}", "--mysqlx=OFF"],
                               check=True, stdout=subprocess.DEVNULL, env={**os.environ, "MYSQL_ROOT_PASSWORD": self.server.password})
                there = lambda port=self.port(number): self.server.client("SELECT 1;", f"--port={port}").returncode == 0
                self.server.wait_for(while_it_runs(name, there), f"member {number}")
                self.forget(number)
                self.join(number)
        except (RuntimeError, TimeoutError, subprocess.CalledProcessError):
            self.server.show(*(["docker", "logs", "--tail", "40", name] for name in self.names.values()))
            self.__exit__()
            raise
        return self

    def loses_one(self):
        """Waits for the first list that the reader gets, and lets the last member leave."""
        self.server.wait_for(self.server.statements, "the first list of the members")
        self.server.settle()
        self.client(max(self.names), "STOP GROUP_REPLICATION;")

    def __exit__(self, *_):
        subprocess.run(["docker", "rm", "--force", "--volumes", *self.names.values()], check=False, stdout=subprocess.DEVNULL)


class ClusterMember:
    """A second server of the Galera cluster, on the address of the first one with ports of its own. It copies all data first, because without
    a copy it can't change anything."""

    PORT = 3307

    def __init__(self, server):
        self.server, self.name = server, f"{server.name}-member-2"

    @staticmethod
    def options(library):
        return [f"--wsrep-provider={library}", "--wsrep-on=ON", "--binlog-format=ROW", "--innodb-autoinc-lock-mode=2"]

    def __enter__(self):
        subprocess.run(["docker", "run", "--detach", "--name", self.name, "--network", f"container:{self.server.name}", "--memory", "2g", "-e", "MYSQL_ROOT_PASSWORD",
                        self.server.image, *self.options(self.server.library), f"--port={self.PORT}", "--server-id=2", "--wsrep-cluster-address=gcomm://127.0.0.1:4567", "--wsrep-sst-method=rsync",
                        "--wsrep-node-address=127.0.0.1:5567", "--wsrep-sst-receive-address=127.0.0.1:5444",
                        "--wsrep-provider-options=base_port=5567;gmcast.listen_addr=tcp://127.0.0.1:5567;ist.recv_addr=127.0.0.1:5568"],
                       check=True, stdout=subprocess.DEVNULL, env={**os.environ, "MYSQL_ROOT_PASSWORD": self.server.password})
        try:
            self.server.wait_for(while_it_runs(self.name, self.has_the_data), "the second member of the cluster")
        except (RuntimeError, TimeoutError):
            self.server.show(["docker", "logs", "--tail", "60", self.name])
            self.__exit__()
            raise
        return self

    def members(self):
        return self.server.number("SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_STATUS WHERE VARIABLE_NAME = 'wsrep_cluster_size'")

    def has_the_data(self):
        return "Synced" in self.server.client("SHOW GLOBAL STATUS LIKE 'wsrep_local_state_comment';", f"--port={self.PORT}").stdout

    def leaves(self):
        subprocess.run(["docker", "stop", self.name], check=True, stdout=subprocess.DEVNULL)
        self.server.wait_for(lambda: self.members() == 1, "a cluster with one member again")

    def __exit__(self, *_):
        subprocess.run(["docker", "rm", "--force", "--volumes", self.name], check=False, stdout=subprocess.DEVNULL)


def let_logins_in(server, sends):
    """As many logins as the size has. Each connects once and sends what `sends` says for its number, because the server counts for each login."""
    names = [f"app_{number}" for number in range(server.size["logins"])]
    server.sql("\n".join(f"CREATE USER '{name}'@'%' IDENTIFIED BY '{server.password}'; GRANT SELECT, UPDATE ON {DATABASE}.* TO '{name}'@'%';" for name in names))
    with ThreadPoolExecutor(read_cost.PROCESSORS) as sessions:
        sent = list(sessions.map(lambda place: server.client(sends(place), f"--user={names[place]}"), range(len(names))))
    if failed := [one.stderr for one in sent if one.returncode]:
        raise RuntimeError(f"{len(failed)} logins couldn't do their part: {server.redacted(failed[0])}")
    return names


class WriteConflicts:
    """The same logins change the same rows on two members all the time, so each member has to give up some of their changes. The case only opens
    with the second list, five minutes after the first one."""

    LOGINS, CHANGES, SECONDS_BETWEEN = 10, 200, 1

    def __init__(self, server, other_port):
        self.server, self.ports, self.over = server, (3306, other_port), threading.Event()

    def __enter__(self):
        server = self.server
        server.sql("CREATE TABLE fought(id INT PRIMARY KEY, changes INT NOT NULL);"
                   f"INSERT INTO fought VALUES {', '.join(f'({number}, 0)' for number in range(self.LOGINS))};")
        self.names = let_logins_in(server, lambda _: "SELECT 1;")
        # What the whole server counts isn't about a read now.
        self.was_alone, server.alone = server.alone, False
        server.has_to_be_there = self.is_there
        self.fight = threading.Thread(target=self.keep_fighting)
        self.fight.start()
        try:
            server.wait_for(self.is_there, "a change that lost against another member")
        except (RuntimeError, TimeoutError):
            self.__exit__()
            raise
        return self

    def keep_fighting(self):
        both = [(port, number) for number in range(self.LOGINS) for port in self.ports]
        with ThreadPoolExecutor(len(both)) as sessions:
            while not self.over.is_set():
                list(sessions.map(self.change_a_row, both))
                self.over.wait(self.SECONDS_BETWEEN)

    def change_a_row(self, who):
        port, number = who
        change = f"START TRANSACTION; UPDATE fought SET changes = changes + 1 WHERE id = {number}; COMMIT;\n"
        # It goes on after an error, as an application that tries again.
        self.server.client(change * self.CHANGES, "--force", f"--user={self.names[number]}", f"--port={port}")

    def is_there(self):
        return self.given_up() > 0

    def given_up(self):
        if self.server.product == "mysql":
            return self.server.number("SELECT SUM_ERROR_RAISED FROM performance_schema.events_errors_summary_global_by_error WHERE ERROR_NUMBER = 3101")
        return self.server.number("SELECT COALESCE(SUM(SUM_ERRORS), 0) FROM performance_schema.events_statements_summary_by_account_by_event_name "
                                  "WHERE EVENT_NAME = 'statement/sql/commit' AND USER LIKE 'app%'")

    def __exit__(self, *_):
        self.over.set()
        self.fight.join()
        self.server.alone, self.server.has_to_be_there = self.was_alone, None


class StoppedReplica:
    """The measured server copies the changes of a second one, and has a row already that this one adds. So the copy stops with a duplicate key.
    Before that, many logins have changed rows on the measured server itself."""

    PORT, CHANNEL, DUPLICATE_KEY = 3399, "stopped", "1062"

    def __init__(self, server):
        self.server, self.name, self.is_mysql = server, f"{server.name}-source", server.product == "mysql"

    def source(self, text):
        return self.server.sql(text, f"--port={self.PORT}")

    def end_of_its_log(self):
        """From here on the replica copies. MySQL 8.4 asks for it with other words than those before it and MariaDB."""
        said = self.server.client("SHOW BINARY LOG STATUS;", f"--port={self.PORT}")
        now = table(said.stdout if said.returncode == 0 else self.source("SHOW MASTER STATUS;"))[0]
        return now["FILE"], int(now["POSITION"])

    def __enter__(self):
        server = self.server
        # Each changes a few hundred rows in one of the tables that the script itself doesn't use, so nobody waits for anybody for long.
        let_logins_in(server, lambda place: f"UPDATE t_{31 + place % 70} SET state = 1 - state;" * 20)
        subprocess.run(["docker", "run", "--detach", "--name", self.name, "--network", f"container:{server.name}", "--memory", "2g", "-e", "MYSQL_ROOT_PASSWORD",
                        "-e", f"MYSQL_DATABASE={DATABASE}", server.image, "--log-bin=source", "--server-id=2", f"--port={self.PORT}", *(["--mysqlx=OFF"] if self.is_mysql else [])],
                       check=True, stdout=subprocess.DEVNULL, env={**os.environ, "MYSQL_ROOT_PASSWORD": server.password})
        try:
            there = lambda: server.client("SELECT 1;", f"--port={self.PORT}").returncode == 0
            server.wait_for(while_it_runs(self.name, there), "the source of the replica")
            copied = "CREATE TABLE copied(id INT PRIMARY KEY);"
            self.source(copied)
            server.sql(f"{copied} INSERT INTO copied VALUES (1);")
            file, position = self.end_of_its_log()
            if self.is_mysql:
                server.sql(f"CHANGE REPLICATION SOURCE TO SOURCE_HOST='127.0.0.1', SOURCE_PORT={self.PORT}, SOURCE_USER='root', SOURCE_PASSWORD='{server.password}', "
                           f"SOURCE_LOG_FILE='{file}', SOURCE_LOG_POS={position}, GET_SOURCE_PUBLIC_KEY=1 FOR CHANNEL '{self.CHANNEL}'; START REPLICA FOR CHANNEL '{self.CHANNEL}';")
            else:
                server.sql(f"CHANGE MASTER '{self.CHANNEL}' TO MASTER_HOST='127.0.0.1', MASTER_PORT={self.PORT}, MASTER_USER='root', MASTER_PASSWORD='{server.password}', "
                           f"MASTER_LOG_FILE='{file}', MASTER_LOG_POS={position}; START SLAVE '{self.CHANNEL}';")
            self.source("INSERT INTO copied VALUES (1);")
            server.wait_for(lambda: self.error() == self.DUPLICATE_KEY, "a replica that has stopped")
        except (RuntimeError, TimeoutError):
            server.show(["docker", "logs", "--tail", "40", self.name])
            self.__exit__()
            raise
        return self

    def error(self):
        asks = f"SHOW REPLICA STATUS FOR CHANNEL '{self.CHANNEL}';" if self.is_mysql else f"SHOW SLAVE '{self.CHANNEL}' STATUS;"
        return table(self.server.sql(asks))[0]["LAST_SQL_ERRNO"]

    def __exit__(self, *_):
        subprocess.run(["docker", "rm", "--force", "--volumes", self.name], check=False, stdout=subprocess.DEVNULL)
        forgets = (f"STOP REPLICA FOR CHANNEL '{self.CHANNEL}'; RESET REPLICA ALL FOR CHANNEL '{self.CHANNEL}';" if self.is_mysql
                   else f"STOP SLAVE '{self.CHANNEL}'; RESET SLAVE '{self.CHANNEL}' ALL;")
        # It may have stopped before there was a channel.
        self.server.client(forgets)


class StalledGroup:
    """One group of the thread pool computes, and others wait behind it for a thread that the pool may not start. Whoever connects next comes
    into another group, for as many connections as there are groups."""

    def __init__(self, server):
        self.server, self.groups = server, server.size["groups"]
        self.computes = Statement(server, "SELECT BENCHMARK(1000000000000, SHA2('x', 256)) AS computes;\n", runs="SELECT BENCHMARK")
        self.waiting = []

    def __enter__(self):
        # Idle threads would take the work, so they end first.
        self.server.sql("SET GLOBAL thread_pool_idle_timeout = 1; SET GLOBAL thread_pool_max_threads = 1;")
        self.server.wait_for(lambda: self.threads() <= 2 * self.groups, "the end of idle threads")
        self.computes.__enter__()
        try:
            for _ in range(self.groups * (STALLED_QUEUE + 2)):
                self.connect()
                if len(self.waiting) == STALLED_QUEUE:
                    break
            self.server.wait_for(self.stands_still, "a thread group that stands still")
        except (OSError, RuntimeError, TimeoutError):
            self.__exit__()
            raise
        return self

    def connect(self):
        """The server greets a new connection as soon as a thread takes it."""
        connection = socket.create_connection(("127.0.0.1", self.server.port), timeout=1)
        try:
            greeting = connection.recv(1)
        except TimeoutError:
            self.waiting.append(connection)
            return
        connection.close()
        if not greeting:
            raise RuntimeError("the server closed a new connection before its greeting")

    def threads(self):
        return int(self.server.table("SHOW GLOBAL STATUS LIKE 'Threadpool_threads'")[0]["VALUE"])

    def stands_still(self):
        return self.server.number(f"SELECT COUNT(*) FROM information_schema.THREAD_POOL_GROUPS WHERE IS_STALLED AND QUEUE_LENGTH >= {STALLED_QUEUE}") == 1

    def __exit__(self, *_):
        for connection in self.waiting:
            connection.close()
        self.server.sql("SET GLOBAL thread_pool_max_threads = 65536;")
        self.computes.__exit__()


def workload(server):
    """A session that has a row, others that wait for it, and short statements at a steady rate."""
    holder = Statement(server, "BEGIN; UPDATE hot SET changes = changes + 1 WHERE id = 1; SELECT SLEEP(86400), 'holds a row';\n", runs="SELECT SLEEP(86400), ''holds a row")
    waiting = Sessions(server, "waiter", f"UPDATE {DATABASE}.hot SET changes = changes + 1 WHERE id = 1", server.size["waiting"])
    steady = Sessions(server, "worker", f"SELECT customer FROM {DATABASE}.t_7 WHERE id = 1;UPDATE {DATABASE}.hot SET changes = changes + 1 "
                      "WHERE id = 2 + CONNECTION_ID() % 60;DO SLEEP(0.02)", 8)
    return holder, waiting, steady


def locked_table(server):
    return Statement(server, "LOCK TABLES t_1 WRITE; SELECT SLEEP(86400), 'holds a table';\n", runs="SELECT SLEEP(86400), ''holds a table")


def changes_of_tables(server):
    """A migration that has locked a table, one that fills a new table, and one that renames many tables and waits for the last of them. Nobody
    else gets at any of these."""
    # The server takes the tables in the order of their names.
    server.sql(f"CREATE TABLE IF NOT EXISTS {DATABASE}.z_in_use(id INT PRIMARY KEY);")
    names = [*(f"t_{number}" for number in range(10, 10 + RENAMED)), "z_in_use"]
    return (locked_table(server),
            Statement(server, "CREATE TABLE loading AS SELECT SLEEP(86400) AS waits;\n", runs="CREATE TABLE loading"),
            Statement(server, "BEGIN; SELECT COUNT(*) FROM z_in_use; SELECT SLEEP(86400), 'uses a table';\n", runs="SELECT SLEEP(86400), ''uses a table"),
            Statement(server, f"RENAME TABLE {', '.join(f'{name} TO {name}_old' for name in names)};\n", runs="RENAME TABLE t_10 "))


def ask_about_cases(server, stage, reads, rounds):
    """The collector asks these questions while the trouble goes on. One trouble comes after the other, so nobody can answer about the wrong one."""
    holder, waiting, _ = workload(server)
    at_the_table = Sessions(server, "idle", f"SELECT customer FROM {DATABASE}.t_1 WHERE id = 1", 4)
    # A statement that only sleeps is no long request. MySQL 9.7 has no `MD5()` by itself.
    long = Statement(server, "SELECT BENCHMARK(1000000000000, SHA2('x', 256)) AS runs_for_long;\n", runs="SELECT BENCHMARK")

    def ask(read, since, wait):
        if read in reads:
            time.sleep(max(0, since + wait - time.monotonic()))
            stage("open_case", [read], rounds, polls=CASE_POLLS)
            with Watch(server):
                stage("detail", [read], 1, polls=CASE_POLLS, answers=True)

    with long:
        started = time.monotonic()
        with holder, waiting:
            ask("mysql.blocking", time.monotonic(), SHORT_WAIT_SECONDS)
        with locked_table(server), at_the_table:
            ask("mysql.metadata-lock-context", time.monotonic(), SHORT_WAIT_SECONDS)
            if "mysql.blocking" in reads:
                stage(TABLE_CASE, ["mysql.blocking"], 1, polls=CASE_POLLS, answers=True)
        ask("mysql.current-request-work", started, LONG_REQUEST_SECONDS)
    if "mysql.replica-writers" in reads:
        # For each login the server also goes over the sessions that are there now.
        with Sessions(server, "idle", "SELECT SLEEP(86400)", server.size["sessions"]), StoppedReplica(server):
            ask("mysql.replica-writers", time.monotonic(), 0)


def measure_group(server, stage, reads, rounds):
    """The list of the members, and what the server logged about one that left."""
    server.begin_again()
    with Group(server) as group:
        lists = [read for read in reads if read not in ("mysql.group-member-log", CONFLICTS)]
        if lists:
            stage("quiet", lists, rounds)
            with Watch(server):
                stage("detail", lists, 1, answers=True)
        if CONFLICTS in reads:
            # Only the first member takes writes until now, so nobody could lose.
            server.sql("SELECT group_replication_switch_to_multi_primary_mode();")
            measure_conflicts(server, stage, group.port(2), rounds)
        if log := [read for read in reads if read == "mysql.group-member-log"]:
            server.start_counting()
            with ThreadPoolExecutor(1) as beside:
                left = beside.submit(group.loses_one)
                # The case is open only once, so its answers are kept while they are measured. Three lists with five minutes between them
                # have to come first, and a run may only take so long.
                stage("open_case", log, max(rounds, 4), polls=GROUP_POLLS, answers=True, only_answers=False)
                left.result()
            if lists:
                stage("after_one_left", lists, 1, answers=True)


def measure_conflicts(server, stage, other_port, rounds):
    """Five minutes pass before the case is open, so its answers are kept while they are measured."""
    with WriteConflicts(server, other_port):
        stage("open_case", [CONFLICTS], rounds, polls=CASE_POLLS, answers=True, only_answers=False)


def measure_second_member(server, stage, reads, rounds):
    """One more server joins the cluster and leaves it again. The numbers of the first one don't change by that, so only its answers count."""
    list_of_members = [read for read in reads if read == "mariadb.galera"]
    with ClusterMember(server) as second:
        if list_of_members:
            stage("with_a_second_member", list_of_members, 1, answers=True)
        if CONFLICTS in reads:
            measure_conflicts(server, stage, second.PORT, rounds)
        second.leaves()
        if list_of_members:
            stage("after_one_left", list_of_members, 1, answers=True)


def per_call(before, after):
    calls, took = (later - earlier for earlier, later in zip(before, after))
    return round(took / max(calls, 1), 4)


def measure(server, harness, reads, rounds, keep):
    """All stages of one size."""
    found, kept, newcomers, own_sessions = {}, {}, {}, {}

    def send(name, some, times, polls):
        now = time.time()
        window = [time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at)) for at in (now - 3600, now)]
        connection = {"engine": "mysql", "port": server.port, "database": DATABASE, "user": READER, "options": {}, "case_polls": polls}
        return read_cost.send(server, harness, connection, some, times, window, planted(server.size, name, server.product))

    def stage(name, some, times, *, polls=0, answers=False, only_answers=True):
        """Measures these reads, and with `answers` keeps what the server says to them. That takes a run of its own, because a server that logs
        its statements needs more time for each."""
        answers = answers and server.size.get("answers")
        if not answers or only_answers:
            for read, runs in send(name, some, times, polls).items():
                note(name, read, runs)
        for read in some if answers else ():
            server.log_statements(True)
            try:
                runs = send(name, [read], 1 if only_answers else times, polls)[read]
            finally:
                server.log_statements(False)
            if not only_answers:
                note(name, read, runs)
            # Without a word about it nobody would look for the reason.
            print(f"  {name}: {read}: {read_cost.why_not(runs[-1]) or 'its answers are kept'}", flush=True)
            kept.setdefault(name, {})[read] = server.answers_to(server.logged())
        keep(found, {"answers": kept})

    def note(name, read, runs):
        for run in runs:
            # Whatever failed has said why. Only a run that seems to be good may not go without numbers.
            if read_cost.why_not(run) is None and not run["used"].get("statements"):
                run["faults"] = ["the server counted no statement of a read, so nothing says what it cost"]
        found.setdefault(read, {})[name] = runs
        print(told(name, read, runs), flush=True)

    server.alone = True
    if server.size.get("members"):
        measure_group(server, stage, reads, rounds)
        return {"reads": found, "answers": kept}
    in_a_cluster = [read for read in reads if read in ("mariadb.galera", CONFLICTS)] if "groups" in server.size else []
    questions, reads = [read for read in reads if read in QUESTIONS], [read for read in reads if read not in (*QUESTIONS, CONFLICTS)]
    for read in [read for read in reads if read in CATALOGS]:
        server.begin_again()
        server.list_statements(True)
        stage("cold", [read], 1)
    server.begin_again()
    server.fill_memory()
    if server.size.get("answers"):
        stage("before", reads, 1, answers=True)
    server.make_troubles()
    server.nobody_costs_nothing()
    busy, workload_took = None, None
    # A question about an open case makes its own trouble.
    if reads:
        with Sessions(server, "idle", "SELECT SLEEP(86400)", server.size["sessions"]):
            stage("quiet", reads, rounds)
            # A replica often takes no writes from others. On MySQL this one refuses an administrator's too, and sets the other as well.
            server.sql(f"SET GLOBAL {'super_read_only' if server.product == 'mysql' else 'read_only'} = ON;")
            stage("read_only", reads, 1)
            server.sql("SET GLOBAL read_only = OFF;")
            server.alone = False
            holder, waiting, steady = workload(server)
            with holder, waiting, steady:
                before, used, started = server.work(), server.processor_seconds(), time.monotonic()
                time.sleep(20)
                busy = round(100 * (server.processor_seconds() - used) / (time.monotonic() - started) / read_cost.PROCESSORS)
                between = server.work()
                stage("beside", reads, rounds)
                workload_took = {"alone": per_call(before, between), "beside_the_reads": per_call(between, server.work())}
                with Watch(server):
                    stage("detail", reads, 2, answers=True)
            table, new_table, in_use, renames = changes_of_tables(server)
            with table, new_table, in_use, renames:
                stage("waits_for_a_change", reads, 1)
    server.alone = False
    if crowded := [read for read in ("mysql.activity", "mysql.operational") if read in reads]:
        crowd = Sessions(server, "idle", f"BEGIN;SELECT changes FROM {DATABASE}.hot WHERE id = 64;SELECT SLEEP(86400)", server.size["sessions"])
        left_open = Statement(server, "START TRANSACTION WITH CONSISTENT SNAPSHOT;\n", name="left open")
        with left_open, crowd, Statement(server, "SELECT SLEEP(86400) AS runs_for_long;\n", runs="SELECT SLEEP(86400) AS runs_for_long"):
            server.fall_behind_with_the_purge()
            stage("open_transactions", crowded, rounds, answers=True)
        server.sql("SET GLOBAL innodb_max_purge_lag = 0;")
    if "mysql.activity" in reads:
        # The server looks at every session to answer that question, also at those of other databases, which the poll doesn't list.
        # Each has the variable by which a scan counts Culprit's own sessions, so that list is as long as it can be.
        others = Sessions(server, "idle", f"USE information_schema;SET @{own_session()} = 1;SELECT SLEEP(86400)", server.size["others"])
        with StoppedClients(server, STOPPED_CLIENTS), others:
            time.sleep(STOPPED_SECONDS)
            # The log of the statements would have the others in it.
            stage("stopped_clients", ["mysql.activity"], 1, answers=True)
            with Newcomers(server) as alone:
                time.sleep(SECONDS_WITHOUT_POLLS)
            with Newcomers(server) as beside:
                stage("stopped_clients", ["mysql.activity"], max(rounds, POLLS_BESIDE_OTHERS))
            # This goes through the same list of sessions, and every monitoring sends it.
            with Newcomers(server) as monitored:
                server.sql("SHOW GLOBAL STATUS;SELECT SLEEP(0.25);\n" * POLLS_BESIDE_OTHERS)
            with Newcomers(server) as counting:
                own_sessions = server.count_own_sessions(POLLS_BESIDE_OTHERS)
            newcomers = {"alone": alone.took(), "beside_the_polls": beside.took(), "beside_show_global_status": monitored.took(),
                         "beside_the_count_of_own_sessions": counting.took()}
            print(f"  others who connect and leave: {json.dumps(newcomers)}\n  the count of Culprit's own sessions: {json.dumps(own_sessions)}", flush=True)
    if "mariadb.thread-pool" in reads and "groups" in server.size:
        with StalledGroup(server):
            stage("stalled", ["mariadb.thread-pool"], 1, answers=True)
    if questions:
        ask_about_cases(server, stage, questions, rounds)
    if in_a_cluster:
        # The numbers of the list are complete without it. If the question about the conflicts has none, the run says so at its end.
        try:
            measure_second_member(server, stage, in_a_cluster, rounds)
        except (OSError, RuntimeError, TimeoutError, subprocess.CalledProcessError) as error:
            print(f"  no second member of the cluster: {server.redacted(str(error))}", flush=True)
    return {"answers": kept, "cpu_percent_without_reads": busy, "steady_statement_ms": workload_took, "newcomers": newcomers,
            "count_of_own_sessions": own_sessions, "reads": found}


def without_answer(result):
    """Each read that has no usable numbers at a size where it was asked."""
    return [lost for name, measured in result["sizes"].items() for lost in read_cost.without_answer(measured["asked"], {"sizes": {name: measured}})]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("output", type=Path)
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--sizes", type=lambda text: text.split(","), help="only these. Without it, all that the product has")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--reads", type=lambda text: text.split(","), help="only these. Without it, all that a schedule could send")
    parser.add_argument("--memory-gb", type=int, help="of the container at every size, instead of its own")
    parser.add_argument("--record", action="store_true", help="write the worst numbers to the file of this release")
    parser.add_argument("--record-only", action="store_true", help="do that with an OUTPUT.json that is there already")
    parser.add_argument("--harness", help="the built test program of culprit-workspace")
    chosen = parser.parse_args()
    product = product_of(chosen.image)
    sizes = chosen.sizes or [name for name, size in SIZES.items() if size.get("product", product) == product]
    if unknown := set(sizes) - set(SIZES):
        parser.error(f"no such size: {', '.join(sorted(unknown))}")
    if chosen.record_only:
        result = json.loads(chosen.output.read_text())
    else:
        reads = chosen.reads or [*READS, *OWN_READS[product], *QUESTIONS, CONFLICTS, *(GROUP_READS[1:] if product == "mysql" else ())]
        read_cost.expect_something(reads, planted(SIZES["small"], "quiet", product))
        harness = chosen.harness or read_cost.harness()
        result = {"image": chosen.image, "measured_on": time.strftime("%Y-%m-%d"), "emulated_cpu": False,
                  "budget": read_cost.BUDGET, "sizes": {}}
        for name in sizes:
            size = SIZES[name] | ({"memory_gb": chosen.memory_gb} if chosen.memory_gb else {})
            alone = "members" not in size and "groups" not in size
            some = [read for read in reads if read in size.get("reads", reads) and not (alone and read in ("mysql.group-member-log", CONFLICTS))]
            started = time.monotonic()
            with Server(chosen.image, size) as server:
                result["server"] = server.sql("SELECT VERSION()", "--skip-column-names").strip()
                result["release"] = release_of(result["server"])
                if "statements" not in result:
                    result["statements"] = read_cost.fingerprints(PACKAGE, result["release"], reads)
                server.prepare()
                server.grow()
                print(f"{name}: grown in {time.monotonic() - started:.0f} s", flush=True)

                def keep(found, more=None):
                    result["sizes"][name] = {"size": size, "asked": some, "reads": found, **(more or {})}
                    chosen.output.write_text(json.dumps(result, indent=1) + "\n")

                measured = measure(server, harness, some, chosen.rounds, keep)
                keep(measured.pop("reads"), measured)
            print(f"{name}: measured after {time.monotonic() - started:.0f} s", flush=True)
    if chosen.record or chosen.record_only:
        read_cost.record(result, RECORDS / f"{result['release']}.json")
    # Every read has had its turn by now, and the numbers of the others are written.
    if lost := without_answer(result):
        sys.exit("no numbers for:\n" + "\n".join(lost))


if __name__ == "__main__":
    sys.exit(main())
