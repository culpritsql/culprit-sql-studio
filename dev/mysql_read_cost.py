#!/usr/bin/env python3
"""Measure what each read of MySQL and MariaDB costs the server, at several sizes, on a disposable server of its own.

usage: python3 -B dev/mysql_read_cost.py OUTPUT.json [--image mysql:8.4] [--sizes small,medium,large,sequences,cluster,group]
       [--rounds 5] [--reads ID,...] [--memory-gb N] [--record]
       python3 -B dev/mysql_read_cost.py OUTPUT.json --record-only

The numbers are the server's own. The Performance Schema counts for each login how long its statements took, how many rows they looked
at, and which temporary tables they made. The processor time comes from there too on MySQL, and from `userstat` on MariaDB. Neither has
what it takes to open a connection. One stage lists the locks on tables that a read holds, and its dearest statements. `--record` writes
the worst numbers to the file of this release, and `--record-only` does that later from an OUTPUT.json, on a machine without Docker.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import time

import read_cost
from read_cost import Planted

IMAGE = "mysql:8.4"
# The other sessions come from this image for every server, because MySQL's own images don't have such a client.
OTHERS_IMAGE, OTHERS_PROGRAM = "mariadb:11.8", "mariadb-slap"
PACKAGE = "culprit-mysql-knowledge"
RECORDS = read_cost.ROOT / "crates/engines/mysql/knowledge/src/reads/capture/recipes/measured_cost"
READER, DATABASE = "culprit_reader", "measured"
# The image lets the server write there, and it isn't the data directory, which has to be empty at the first start.
ERROR_LOG = "/var/lib/mysql-files/measured.err"
# The reads that a schedule can send without the name of a session, a member or a statement.
READS = ("mysql.activity", "mysql.deadlock-history", "mysql.statement-counters", "mysql.operational", "mysql.replication", "mysql.settings",
         "mysql.tables", "mysql.indexes", "mysql.sequences")
# Those that only one of the two products has.
OWN_READS = {"mysql": ("mysql.native-failures", "mysql.group-replication"), "mariadb": ("mariadb.galera", "mariadb.thread-pool")}
# These need the name of a session or a member, so the collector asks them about an open incident. The script makes the trouble.
QUESTIONS = ("mysql.blocking", "mysql.metadata-lock-context", "mysql.current-request-work")
GROUP_READS = ("mysql.group-replication", "mysql.group-member-log")
# These look into files. All others only ask what the server has in its memory anyway.
CATALOGS = ("mysql.tables", "mysql.indexes", "mysql.sequences")
# `digests` are the statements that the server knows apart, and `places` how many it has room for. By default it's 10,000 or fewer. Each
# table has a column that counts by itself. `log` is the number of lines in the error log. The last two sizes are for what needs other
# options of the server, and for its reads only. MariaDB is one member of a Galera cluster there and has a pool of threads, and MySQL is
# one of three members of a group.
SIZES = {
    "small": dict(tables=100, digests=500, places=10000, sessions=20, waiting=4, connections=151, channels=2, log=200, memory_gb=4),
    "medium": dict(tables=2000, digests=9000, places=10000, sessions=200, waiting=40, connections=500, channels=6, log=5000, memory_gb=4),
    "large": dict(tables=10000, digests=45000, places=50000, sessions=1000, waiting=200, connections=1500, channels=30, log=30000, memory_gb=8),
    "sequences": dict(tables=20000, digests=500, places=10000, sessions=20, waiting=4, connections=151, channels=0, log=200, memory_gb=4),
    "cluster": dict(tables=100, digests=500, places=10000, sessions=1000, waiting=200, connections=1500, channels=0, log=200, memory_gb=8,
                    groups=128, product="mariadb", reads=OWN_READS["mariadb"]),
    "group": dict(tables=100, digests=500, places=10000, sessions=20, waiting=4, connections=151, channels=0, log=30000, memory_gb=4,
                  members=3, product="mysql", reads=GROUP_READS),
}
# A request that runs this long opens an incident by itself.
LONG_REQUEST_SECONDS = 310
# The stages in which other sessions work and wait.
BUSY = ("beside", "detail")
# One trouble behind each list that has no room for everything, last by its name and by its number. Nobody may miss it.
FULL_TABLE, LAST_NUMBERS = "z_last", 254
ONLY_ONCE = "MY-012899"
FAILED_RUNS = 7
STALLED_QUEUE = 6
OPEN_FILES = ("--ulimit", "nofile=65536:65536")
# Whoever changes a row or adds a column to a table doesn't wait for one of these.
WEAK_LOCKS = ("INTENTION_EXCLUSIVE", "SHARED", "SHARED_HIGH_PRIO", "SHARED_READ")
FILE_WAITS = "performance_schema.events_waits_summary_by_account_by_event_name"
# What the whole server counted, so it's only about a read while nothing else runs.
SERVER_COUNTERS = {"Innodb_buffer_pool_read_requests": "logical_reads", "Innodb_buffer_pool_reads": "physical_reads", "Innodb_os_log_written": "log_bytes",
                   "Opened_tables": "tables_opened"}


def planted(size, stage):
    """What each read has to show in a stage, because this script put it there. A list of sessions or statements that has no room for all
    of them says so."""
    busy, changing = stage in BUSY, stage == "waits_for_a_change"
    # A migration has one of the tables locked then, and MariaDB can't open it.
    tables, used = size["tables"] - changing, min(size["tables"], size["digests"])
    names, rows_with = read_cost.names, read_cost.rows_with
    bodies = lambda records, kind: [record["data"]["body"]["data"] for record in records if record["data"].get("body", {}).get("kind") == kind]
    sessions = lambda fits: lambda records: len({record["data"]["key"]["session"]["id"] for record in records if fits(record["data"])})
    # Nobody else here has a transaction for so long.
    holds = lambda session: not session["waiting_on_lock"] and int(session["transaction_age_ms"] or 0) > 10_000
    waits = lambda session: session["waiting_on_lock"]
    runs_alone = lambda session: not session["idle"] and session["transaction_age_ms"] is None
    crowd, asked = stage == "open_transactions", int(stage in ("open_case", "detail"))
    members = size.get("members", 0)
    activity, digests = "mysql-current-activity", "performance_schema.events_statements_summary_by_digest"
    return {
        "mysql.activity": [
            Planted(activity, size["sessions"] + busy * (size["waiting"] + 1), "sessions", sessions(lambda _: True)),
            Planted(activity, busy * size["waiting"], "sessions that wait", sessions(waits)),
            Planted(activity, int(busy), "session that waits", sessions(waits), even_if_cut=True),
            Planted(activity, int(busy), "session that has the row", sessions(holds), even_if_cut=True),
            Planted(activity, int(crowd), "long statement without a transaction", sessions(runs_alone), even_if_cut=True)],
        "mysql.deadlock-history": [Planted("the latest deadlock", 1, "deadlock", lambda records: sum(record["stream"] == "deadlock-events" for record in records))],
        "mysql.statement-counters": [
            Planted(digests, size["digests"], "statements", lambda records: max((found["statements"] for found in bodies(records, "statement-population")), default=0)),
            Planted(digests, 100, "statements with their counters", lambda records: sum(len(block["statements"]) for block in bodies(records, "statement-counter-block"))),
            Planted(digests, 1, "statement that always fails", lambda records: sum(map(always_fails, bodies(records, "statement-counter-block"))), even_if_cut=True)],
        "mysql.operational": [
            Planted("global-status", 1), Planted("information_schema.innodb_metrics", 1), Planted("performance_schema.file_summary_by_instance", 1),
            Planted("performance_schema.table_io_waits_summary_by_table", used, "used tables"),
            Planted("information_schema.innodb_trx", busy * (size["waiting"] + 1), "open transactions")],
        "mysql.replication": [Planted("replication-channels", size["channels"], "channels")],
        # Those that the script sets itself.
        "mysql.settings": [Planted("global-variables", 4, "settings", names(r'"(?:max_connections|innodb_buffer_pool_size|innodb_flush_log_at_trx_commit|'
                                                                          r'performance_schema_digests_size)"'))],
        "mysql.tables": [Planted("information_schema.tables", tables, "tables", names(r"\bt_\d+\b"))],
        # The key of each table, and one more.
        "mysql.indexes": [Planted("information_schema.statistics", 2 * tables, "indexes", rows_with(None, r"\bt_\d+\b"))],
        # The script put 20 rows into each table.
        "mysql.sequences": [Planted("information_schema.tables", tables, "columns", names(r"\bt_\d+\b")),
                            Planted("information_schema.tables", tables, "columns with their value", rows_with(None, r'"2[01]"'), value=True),
                            Planted("information_schema.tables", 1, "nearly full column", rows_with(None, rf"\b{FULL_TABLE}\b.*\b{LAST_NUMBERS}\b"), even_if_cut=True)],
        # Every third line that the script wrote is an error, and one of them is there only once, before many others.
        "mysql.native-failures": [Planted("native failures", 20, "errors", rows_with(None, "MY-013183"), even_if_cut=True),
                                  Planted("native failures", 1, "error that is there once", rows_with(None, ONLY_ONCE), even_if_cut=True)],
        "mysql.group-replication": [Planted("group-replication-members", members, "members")],
        "mysql.blocking": [Planted("mysql-blocking", asked, "session that has the row", sessions(holds), even_if_cut=True),
                           Planted("mysql-blocking", asked, "session that waits", sessions(waits), even_if_cut=True)],
        "mysql.metadata-lock-context": [Planted("mysql-metadata-lock-context", 2 * asked, "sessions at the locked table", sessions(lambda _: True))],
        "mysql.current-request-work": [Planted("mysql-current-request-work", asked, "request")],
        "mysql.group-member-log": [Planted("mysql-group-member-log", int(stage == "open_case"), "member that left", rows_with(None, '"removed"'))],
        "mariadb.galera": [Planted("mariadb-galera", int("groups" in size), "member")],
        # A group that takes its work isn't in the list.
        "mariadb.thread-pool": [Planted("information_schema.thread_pool_groups", int(stage == "stalled"), "stalled group", even_if_cut=True)],
    }


def always_fails(block):
    """How many statements of a block have failed as often as the one that the script planted, and in each of their runs."""
    names = [counter["key"]["kind"] for counter in block["totals"]]
    if not {"executions", "errors"} <= set(names):
        return 0
    runs, errors = names.index("executions"), names.index("errors")
    return sum(numbers[runs] == numbers[errors] == FAILED_RUNS for _, _, _, numbers, *_ in block["statements"])


def product_of(image):
    return "mariadb" if "mariadb" in image else "mysql"


def release_of(version):
    """The name of the file with the numbers of a release, as the test beside it has it."""
    return f"{product_of(version.lower())}-{'.'.join(version.split('.')[:2])}"


def table(text):
    """The rows of an answer of the client, by the names of its columns."""
    head, *rows = [line.split("\t") for line in text.splitlines()] or [[]]
    return [{name.upper(): None if value == "NULL" else value for name, value in zip(head, row, strict=True)} for row in rows]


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
        super().__init__(memory_gb=size["memory_gb"])
        self.image, self.size, self.product = image, size, product_of(image)
        self.reader_password = f"Cost!{secrets.token_hex(16)}Aa9"
        self.secrets.append(self.reader_password)
        self.program = "mariadb" if self.product == "mariadb" else "mysql"
        # Whether nothing but the reads runs, and whether the stage lists statements and locks.
        self.alone, self.listing, self.watching, self.before = False, False, False, {}

    def options(self):
        size = self.size
        # A connection that ends before its login counts as an error of the client, and after a hundred of them the server refuses its address.
        options = {"max-connect-errors": 1000000, "performance-schema": "ON", "performance-schema-instrument": "wait/lock/metadata/sql/mdl=ON", "performance-schema-digests-size": size["places"],
                   "performance-schema-consumer-events-statements-current": "ON",
                   "max-connections": size["connections"], "innodb-buffer-pool-size": "1G", "innodb-flush-log-at-trx-commit": 2, "server-id": 1}
        if self.product == "mysql":
            options |= {"log-error": ERROR_LOG, "log-error-verbosity": 3, "performance-schema-consumer-events-statements-cpu": "ON"}
        else:
            options |= {"userstat": "ON"}
        if size.get("members"):
            words = [*Group.options(1), *(f"--{name}={value}" for name, value in options.items())]
        else:
            words = ["--skip-log-bin", *(f"--{name}={value}" for name, value in options.items())]
        if groups := size.get("groups"):
            self.image, library = galera_image(self.image)
            print(f"the cluster runs in {self.image}", flush=True)
            words += ["--thread-handling=pool-of-threads", f"--thread-pool-size={groups}", f"--wsrep-provider={library}", "--wsrep-on=ON",
                      "--wsrep-cluster-address=gcomm://", "--wsrep-new-cluster", "--binlog-format=ROW", "--innodb-autoinc-lock-mode=2"]
        return words

    def start(self):
        self.run(self.image, *self.options(), port=3306, environment={"MYSQL_ROOT_PASSWORD": self.password, "MYSQL_DATABASE": DATABASE},
                 options=("--stop-timeout", "120", *OPEN_FILES))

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

    def client(self, text, *options):
        """Send SQL with the server's own client. The password comes through the environment."""
        command = ["docker", "exec", "-i", "-e", "MYSQL_PWD", self.name, self.program, "--protocol=TCP",
                   "--host=127.0.0.1", "--user=root", "--batch", "--default-character-set=utf8mb4", *options, DATABASE]
        return subprocess.run(command, input=text, capture_output=True, text=True, env={**os.environ, "MYSQL_PWD": self.password})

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
        self.sql(f"CREATE TABLE {FULL_TABLE}(id TINYINT UNSIGNED AUTO_INCREMENT PRIMARY KEY); INSERT INTO {FULL_TABLE} VALUES ({LAST_NUMBERS - 1});")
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
        # The one that always fails is cheap, and more statements than a list has places for run more often.
        self.many([f"SELECT id AS often_{i} FROM hot WHERE id = 1;" for i in range(40)] * (FAILED_RUNS + 3))
        failed = [self.client("SELECT 1 AS always_fails FROM hot WHERE id = (SELECT id FROM hot);").returncode for _ in range(FAILED_RUNS)]
        if not all(failed):
            raise RuntimeError("the statement that always fails has not failed")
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

    def have_a_deadlock(self):
        """Two sessions want the row that the other one has. The server ends one of them, and remembers the latest such case."""
        change = lambda row: f"UPDATE hot SET changes = changes + 1 WHERE id = {row};"
        with ThreadPoolExecutor(2) as sessions:
            ended = list(sessions.map(lambda rows: self.client(f"BEGIN; {change(rows[0])} DO SLEEP(3); {change(rows[1])} ROLLBACK;"), ((62, 63), (63, 62))))
        if sum("Deadlock found" in one.stderr for one in ended) != 1:
            raise RuntimeError(f"no deadlock: {self.redacted(' '.join(one.stderr for one in ended))}")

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
        # The numbers of the other logins are in another table, and stay.
        # The other members of a group don't have the script's own tables.
        self.sql(f"SET sql_log_bin = 0; TRUNCATE performance_schema.events_statements_summary_by_account_by_event_name; TRUNCATE {FILE_WAITS};"
                 + ("FLUSH USER_STATISTICS;" if self.product == "mariadb" else "")
                 + ("TRUNCATE performance_schema.events_statements_history_long;" if self.listing else "")
                 + ("TRUNCATE measuring.seen;" if self.watching else ""))
        self.before = self.server_counters()

    def counted(self):
        """What the server counted since then."""
        self.settle()
        after = self.server_counters()
        used = from_statements(self.statements())
        if not used["statements"]:
            raise RuntimeError("the server counted no statement of a read, so nothing says what it cost")
        used["file_ms"] = self.file_ms()
        if self.product == "mariadb":
            seconds = self.sql(f"SELECT CPU_TIME FROM information_schema.USER_STATISTICS WHERE USER = '{READER}'", "--skip-column-names").strip()
            used["cpu_ms"] = round(float(seconds) * 1000)
        if self.alone:
            used |= {name: after[name] - self.before[name] for name in after}
        if self.watching:
            seen = self.table("SELECT COALESCE(MAX(locks), 0) AS locks, COUNT(*) AS looks, COALESCE(GROUP_CONCAT(DISTINCT modes), '') AS modes FROM measuring.seen")[0]
            used |= {"locks": int(seen["LOCKS"]), "looks": int(seen["LOOKS"]), "strong_locks": sorted(set(filter(None, seen["MODES"].split(","))) - set(WEAK_LOCKS))}
        if self.listing:
            dearest = self.table("SELECT REPLACE(REPLACE(SQL_TEXT, '\\n', ' '), '\\t', ' ') AS statement, TIMER_WAIT, ROWS_EXAMINED, CREATED_TMP_DISK_TABLES "
                                 "FROM performance_schema.events_statements_history_long WHERE SQL_TEXT LIKE '/* culprit */%' ORDER BY TIMER_WAIT DESC LIMIT 5")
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
        except (RuntimeError, TimeoutError):
            self.server.show(["docker", "logs", "--tail", "20", self.name])
            self.__exit__()
            raise
        return self

    def are_there(self):
        return len(self.server.sessions_of(f"USER = '{self.user}'")) >= self.clients

    def __exit__(self, *_):
        subprocess.run(["docker", "rm", "--force", "--volumes", self.name], check=False, stdout=subprocess.DEVNULL)
        # A session that waits for a lock doesn't notice that its client is gone.
        self.server.end_sessions(f"USER = '{self.user}'")


class Statement:
    """One session that holds something until the block ends."""

    def __init__(self, server, sql, *, runs):
        self.server, self.sql, self.found = server, sql, f"INFO LIKE '{runs}%'"

    def __enter__(self):
        self.process = subprocess.Popen(["docker", "exec", "-i", "-e", "MYSQL_PWD", self.server.name, self.server.program,
                                         "--protocol=TCP", "--host=127.0.0.1", "--user=root", DATABASE], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL, text=True, env={**os.environ, "MYSQL_PWD": self.server.password})
        self.process.stdin.write(self.sql)
        self.process.stdin.close()
        self.server.wait_for(lambda: len(self.server.sessions_of(self.found)) == 1, "the session beside the reads")
        return self

    def __exit__(self, *_):
        self.server.end_sessions(self.found)
        self.process.wait()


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
        super().__init__(server, "SET sql_log_bin = 0; SELECT GET_LOCK('measuring', 0); CALL measuring.watch();\n", runs="")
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


class StalledGroup:
    """One group of the thread pool computes, and others wait behind it for a thread that the pool may not start. Whoever connects next comes
    into another group, for as many connections as there are groups."""

    def __init__(self, server):
        self.server, self.groups = server, server.size["groups"]
        self.computes = Statement(server, "SELECT BENCHMARK(1000000000000, MD5('x')) AS computes;\n", runs="SELECT BENCHMARK")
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


def changes_of_tables(server):
    """A migration that has locked a table, and one that fills a new table. Nobody else gets at either of them."""
    return (Statement(server, "LOCK TABLES t_1 WRITE; SELECT SLEEP(86400), 'holds a table';\n", runs="SELECT SLEEP(86400), ''holds a table"),
            Statement(server, "CREATE TABLE loading AS SELECT SLEEP(86400) AS waits;\n", runs="CREATE TABLE loading"))


def ask_about_cases(server, stage, reads, rounds):
    """The collector asks these questions while the trouble goes on."""
    holder, waiting, _ = workload(server)
    table, _ = changes_of_tables(server)
    at_the_table = Sessions(server, "idle", f"SELECT customer FROM {DATABASE}.t_1 WHERE id = 1", 4)
    # A statement that only sleeps is no long request.
    long = Statement(server, "SELECT BENCHMARK(1000000000000, MD5('x')) AS runs_for_long;\n", runs="SELECT BENCHMARK")
    with long, holder, waiting, table, at_the_table:
        if "mysql.current-request-work" in reads:
            time.sleep(LONG_REQUEST_SECONDS)
        stage("open_case", reads, rounds)
        with Watch(server):
            stage("detail", reads, 1)


def measure_group(server, stage, reads, rounds):
    """The list of the members, and what the server logged about one that left."""
    server.begin_again()
    with Group(server) as group:
        if lists := [read for read in reads if read != "mysql.group-member-log"]:
            stage("quiet", lists, rounds)
            with Watch(server):
                stage("detail", lists, 1)
        if log := [read for read in reads if read not in lists]:
            server.start_counting()
            with ThreadPoolExecutor(1) as beside:
                left = beside.submit(group.loses_one)
                # Three lists with five minutes between them have to come first, and a run may only take so long.
                stage("open_case", log, max(rounds, 4))
                left.result()


def per_call(before, after):
    calls, took = (later - earlier for earlier, later in zip(before, after))
    return round(took / max(calls, 1), 4)


def measure(server, harness, reads, rounds, keep):
    """All stages of one size."""
    found = {}

    def stage(name, some, times):
        now = time.time()
        window = [time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at)) for at in (now - 3600, now)]
        connection = {"engine": "mysql", "port": server.port, "database": DATABASE, "user": READER, "options": {},
                      "has_case": any(read in (*QUESTIONS, "mysql.group-member-log") for read in some)}
        for read, runs in read_cost.send(server, harness, connection, some, times, window, planted(server.size, name)).items():
            found.setdefault(read, {})[name] = runs
            print(told(name, read, runs), flush=True)
        keep(found)

    server.alone = True
    if server.size.get("members"):
        measure_group(server, stage, reads, rounds)
        return {"reads": found}
    questions, reads = [read for read in reads if read in QUESTIONS], [read for read in reads if read not in QUESTIONS]
    for read in [read for read in reads if read in CATALOGS]:
        server.begin_again()
        server.list_statements(True)
        stage("cold", [read], 1)
    server.begin_again()
    server.fill_memory()
    server.nobody_costs_nothing()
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
            busy = 100 * (server.processor_seconds() - used) / (time.monotonic() - started) / read_cost.PROCESSORS
            between = server.work()
            stage("beside", reads, rounds)
            workload_took = {"alone": per_call(before, between), "beside_the_reads": per_call(between, server.work())}
            with Watch(server):
                stage("detail", reads, 2)
        table, new_table = changes_of_tables(server)
        with table, new_table:
            stage("waits_for_a_change", reads, 1)
    if "mysql.activity" in reads:
        crowd = Sessions(server, "idle", f"BEGIN;SELECT changes FROM {DATABASE}.hot WHERE id = 64;SELECT SLEEP(86400)", server.size["sessions"])
        with crowd, Statement(server, "SELECT SLEEP(86400) AS runs_for_long;\n", runs="SELECT SLEEP(86400) AS runs_for_long"):
            stage("open_transactions", ["mysql.activity"], rounds)
    if "mariadb.thread-pool" in reads and "groups" in server.size:
        with StalledGroup(server):
            stage("stalled", ["mariadb.thread-pool"], 1)
    if questions:
        ask_about_cases(server, stage, questions, rounds)
    return {"cpu_percent_without_reads": round(busy), "steady_statement_ms": workload_took, "reads": found}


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
        reads = chosen.reads or [*READS, *OWN_READS[product], *QUESTIONS, *(GROUP_READS[1:] if product == "mysql" else ())]
        read_cost.expect_something(reads, planted(SIZES["small"], "quiet"))
        harness = chosen.harness or read_cost.harness()
        result = {"image": chosen.image, "measured_on": time.strftime("%Y-%m-%d"), "emulated_cpu": False,
                  "budget": read_cost.BUDGET, "sizes": {}}
        for name in sizes:
            size = SIZES[name] | ({"memory_gb": chosen.memory_gb} if chosen.memory_gb else {})
            some = [read for read in reads if read in size.get("reads", reads) and (read != "mysql.group-member-log" or "members" in size)]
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
