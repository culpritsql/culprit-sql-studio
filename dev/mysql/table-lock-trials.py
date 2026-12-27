"""Try on a real server which metadata lock waits for which other one.

    python3 dev/mysql/table-lock-trials.py <image> <name> [table | server]

Starts one server of its own in Docker, for example from `mysql:8.4`, and writes what it did to
`crates/engines/mysql/knowledge/src/metadata_locks/tried/<name>.txt` for the locks on a table, and to
`server-<name>.txt` for the locks on the whole server, on a schema or on a function. The tests of
`metadata_locks::conflicts` compare Culprit's rules with each of these files, so a new release needs only another run.
Takes a few minutes. The last word does only one of the two.

A line says what became of a request while another session had a lock (GRANTED) or waited for one (PENDING):
    GRANTED <lock> <request> waits | goes-on | depends
    PENDING <lock> <request> waits | goes-on | depends
Both locks have the type that the server lists, and "depends" means that the type alone doesn't settle it.
A pair without a PENDING line can't be told apart: whoever stops the first request stops the second one too.

No server lists who waits for a table that somebody flushed. Culprit writes it like a lock: whoever has the table open
has OPENED, a FLUSH TABLES asks for FLUSH, and whoever opens the table later asks for OPEN.
"""
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TRIED = ROOT / "crates/engines/mysql/knowledge/src/metadata_locks/tried"
NAME = "culprit-table-lock-trials"
SERVER = ["--performance-schema=ON", "--innodb-buffer-pool-size=512M", "--innodb-lock-wait-timeout=300",
          "--performance-schema-instrument=wait/lock/metadata/sql/mdl=ON",
          "--performance-schema-consumer-events-statements-current=ON"]
INDEXES = ("ADD INDEX a(padding,value), ADD INDEX b(value,padding), ADD INDEX c(padding,value,id), "
           "ADD INDEX d(value,id,padding)")
# Ways to get a lock and to keep it.
HOLDS = [
    ["HANDLER big OPEN"],
    ["BEGIN", "SELECT COUNT(*) FROM big WHERE id<3"],
    ["BEGIN", "UPDATE big SET value=value+1 WHERE id={row}"],
    ["BEGIN", "UPDATE LOW_PRIORITY big SET value=value+1 WHERE id={row}"],
    ["LOCK TABLES big READ"],
    ["LOCK TABLES big READ LOCAL"],
    ["LOCK TABLES big WRITE"],
    ["FLUSH TABLES big FOR EXPORT"],
    ["FLUSH TABLES big WITH READ LOCK"],
    ["BACKUP LOCK big"],
    # The second table of the list is taken, so the lock on the first one stays.
    ["RENAME TABLE big TO big2, zz TO zz2"],
]
# These keep their lock only while they run.
BUILDS = [
    [f"ALTER TABLE big {INDEXES}, ALGORITHM=INPLACE, LOCK=NONE"],
    [f"ALTER TABLE big {INDEXES}, ALGORITHM=INPLACE, LOCK=EXCLUSIVE"],
    [f"ALTER TABLE big {INDEXES}, ALGORITHM=COPY, LOCK=SHARED"],
    ["OPTIMIZE TABLE big"],
]
ASKS = [
    *HOLDS[:5],
    ["LOCK TABLES big WRITE"],
    ["FLUSH TABLES big FOR EXPORT"],
    ["RENAME TABLE big TO big2"],
    ["SHOW CREATE TABLE big"],
    ["ALTER TABLE big COMMENT='x'"],
]
# Locks that aren't on a table. A server refuses what it doesn't know, and is asked for the rest.
LONG_UPDATE = ["UPDATE big SET value=value+1 WHERE id<100000 AND SLEEP(0.01)=0"]
COMMIT = ["BEGIN", "REPLACE INTO zz VALUES (1000+{row})", "COMMIT"]
SERVER_HOLDS = [
    ["FLUSH TABLES WITH READ LOCK"],
    ["LOCK INSTANCE FOR BACKUP"],
    ["BACKUP STAGE START"],
    ["BACKUP STAGE START", "BACKUP STAGE FLUSH", "BACKUP STAGE BLOCK_DDL"],
    ["BACKUP STAGE START", "BACKUP STAGE FLUSH", "BACKUP STAGE BLOCK_DDL", "BACKUP STAGE BLOCK_COMMIT"],
    ["LOCK TABLES side.t WRITE"],
    ["BEGIN", "SELECT looked_up()"],
    ["SELECT GET_LOCK('own',0)"],
    LONG_UPDATE,
    BUILDS[2],
    # It has the schema and waits for the table of a transaction.
    ["DROP DATABASE side"],
]
SERVER_ASKS = [
    LONG_UPDATE,
    COMMIT,
    ["ALTER TABLE big COMMENT='x'"],
    ["ALTER TABLE side.t COMMENT='x'"],
    ["CREATE TABLE side.made(id int)"],
    ["DROP DATABASE side"],
    ["DROP FUNCTION looked_up"],
    ["SELECT looked_up(), SLEEP(5)"],
    ["SELECT GET_LOCK('own',100)"],
    ["FLUSH TABLES WITH READ LOCK"],
    ["LOCK INSTANCE FOR BACKUP"],
    ["BACKUP STAGE START"],
]
# Ways to have the table open.
KEEPS_OPEN = [["SELECT COUNT(*) FROM big WHERE SLEEP(0.0005)=0"], ["LOCK TABLES big READ"], ["HANDLER big OPEN"]]
# What has to have a lock first, so that a statement keeps its own ones while it waits.
BEFORE = {str(HOLDS[-1]): "SELECT COUNT(*) FROM zz", str(["DROP DATABASE side"]): "SELECT COUNT(*) FROM side.t"}
# What the server says about a session that has the lock and still runs.
RUNNING = {str(way): ("copy", "alter") for way in BUILDS}
RUNNING |= {str(way): ("sleep",) for way in (LONG_UPDATE, KEEPS_OPEN[0])}
RUNNING[str(["DROP DATABASE side"])] = ("table metadata lock",)
ON_A_TABLE = "m.OBJECT_TYPE='TABLE' AND m.OBJECT_SCHEMA='probe' AND m.OBJECT_NAME='big'"
ELSEWHERE = "m.OBJECT_TYPE<>'TABLE'"
# MariaDB lists no type for LOCK TABLES ... READ while it waits, and SHARED_READ once it has the lock. MySQL 5.7 does
# the latter for READ LOCAL. Only such a lock on the data outlives the statement that opened the table.
TICKETS = """SELECT CONCAT_WS('|',t.PROCESSLIST_ID,m.LOCK_STATUS,
    CONCAT_WS('.',m.OBJECT_TYPE,m.OBJECT_SCHEMA,m.OBJECT_NAME),
    IF(m.LOCK_TYPE='' OR m.LOCK_TYPE='SHARED_READ' AND r.thread IS NOT NULL,'SHARED_READ_ONLY',m.LOCK_TYPE),
    COALESCE(t.PROCESSLIST_STATE,''))
  FROM performance_schema.metadata_locks m JOIN performance_schema.threads t ON t.THREAD_ID=m.OWNER_THREAD_ID
  LEFT JOIN (SELECT DISTINCT h.OWNER_THREAD_ID AS thread FROM performance_schema.table_handles h
    JOIN performance_schema.events_statements_current s ON s.THREAD_ID=h.OWNER_THREAD_ID AND s.NESTING_EVENT_LEVEL=0
    WHERE h.OBJECT_SCHEMA='probe' AND h.OBJECT_NAME='big' AND h.EXTERNAL_LOCK='READ EXTERNAL'
      AND (s.END_EVENT_ID IS NOT NULL OR h.OWNER_EVENT_ID<=s.EVENT_ID)) r ON r.thread=m.OWNER_THREAD_ID
  WHERE t.PROCESSLIST_ID IS NOT NULL AND """


def docker(*arguments):
    return subprocess.run(["docker", *arguments], capture_output=True, text=True)


class Session:
    def __init__(self, server, database="probe"):
        self.process = subprocess.Popen([*server.client, database], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, text=True)
        self.lines, self.errors = queue.Queue(), None
        threading.Thread(target=self.listen, daemon=True).start()
        self.id = int(self.ask("SELECT CONNECTION_ID()")[0])

    def listen(self):
        for line in self.process.stdout:
            if line.startswith("ended-with-errors "):
                self.errors = int(line.split()[1])
            else:
                self.lines.put(line.rstrip("\n"))
        self.lines.put(None)

    def send(self, sql):
        self.process.stdin.write(sql + ";\n")
        self.process.stdin.flush()

    def run(self, statements, row):
        for sql in statements:
            self.send(sql.format(row=row))
        self.send("SELECT CONCAT('ended-with-errors ', @@error_count)")

    def ask(self, sql):
        self.send(sql)
        self.send("SELECT 'end-of-answer'")
        rows = []
        while (line := self.lines.get(timeout=300)) != "end-of-answer":
            if line is None:
                raise RuntimeError(f"the session ended: {sql}")
            rows.append(line)
        return rows

    def close(self):
        self.process.kill()
        self.process.wait()


class Server:
    def __init__(self, image):
        password = "probe-only"
        started = docker("run", "-d", "--name", NAME, "--memory", "2g", "--cpus", "2",
                         "-e", f"MYSQL_ROOT_PASSWORD={password}",
                         "-e", f"MARIADB_ROOT_PASSWORD={password}", image, *SERVER)
        if started.returncode:
            sys.exit(started.stderr)
        self.container, self.row, self.watched = started.stdout.strip(), 0, ON_A_TABLE
        program = "mysql" if docker("exec", self.container, "which", "mariadb").returncode else "mariadb"
        self.client = ["docker", "exec", "-i", "-e", f"MYSQL_PWD={password}", self.container, program, "-h",
                       "127.0.0.1", "-uroot", "-nNBf", "--unbuffered"]

    def prepare(self):
        # While the image sets itself up, its server listens only on a socket.
        for _ in range(300):
            if subprocess.run([*self.client, "-e", "SELECT 1"], capture_output=True).returncode == 0:
                break
            time.sleep(1)
        self.control = Session(self, "mysql")
        double = "INSERT INTO probe.big(value,padding) SELECT value,padding FROM probe.big"
        for sql in ["CREATE DATABASE probe", "CREATE TABLE probe.zz(id int PRIMARY KEY)",
                    "INSERT INTO probe.zz VALUES (1)",
                    "CREATE TABLE probe.big(id int AUTO_INCREMENT PRIMARY KEY, value int, padding char(100))",
                    "INSERT INTO probe.big(value,padding) VALUES (1,REPEAT('x',100))", *[double] * 20]:
            self.control.ask(sql)
        self.restore()
        return self.control.ask("SELECT VERSION()")[0]

    def restore(self):
        """What a statement of the trial before took away."""
        for table in ("big", "zz"):
            if not self.control.ask(f"SHOW TABLES FROM probe LIKE '{table}'"):
                self.control.ask(f"RENAME TABLE probe.{table}2 TO probe.{table}")
        for sql in ("CREATE DATABASE IF NOT EXISTS side", "CREATE TABLE IF NOT EXISTS side.t(id int)",
                    "DROP TABLE IF EXISTS side.made", "DROP FUNCTION IF EXISTS probe.looked_up",
                    "CREATE FUNCTION probe.looked_up() RETURNS int DETERMINISTIC NO SQL RETURN 1"):
            self.control.ask(sql)

    def tickets(self):
        """Which of the watched locks a session has and waits for, each with its object, and what it does."""
        found = {}
        for line in self.control.ask(TICKETS + self.watched):
            session, status, item, mode, state = line.split("|")
            own = found.setdefault(int(session), {"GRANTED": set(), "PENDING": set()})
            own["state"] = state
            own[status].add((item, mode))
        return lambda session: found.get(session.id, {"GRANTED": set(), "PENDING": set(), "state": ""})

    def until(self, reached, seconds=20):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            tickets = self.tickets()
            if reached(tickets):
                return tickets
            time.sleep(0.03)
        return None

    def start(self, sessions, statements):
        session = Session(self)
        sessions.append(session)
        self.row += 1
        session.run(statements, self.row % 1000 + 1)
        return session

    def hold(self, sessions, way):
        if before := BEFORE.get(str(way)):
            other = self.start(sessions, ["BEGIN", before])
            self.until(lambda _: other.errors is not None)
        holder = self.start(sessions, way)

        def has_it(tickets):
            own = tickets(holder)
            if holder.errors or own["PENDING"] or not own["GRANTED"]:
                return bool(holder.errors)
            if states := RUNNING.get(str(way)):
                return any(state in own["state"] for state in states) and "preparing" not in own["state"]
            return str(way) in BEFORE or holder.errors is not None
        self.until(has_it)
        return holder

    def writer(self, sessions, way):
        """A transaction has to write before somebody stops all writes."""
        if way != COMMIT:
            return None
        writer = self.start(sessions, COMMIT[:-1])
        self.until(lambda _: writer.errors is not None)
        return writer

    def ask_for(self, sessions, way, writer=None):
        """Until the request waits, has ended, or has run with its lock for a moment."""
        if writer:
            writer.errors = None
            writer.run(COMMIT[-1:], 0)
        asking, running, end = writer or self.start(sessions, way), [], time.monotonic() + 20
        while time.monotonic() < end:
            ended = asking.errors is not None
            tickets = self.tickets()
            if tickets(asking)["PENDING"] or ended:
                return asking, tickets
            if tickets(asking)["GRANTED"]:
                running.append(time.monotonic())
            else:
                running.clear()
            if running and running[-1] - running[0] > 0.3:
                return asking, tickets
            time.sleep(0.03)
        return asking, None

    def end(self, sessions):
        for session in reversed(sessions):
            self.control.ask(f"KILL {session.id}")
            session.close()
        for session in sessions:
            while self.control.ask(f"SELECT 1 FROM information_schema.PROCESSLIST WHERE ID={session.id}"):
                time.sleep(0.05)
        self.restore()

    def beside_a_holder(self, held, asked):
        """[(object, lock, request, outcome)], or `None` if the holder went on in the meantime."""
        sessions = []
        try:
            writer = self.writer(sessions, asked)
            holder = self.hold(sessions, held)
            if holder.errors:
                return []
            asking, tickets = self.ask_for(sessions, asked, writer)
            if tickets is None or asking.errors:
                return []
            has = tickets(holder)
            if has["PENDING"] or not has["GRANTED"]:
                return None
            facts = []
            for item in {item for item, _ in has["GRANTED"]}:
                if len(locks := on(has["GRANTED"], item)) == 1:
                    facts += became_of(item, *locks, tickets(asking), asking)
            return facts
        finally:
            self.end(sessions)

    def behind_a_waiter(self, held, first, asked):
        """The same for whoever waits first, and which locks were granted to it besides."""
        sessions = []
        try:
            writers = [self.writer(sessions, way) for way in (first, asked)]
            holder = self.hold(sessions, held)
            waiting, waits = self.ask_for(sessions, first, writers[0])
            asking, tickets = self.ask_for(sessions, asked, writers[1])
            if waits is None or tickets is None or asking.errors:
                return []
            has, queued = tickets(holder), tickets(waiting)
            # An ALTER that goes on in the meantime can wait for its next lock behind the one that asks.
            if has["PENDING"] or not has["GRANTED"] or len(queued["PENDING"]) != 1 or queued != waits(waiting):
                return None
            [(item, lock)] = queued["PENDING"]
            return [(*fact, on(queued["GRANTED"], item)) for fact in became_of(item, lock, tickets(asking), asking)]
        finally:
            self.end(sessions)


    def is_kept_waiting(self, session):
        """Whether a statement waits for a flushed table instead of running to its end."""
        end = time.monotonic() + 20
        while time.monotonic() < end and session.errors is None:
            state = self.control.ask(f"SELECT STATE FROM information_schema.PROCESSLIST WHERE ID={session.id}")
            if state == ["Waiting for table flush"]:
                return True
            time.sleep(0.03)
        return False

    def flush(self, way):
        """[(status, lock, request, outcome)] of a FLUSH TABLES while somebody has the table open."""
        sessions, facts = [], []
        try:
            self.hold(sessions, way)
            waiting = []
            for request, sql in (("FLUSH", "FLUSH TABLES"), ("OPEN", "SELECT COUNT(*) FROM big WHERE id<3")):
                session = self.start(sessions, [sql])
                waiting += [session] * self.is_kept_waiting(session)
                facts.append(("GRANTED", "OPENED", request, "waits" if session in waiting else "goes-on"))
            if len(waiting) == 2:
                flush, later = waiting
                self.control.ask(f"KILL {flush.id}")
                time.sleep(1)
                # Whoever still waits doesn't wait for the FLUSH.
                facts.append(("PENDING", "FLUSH", "OPEN", "goes-on" if self.is_kept_waiting(later) else "waits"))
            return facts
        finally:
            self.end(sessions)


def on(locks, item):
    return {mode for other, mode in locks if other == item}


def became_of(item, lock, own, asking):
    """[(object, lock, request, outcome)]. Nobody sees a lock whose statement is over at once, so its type is `None`."""
    facts = [(item, lock, mode, "waits") for mode in on(own["PENDING"], item)]
    facts += [(item, lock, mode, "goes-on") for mode in on(own["GRANTED"], item)]
    return facts or [(item, lock, None, "goes-on")] * (asking.errors == 0)


def retried(trial, *arguments):
    for _ in range(4):
        if (found := trial(*arguments)) is not None:
            return found
    return []


def holders_between(holds, did, first, asked):
    """Who stops the first request and not the second one, so that the second one can only wait for the first. An ALTER
    asks for one lock after the other, so there is one holder for each lock that the first request can wait for."""
    found = {}
    for held in holds:
        for item, request, outcome in did[str(held), str(first)]:
            through = any(other == item and what == "goes-on" for other, _, what in did[str(held), str(asked)])
            if outcome == "waits" and through:
                found.setdefault((item, request), held)
    return found.values()


def add(known, lock, request, outcome):
    known[lock, request] = outcome if known.get((lock, request), outcome) == outcome else "depends"


def tried(server, holds, asks):
    wanted, seen, granted, pending = {}, {}, {}, {}

    def named(asked, facts):
        """A statement that ran to its end got every lock that it waited for in another trial."""
        for item, lock, request, outcome, *others in facts:
            for mode in [request] if request else sorted(wanted.get((str(asked), item), ())):
                yield item, lock, mode, outcome, *others

    for held in holds:
        for asked in asks:
            seen[str(held), str(asked)] = facts = retried(server.beside_a_holder, held, asked)
            for item, _, request, _ in facts:
                if request:
                    wanted.setdefault((str(asked), item), set()).add(request)
    did = {}
    for held in holds:
        for asked in asks:
            facts = list(named(asked, seen[str(held), str(asked)]))
            did[str(held), str(asked)] = {(item, request, outcome) for item, _, request, outcome in facts}
            for _, *fact in facts:
                add(granted, *fact)
    for first in asks:
        for asked in asks:
            for held in holders_between(holds, did, first, asked):
                facts = retried(server.behind_a_waiter, held, first, asked)
                for item, lock, request, outcome, others in named(asked, facts):
                    through = (item, request, "goes-on") in did[str(held), str(asked)]
                    if through and all(granted.get((other, request)) == "goes-on" for other in others):
                        add(pending, lock, request, outcome)
    return granted, pending


def main(image, name, only=None):
    server = Server(image)
    try:
        version = server.prepare()
        for part, file, watched, holds, asks in [("table", name, ON_A_TABLE, HOLDS + BUILDS, ASKS),
                                                 ("server", f"server-{name}", ELSEWHERE, SERVER_HOLDS, SERVER_ASKS)]:
            if only not in (None, part):
                continue
            server.watched = watched
            granted, pending = tried(server, holds, asks)
            if part == "server":
                server.watched = ON_A_TABLE
                for way in KEEPS_OPEN:
                    for status, *fact in server.flush(way):
                        add(granted if status == "GRANTED" else pending, *fact)
            lines = [f"{status} {lock} {request} {outcome}\n"
                     for status, known in (("GRANTED", granted), ("PENDING", pending))
                     for (lock, request), outcome in sorted(known.items())]
            TRIED.mkdir(exist_ok=True)
            lines.insert(0, f"# {version}, written by dev/mysql/table-lock-trials.py\n")
            (TRIED / f"{file}.txt").write_text("".join(lines))
            print(f"{version}, {part}: {len(granted)} pairs with a holder, {len(pending)} with a waiter", flush=True)
    finally:
        docker("rm", "-f", "-v", server.container)


if __name__ == "__main__":
    main(*sys.argv[1:])
