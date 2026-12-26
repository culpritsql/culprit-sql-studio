"""Try on a real server which lock on a table waits for which other one.

    python3 dev/mysql/table-lock-trials.py <image> <name>

Starts one server of its own in Docker, for example from `mysql:8.4`, and writes what it did to
`crates/engines/mysql/knowledge/src/metadata_locks/tried/<name>.txt`. The tests of `metadata_locks::conflicts` compare
Culprit's rules with each of these files, so a new release needs only another run. Takes a few minutes.

A line says what became of a request while another session had a lock (GRANTED) or waited for one (PENDING):
    GRANTED <lock> <request> waits | goes-on | depends
    PENDING <lock> <request> waits | goes-on | depends
Both locks have the type that the server lists, and "depends" means that the type alone doesn't settle it.
A pair without a PENDING line can't be told apart: whoever stops the first request stops the second one too.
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
# MariaDB lists no type for LOCK TABLES ... READ while it waits, and SHARED_READ once it has the lock. MySQL 5.7 does
# the latter for READ LOCAL. Only such a lock on the data outlives the statement that opened the table.
TICKETS = """SELECT CONCAT_WS('|',t.PROCESSLIST_ID,m.LOCK_STATUS,
    IF(m.LOCK_TYPE='' OR m.LOCK_TYPE='SHARED_READ' AND r.thread IS NOT NULL,'SHARED_READ_ONLY',m.LOCK_TYPE),
    COALESCE(t.PROCESSLIST_STATE,''))
  FROM performance_schema.metadata_locks m JOIN performance_schema.threads t ON t.THREAD_ID=m.OWNER_THREAD_ID
  LEFT JOIN (SELECT DISTINCT h.OWNER_THREAD_ID AS thread FROM performance_schema.table_handles h
    JOIN performance_schema.events_statements_current s ON s.THREAD_ID=h.OWNER_THREAD_ID AND s.NESTING_EVENT_LEVEL=0
    WHERE h.OBJECT_SCHEMA='probe' AND h.OBJECT_NAME='big' AND h.EXTERNAL_LOCK='READ EXTERNAL'
      AND (s.END_EVENT_ID IS NOT NULL OR h.OWNER_EVENT_ID<=s.EVENT_ID)) r ON r.thread=m.OWNER_THREAD_ID
  WHERE t.PROCESSLIST_ID IS NOT NULL AND m.OBJECT_TYPE='TABLE' AND m.OBJECT_SCHEMA='probe' AND m.OBJECT_NAME='big'"""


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
        started = docker("run", "-d", "--name", NAME, "--memory", "2g", "--cpus", "2", "-e", f"MYSQL_ROOT_PASSWORD={password}",
                         "-e", f"MARIADB_ROOT_PASSWORD={password}", image, *SERVER)
        if started.returncode:
            sys.exit(started.stderr)
        self.container, self.row = started.stdout.strip(), 0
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
        return self.control.ask("SELECT VERSION()")[0]

    def tickets(self):
        """Which locks on the table a session has and waits for, and what it says that it does."""
        found = {}
        for line in self.control.ask(TICKETS):
            session, status, mode, state = line.split("|")
            own = found.setdefault(int(session), {"GRANTED": set(), "PENDING": set()})
            own["state"] = state
            own[status].add(mode)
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
        if way == HOLDS[-1]:
            other = self.start(sessions, ["BEGIN", "SELECT COUNT(*) FROM zz"])
            self.until(lambda _: other.errors is not None)
        holder = self.start(sessions, way)

        def has_it(tickets):
            own = tickets(holder)
            if own["PENDING"] or not own["GRANTED"]:
                return False
            if way in BUILDS:
                return "copy" in own["state"] or "alter" in own["state"] and "preparing" not in own["state"]
            return way == HOLDS[-1] or holder.errors is not None
        self.until(has_it)
        return holder

    def ask_for(self, sessions, way):
        """Until the request waits, has ended, or has run with its lock for a moment."""
        asking, running, end = self.start(sessions, way), [], time.monotonic() + 20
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
        for session in sessions:
            self.control.ask(f"KILL {session.id}")
            session.close()
        for session in sessions:
            while self.control.ask(f"SELECT 1 FROM information_schema.PROCESSLIST WHERE ID={session.id}"):
                time.sleep(0.05)
        for table in ("big", "zz"):
            if not self.control.ask(f"SHOW TABLES FROM probe LIKE '{table}'"):
                self.control.ask(f"RENAME TABLE probe.{table}2 TO probe.{table}")

    def beside_a_holder(self, held, asked):
        """[(lock, request, outcome)], or `None` if the holder went on in the meantime."""
        sessions = []
        try:
            holder = self.hold(sessions, held)
            asking, tickets = self.ask_for(sessions, asked)
            if tickets is None or asking.errors:
                return []
            has = tickets(holder)
            if has["PENDING"] or len(has["GRANTED"]) != 1:
                return None
            [lock] = has["GRANTED"]
            return became_of(lock, asked, tickets(asking), asking)
        finally:
            self.end(sessions)

    def behind_a_waiter(self, held, first, asked):
        """The same for whoever waits first, and which locks were granted besides."""
        sessions = []
        try:
            holder = self.hold(sessions, held)
            waiting, waits = self.ask_for(sessions, first)
            asking, tickets = self.ask_for(sessions, asked)
            if waits is None or tickets is None or asking.errors:
                return []
            has, queued = tickets(holder), tickets(waiting)
            # An ALTER that goes on in the meantime can wait for its next lock behind the one that asks.
            if has["PENDING"] or not has["GRANTED"] or len(queued["PENDING"]) != 1 or queued != waits(waiting):
                return None
            [lock] = queued["PENDING"]
            facts = became_of(lock, asked, tickets(asking), asking)
            return [(*fact, queued["GRANTED"]) for fact in facts]
        finally:
            self.end(sessions)


def became_of(lock, asked, own, asking):
    facts = [(lock, mode, "waits") for mode in own["PENDING"]] + [(lock, mode, "goes-on") for mode in own["GRANTED"]]
    # A look at the definition of a table is over before anybody sees its lock.
    seen = facts or asking.errors is None or asked != ["SHOW CREATE TABLE big"]
    return facts if seen else [(lock, "SHARED_HIGH_PRIO", "goes-on")]


def retried(trial, *arguments):
    for _ in range(4):
        if (found := trial(*arguments)) is not None:
            return found
    return []


def holders_between(did, first, asked):
    """Who stops the first request and not the second one, so that the second one can only wait for the first. An ALTER
    asks for one lock after the other, so there is one holder for each lock that the first request can wait for."""
    found = {}
    for held in HOLDS + BUILDS:
        if any(outcome == "goes-on" for _, outcome in did[str(held), str(asked)]):
            for request, outcome in did[str(held), str(first)]:
                if outcome == "waits":
                    found.setdefault(request, held)
    return found.values()


def main(image, name):
    server = Server(image)
    granted, pending, did = {}, {}, {}

    def add(known, lock, request, outcome):
        known[lock, request] = outcome if known.get((lock, request), outcome) == outcome else "depends"
    try:
        version = server.prepare()
        for held in HOLDS + BUILDS:
            for asked in ASKS:
                facts = retried(server.beside_a_holder, held, asked)
                did[str(held), str(asked)] = {(request, outcome) for _, request, outcome in facts}
                for fact in facts:
                    add(granted, *fact)
        for first in ASKS:
            for asked in ASKS:
                for held in holders_between(did, first, asked):
                    facts = retried(server.behind_a_waiter, held, first, asked)
                    for lock, request, outcome, others in facts:
                        through = (request, "goes-on") in did[str(held), str(asked)]
                        if through and all(granted.get((other, request)) == "goes-on" for other in others):
                            add(pending, lock, request, outcome)
    finally:
        docker("rm", "-f", "-v", server.container)
    lines = [f"{status} {lock} {request} {outcome}\n" for status, known in (("GRANTED", granted), ("PENDING", pending))
             for (lock, request), outcome in sorted(known.items())]
    TRIED.mkdir(exist_ok=True)
    (TRIED / f"{name}.txt").write_text(f"# {version}, written by dev/mysql/table-lock-trials.py\n" + "".join(lines))
    print(f"{version}: {len(granted)} pairs with a holder, {len(pending)} with a waiter")


if __name__ == "__main__":
    main(*sys.argv[1:])
