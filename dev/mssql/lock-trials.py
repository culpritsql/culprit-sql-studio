"""Try on a real server which lock waits for which other one.

    python3 dev/mssql/lock-trials.py <image> <name>

Starts one server of its own in Docker, for example from `mcr.microsoft.com/mssql/server:2022-latest`, and writes what it
did to `crates/engines/mssql/knowledge/src/activity/locks/object/tried/<name>.txt`. The tests of
`activity::locks::object::modes` compare Culprit's table with each of these files, so a new release needs only another
run. Takes about ten minutes.

A line says what became of a request while another session had a lock on the same resource:
    <kind of resource> <lock that one has> <lock that the other asks for> waits | goes-on
Both locks have the mode that sys.dm_tran_locks says. Some pairs never meet: whoever has read a table's definition asks for
less than Sch-M, and whoever still has to read it waits with Sch-S.
"""
import os
import queue
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TRIED = ROOT / "crates/engines/mssql/knowledge/src/activity/locks/object/tried"
NAME = os.environ.get("CULPRIT_MSSQL_CONTAINER", "culprit-lock-trials")
SETUP = """CREATE TABLE dbo.heap(v int);
CREATE TABLE dbo.keyed(id int PRIMARY KEY, v int);
INSERT dbo.heap VALUES (1);
INSERT dbo.keyed VALUES (10,1),(20,1),(30,1);"""
ON_HEAP = "SELECT TOP(1) v FROM dbo.heap WITH ({})"
ON_KEY = "SELECT v FROM dbo.keyed WITH ({}) WHERE id=20"
ON_RANGE = "SELECT v FROM dbo.keyed WITH ({}) WHERE id>15 AND id<=20"
CHANGE = "UPDATE dbo.keyed SET v=v+1 WHERE id=20"
# Each session adds a row of its own before key 20, and no range contains the one of the first session.
INSERT = "INSERT dbo.keyed VALUES ({new},1)"
RUNS_LONG = ("SELECT COUNT_BIG(*) FROM dbo.heap WITH (NOLOCK) CROSS JOIN sys.all_columns a CROSS JOIN sys.all_columns b "
             "CROSS JOIN sys.all_columns c OPTION (MAXDOP 1)")


def ask_for_own(*modes):
    return [f"EXEC sys.sp_getapplock @Resource='trial', @LockMode='{mode}'" for mode in modes]


# For each kind of resource, ways to get a lock on the same one. A transaction keeps what it has. Two statements ask for
# two locks, and SQL Server makes one of them.
WAYS = {
    "OBJECT": [
        [RUNS_LONG],
        ["ALTER TABLE dbo.heap ADD n int NULL"],
        [ON_HEAP.format("ROWLOCK, REPEATABLEREAD")],
        ["INSERT dbo.heap VALUES (1)"],
        [ON_HEAP.format("TABLOCK, HOLDLOCK")],
        [ON_HEAP.format("TABLOCK, HOLDLOCK"), "INSERT dbo.heap VALUES (1)"],
        [ON_HEAP.format("TABLOCKX, HOLDLOCK")],
        ["BULK INSERT dbo.heap FROM '/tmp/rows.txt' WITH (TABLOCK)"],
    ],
    "PAGE": [
        [ON_KEY.format("ROWLOCK, REPEATABLEREAD")],
        [ON_KEY.format("ROWLOCK, UPDLOCK")],
        [CHANGE],
        [ON_KEY.format("PAGLOCK, REPEATABLEREAD")],
        [ON_KEY.format("PAGLOCK, UPDLOCK")],
        [ON_KEY.format("PAGLOCK, XLOCK")],
        [ON_KEY.format("PAGLOCK, REPEATABLEREAD"), ON_KEY.format("ROWLOCK, UPDLOCK")],
        [ON_KEY.format("PAGLOCK, REPEATABLEREAD"), CHANGE],
        [ON_KEY.format("PAGLOCK, UPDLOCK"), CHANGE],
    ],
    "KEY": [
        [ON_KEY.format("ROWLOCK, REPEATABLEREAD")],
        [ON_KEY.format("ROWLOCK, UPDLOCK")],
        [ON_KEY.format("ROWLOCK, XLOCK")],
        [ON_RANGE.format("ROWLOCK, HOLDLOCK")],
        [ON_RANGE.format("ROWLOCK, HOLDLOCK, UPDLOCK")],
        [ON_RANGE.format("ROWLOCK, HOLDLOCK, XLOCK")],
        [INSERT],
        [ON_KEY.format("ROWLOCK, REPEATABLEREAD"), INSERT],
        [ON_KEY.format("ROWLOCK, UPDLOCK"), INSERT],
        [ON_KEY.format("ROWLOCK, XLOCK"), INSERT],
        [ON_RANGE.format("ROWLOCK, HOLDLOCK"), INSERT],
        [ON_RANGE.format("ROWLOCK, HOLDLOCK, UPDLOCK"), INSERT],
    ],
    "APPLICATION": [
        ask_for_own("IntentShared"),
        ask_for_own("Shared"),
        ask_for_own("Update"),
        ask_for_own("IntentExclusive"),
        ask_for_own("Exclusive"),
        ask_for_own("Shared", "IntentExclusive"),
        ask_for_own("Update", "IntentExclusive"),
    ],
}
# An insert asks for the gap before the next key and gives this lock back at once. So nobody sees the lock of an insert that
# didn't have to wait, and what it asked for is known from the inserts that did.
GONE_AT_ONCE = {str(way): mode for way, mode in zip(
    WAYS["KEY"][6:], ["RangeI-N", "RangeI-S", "RangeI-U", "RangeI-X", "RangeX-S", "RangeX-U"])}


def docker(*arguments, **options):
    return subprocess.run(["docker", *arguments], capture_output=True, text=True, **options)


class Session:
    def __init__(self, server, database="trial"):
        self.process = subprocess.Popen([*server.client, "-d", database], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, text=True, env=server.environment)
        self.lines, self.ended, self.error = queue.Queue(), False, None
        threading.Thread(target=self.listen, daemon=True).start()
        self.id = int(self.ask("SET NOCOUNT ON; SELECT @@SPID")[0])

    def listen(self):
        for line in self.process.stdout:
            line = line.rstrip("\n")
            if line == "all-have-run":
                self.ended = True
            else:
                self.lines.put(line)
                if line.startswith("Msg "):
                    self.error = line
        self.lines.put(None)

    def send(self, sql):
        self.process.stdin.write(f"{sql}\nGO\n")
        self.process.stdin.flush()

    def run(self, statements):
        self.send("SET XACT_ABORT ON; BEGIN TRANSACTION")
        for sql in statements:
            self.send(sql)
        self.send("SELECT 'all-have-run'")

    def ask(self, sql):
        self.send(sql)
        self.send("SELECT 'end-of-answer'")
        rows = []
        while (line := self.lines.get(timeout=300)) != "end-of-answer":
            if line is None or line.startswith("Msg "):
                raise RuntimeError(f"{line}: {sql}")
            if line:
                rows.append(line)
        return rows

    def close(self):
        self.process.kill()
        self.process.wait()


class Server:
    def __init__(self, image):
        password = f"Trial!{secrets.token_hex(12)}Aa1"
        self.environment = {**os.environ, "SQLCMDPASSWORD": password, "MSSQL_SA_PASSWORD": password}
        started = docker("run", "-d", "--name", NAME, "--platform", "linux/amd64", "--memory", "3g", "--cpus", "2",
                         # Its files stay in memory, so a busy disk doesn't hold it up.
                         "--tmpfs", "/var/opt/mssql:uid=10001,gid=0,mode=0770,size=1g",
                         "-e", "ACCEPT_EULA=Y", "-e", "MSSQL_SA_PASSWORD", "-e", "MSSQL_MEMORY_LIMIT_MB=1500", image,
                         env=self.environment)
        if started.returncode:
            sys.exit(started.stderr)
        self.container = started.stdout.strip()
        self.client = ["docker", "exec", "-i", "-e", "SQLCMDPASSWORD", self.container,
                       "/opt/mssql-tools18/bin/sqlcmd", "-C", "-S", "localhost", "-U", "sa", "-h", "-1", "-W", "-l", "30"]

    def prepare(self):
        for _ in range(300):
            tried = subprocess.run([*self.client, "-Q", "SELECT 1"], capture_output=True, env=self.environment)
            if tried.returncode == 0:
                break
            if docker("inspect", "-f", "{{.State.Running}}", self.container).stdout.strip() != "true":
                raise RuntimeError("SQL Server ended before it was ready")
            time.sleep(2)
        else:
            raise RuntimeError("SQL Server isn't ready after ten minutes")
        docker("exec", self.container, "sh", "-c", "printf '1\\n2\\n' > /tmp/rows.txt")
        self.control = Session(self, "master")
        for sql in ("CREATE DATABASE trial", "USE trial", SETUP):
            self.control.ask(sql)
        table = self.control.ask("SELECT OBJECT_ID('dbo.heap')")[0]
        key, page = self.control.ask("""SELECT CONCAT(%%lockres%%,' ',l.file_id,':',l.page_id) FROM dbo.keyed WITH (NOLOCK)
            CROSS APPLY sys.fn_PhysLocCracker(%%physloc%%) l WHERE id=20""")[0].split()
        # Which rows of sys.dm_tran_locks are about the one resource that both sessions want.
        self.wanted = {
            "OBJECT": f"resource_type='OBJECT' AND resource_associated_entity_id={table}",
            "PAGE": f"resource_type='PAGE' AND resource_description='{page}'",
            "KEY": f"resource_type='KEY' AND resource_description='{key}'",
            "APPLICATION": "resource_type='APPLICATION'",
        }
        return self.control.ask("SELECT CONVERT(varchar(40),SERVERPROPERTY('ProductVersion'))")[0]

    def locks(self, kind, session):
        """The modes that a session has, and the ones that it waits for."""
        rows = self.control.ask(f"""SELECT CONCAT(request_status,' ',request_mode) FROM sys.dm_tran_locks
            WHERE request_session_id={session.id} AND resource_database_id=DB_ID('trial') AND {self.wanted[kind]}""")
        rows = [row.split() for row in rows]
        has = {mode for status, mode in rows if status == "GRANT"}
        return has, {mode for status, mode in rows if status != "GRANT"}

    def settle(self, kind, session):
        """Until the session waits for the resource, has run everything, or has had a lock on it for a second."""
        since = {}
        for _ in range(600):
            ended = session.ended
            if session.error:
                raise RuntimeError(session.error)
            has, wants = self.locks(kind, session)
            if ended or wants:
                return has, wants, ended
            if has and time.monotonic() - since.setdefault(str(sorted(has)), time.monotonic()) > 1:
                return has, wants, False
            time.sleep(0.03)
        raise RuntimeError(f"neither waits nor goes on, waits for {self.waits()}")

    def waits(self):
        return self.control.ask("""SELECT CONCAT(request_session_id,' ',resource_type,' ',resource_description,' ',request_mode)
            FROM sys.dm_tran_locks WHERE request_status<>'GRANT'""")

    def start(self, sessions, way):
        session = Session(self)
        sessions.append(session)
        session.run([sql.replace("{new}", str(14 + len(sessions))) for sql in way])
        return session

    def end(self, sessions):
        """Whoever waits goes first. The transactions leave nothing behind."""
        # A session can end between the question and KILL. The loop goes on until SQL Server has none left.
        kill = "BEGIN TRY KILL {} END TRY BEGIN CATCH END CATCH"
        for session in reversed(sessions):
            # Without more to read, sqlcmd can't connect again after its session was killed.
            session.process.stdin.close()
            self.control.ask(kill.format(session.id))
        others = "SELECT session_id FROM sys.dm_exec_sessions WHERE is_user_process=1 AND session_id<>@@SPID"
        while left := self.control.ask(others):
            for session in left:
                self.control.ask(kill.format(session))
            time.sleep(0.03)
        for session in sessions:
            session.close()

    def trial(self, kind, held, asked):
        """[(lock that one has, lock that the other asks for, outcome)]"""
        sessions = []
        try:
            has, wants, _ = self.settle(kind, self.start(sessions, held))
            if wants or len(has) != 1:
                return []
            own, wants, ended = self.settle(kind, self.start(sessions, asked))
            if self.locks(kind, sessions[0])[0] != has:
                raise RuntimeError("the first session lost its lock")
            facts = [(*has, mode, "goes-on") for mode in own] + [(*has, mode, "waits") for mode in wants]
            if ended and not wants and (mode := GONE_AT_ONCE.get(str(asked))):
                facts.append((*has, mode, "gone-at-once"))
            return facts
        finally:
            self.end(sessions)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    server, found = Server(sys.argv[1]), {}
    try:
        version = server.prepare()
        for kind, ways in WAYS.items():
            for held in ways:
                for asked in ways:
                    try:
                        facts = server.trial(kind, held, asked)
                    except RuntimeError as error:
                        raise RuntimeError(f"{kind} {held} {asked}") from error
                    for has, wants, outcome in facts:
                        found.setdefault((kind, has, wants), set()).add(outcome)
                print(kind, held, len(found), flush=True)
    finally:
        docker("rm", "-f", "-v", server.container)
    waited = {(kind, wants) for (kind, _, wants), outcomes in found.items() if "waits" in outcomes}
    lines = []
    for (kind, has, wants), outcomes in sorted(found.items()):
        if "gone-at-once" in outcomes and (kind, wants) in waited:
            outcomes.add("goes-on")
        outcomes.discard("gone-at-once")
        if len(outcomes) > 1:
            sys.exit(f"{kind} {has} {wants} did both")
        lines += [f"{kind} {has} {wants} {outcome}" for outcome in outcomes]
    TRIED.mkdir(exist_ok=True)
    (TRIED / f"{sys.argv[2]}.txt").write_text("\n".join([f"# SQL Server {version}", *lines, ""]))
    print(len(lines), "pairs")


if __name__ == "__main__":
    main()
