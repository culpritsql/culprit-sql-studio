#!/usr/bin/env python3
"""Refuse the real collector with a customer's row in every answer, and look for the row in all that it says.

A warehouse quotes the row that it can't take, and a database the statement that it can't run. The collector's log leaves
the machine by itself, so none of that may be in it. This script plays the archive, the warehouse and the database: no
container, no cloud account.

    python3 -B dev/smoke-refusals.py [--culprit PATH]
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit

from telemetry_fixture import ROOT, command

specification = importlib.util.spec_from_file_location("smoke_restart", Path(__file__).with_name("smoke-restart.py"))
restart = importlib.util.module_from_spec(specification)
specification.loader.exec_module(restart)

CARD = "4111 1111 1111 1111"
ROW = f"UPDATE payments SET card = '{CARD}'"
USER = "culprit_fixture"
COLUMNS = ("TableName", "ColumnName", "ColumnType")
FORMATS = ("json", "text")
# How long a run may wait until the log names every refusal. Each run says how much of it was needed.
PATIENCE = 100
# In every run the archive refuses to be read, to be owned and to take the first captures.
ARCHIVE = ("read refused", "owner refused", "capture refused")
# How the warehouse and the database answer in each run, what they must have been asked, and which rule or code the log
# then names in both formats. Without these two, a collector that asks nobody and says nothing would pass.
RUNS = {
    "rows": {"database": "login", "asked": ("rows refused", "rows refused in part", "login refused"),
             "logged": ("culprit_store_clickhouse", "28000")},
    # The first question of all is for the columns of the warehouse.
    "sign-in": {"database": "statement", "asked": ("sign-in refused", "statement refused"),
                "logged": ("culprit_store_clickhouse", "22P02")},
    # An answer with the row where the names of the columns belong, and one that is only a text.
    "columns": {"database": "statement", "asked": ("wrong columns",), "logged": ("delivery.warehouse.answer_columns", "22P02")},
    "text": {"database": "statement", "asked": ("wrong text",), "logged": ("delivery.clickhouse.answer_readable", "22P02")},
}


class Stores:
    """What the played servers hold, how they answer, and how often they did."""

    def __init__(self, warehouse, database, columns):
        self.warehouse, self.database, self.columns = warehouse, database, columns
        self.objects, self.answered, self.lock, self.is_foreign = {}, Counter(), threading.Lock(), False

    def count(self, what):
        with self.lock:
            self.answered[what] += 1
            return self.answered[what]


class Http(BaseHTTPRequestHandler):
    """An S3 archive for GET and PUT, a ClickHouse warehouse for POST."""
    protocol_version = "HTTP/1.1"

    @property
    def stores(self):
        return self.server.stores

    def log_message(self, *_):
        pass

    def handle(self):
        try:
            super().handle()
        except ConnectionError:
            pass

    def body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def answer(self, status, body=b"", headers=(), reason=None):
        self.send_response(status, reason)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def refuse(self, status, *headers):
        """The row stands everywhere an answer has room for it."""
        text = f"<Error><Code>InvalidRow</Code><Message>Cannot parse input: {ROW}</Message></Error>"
        self.answer(status, text.encode(), [("X-Refused-Row", ROW), ("ETag", f'"{CARD}"'), ("Retry-After", CARD), *headers],
                    reason=f"Refused {ROW}")

    def do_GET(self):
        self.body()
        if self.stores.is_foreign:
            # Somebody else's record where the collector keeps its own. A reader likes to quote what it can't read.
            self.stores.count("wrong record")
            return self.answer(200, json.dumps({"format": ROW, "version": ROW}).encode(), [("ETag", '"foreign"')])
        if self.stores.count("archive read") <= 2:
            self.stores.count("read refused")
            return self.refuse(403)
        with self.stores.lock:
            held = self.stores.objects.get(self.path)
        return self.answer(404) if held is None else self.answer(200, held, [("ETag", etag(held))])

    def do_PUT(self):
        body = self.body()
        # The collector first makes the archive its own, and then sends the captures.
        what = "owner" if self.path.endswith("/recovery.json") else "capture"
        if self.stores.count(f"{what} written") <= 2:
            self.stores.count(f"{what} refused")
            return self.refuse(503)
        with self.stores.lock:
            held, wanted = self.stores.objects.get(self.path), self.headers.get("If-Match")
            if held is not None and self.headers.get("If-None-Match") == "*" or wanted and wanted != etag(held or b""):
                return self.answer(412)
            self.stores.objects[self.path] = body
        return self.answer(200, headers=[("ETag", etag(body))])

    def do_POST(self):
        body = self.body()
        if self.stores.warehouse == "sign-in":
            self.stores.count("sign-in refused")
            return self.refuse(403, ("X-ClickHouse-Exception-Code", "497"))
        if self.stores.warehouse == "columns":
            self.stores.count("wrong columns")
            return self.table([ROW, CARD], [[ROW, CARD]])
        if self.stores.warehouse == "text":
            self.stores.count("wrong text")
            return self.answer(200, f"Code: 27. DB::Exception: Cannot parse input: {ROW}".encode())
        if b"system.columns" in body:
            return self.table(COLUMNS, self.stores.columns)
        if "INSERT" not in "".join(parse_qs(urlsplit(self.path).query).get("query", [])):
            self.stores.count("question refused")
            return self.refuse(400, ("X-ClickHouse-Exception-Code", "27"))
        # A warehouse can have written a part of the rows before it meets the one that it can't take.
        written = (self.stores.count("rows refused") + 1) % 2
        if written:
            self.stores.count("rows refused in part")
        return self.refuse(400, ("X-ClickHouse-Exception-Code", "27"),
                           ("X-ClickHouse-Summary", json.dumps({"read_rows": str(written), "written_rows": str(written)})))

    def table(self, names, rows):
        meta = [{"name": name, "type": "String"} for name in names]
        self.answer(200, json.dumps({"meta": meta, "data": rows, "rows": len(rows)}).encode())


def etag(body):
    return f'"{hashlib.md5(body).hexdigest()}"'


class Postgres(socketserver.BaseRequestHandler):
    """A PostgreSQL server that refuses the login, or every statement after it."""

    def handle(self):
        try:
            self.talk(self.server.stores)
        except (ConnectionError, EOFError):
            pass

    def take(self, count):
        body = b""
        while len(body) < count:
            part = self.request.recv(count - len(body))
            if not part:
                raise EOFError
            body += part
        return body

    def message(self):
        return self.take(int.from_bytes(self.take(4), "big") - 4)

    def talk(self, stores):
        self.message()
        if stores.database == "login":
            stores.count("login refused")
            return self.request.sendall(refusal("FATAL", "28000"))
        idle = frame(b"Z", b"I")
        parameters = b"".join(frame(b"S", f"{name}\0{value}\0".encode())
                              for name, value in (("server_version", "18.0"), ("client_encoding", "UTF8")))
        self.request.sendall(frame(b"R", bytes(4)) + parameters + frame(b"K", bytes(8)) + idle)
        while (kind := self.take(1)) != b"X":
            self.message()
            if kind == b"Q":
                stores.count("statement refused")
                self.request.sendall(refusal("ERROR", "22P02") + idle)
            elif kind == b"S":
                self.request.sendall(idle)
            elif kind == b"P":
                stores.count("statement refused")
                self.request.sendall(refusal("ERROR", "22P02"))
        return None


def frame(kind, body):
    return kind + (len(body) + 4).to_bytes(4, "big") + body


def refusal(severity, code):
    fields = {"S": severity, "V": severity, "C": code, "M": f"invalid input: {ROW}", "D": ROW, "H": ROW, "q": ROW, "W": ROW}
    return frame(b"E", b"".join(f"{name}{value}\0".encode() for name, value in fields.items()) + b"\0")


class Quiet(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = daemon_threads = True


def played(server, stores):
    server.stores = stores
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


class Collector:
    """The real program with its own folders. Everything it says is kept."""

    def __init__(self, program, folder, form, stores):
        self.program, self.folder, self.form, self.said, self.waited = program, folder, form, [], 0.0
        for name in ("workspace", "state", "logs"):
            (folder / name).mkdir(parents=True)
        self.environment = {**os.environ, **restart.KEYS, "AWS_EC2_METADATA_DISABLED": "true", "CULPRIT_KEYCHAIN": "off",
                            "CULPRIT_HOME": str(folder / "workspace"), "CULPRIT_FIXTURE_PASSWORD": restart.PASSWORD}
        http = played(ThreadingHTTPServer(("127.0.0.1", 0), Http), stores)
        database = played(Quiet(("127.0.0.1", 0), Postgres), stores)
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            self.health = f"127.0.0.1:{free.getsockname()[1]}"
        self.config = folder / "collector.json"
        self.config.write_text(json.dumps(configuration(folder, self.health, f"http://127.0.0.1:{http}")))
        self.config.chmod(0o600)
        for name, port in (("shop", database), ("files", 1)):
            self.run("conn", "add", name, "--no-test", "--password-env", "CULPRIT_FIXTURE_PASSWORD", "--url",
                     f"postgres://{USER}@127.0.0.1:{port}/{name}?sslmode=disable")

    def run(self, *arguments):
        done = subprocess.run([self.program, *arguments, "--format", self.form], cwd=ROOT, env=self.environment, text=True,
                              capture_output=True, timeout=120, check=False)
        self.said.append(done.stdout + done.stderr)
        return done.returncode

    def log(self):
        return "".join((self.folder / name).read_text() for name in ("stdout", "stderr"))

    def look(self):
        """What a person or another program can ask it while it runs."""
        for page in ("ready", "healthz", "metrics"):
            answer = restart.ask(f"http://{self.health}/{page}")
            self.said.append(answer[1] if answer else "")
        self.run("collect", "outbox", "status", str(self.folder / "state" / "outbox"), "--limit", "500")

    def serve(self, is_done):
        with (self.folder / "stdout").open("w") as out, (self.folder / "stderr").open("w") as err:
            process = subprocess.Popen([self.program, "collect", "service", "run", "--config", str(self.config),
                                        "--source-quiescent", "--format", self.form],
                                       cwd=ROOT, env=self.environment, stdout=out, stderr=err)
            try:
                def look():
                    self.look()
                    return is_done()
                started = time.monotonic()
                restart.wait_until("every refusal in the log", PATIENCE, look, process)
                self.waited = time.monotonic() - started
                process.send_signal(signal.SIGTERM)
                process.wait(timeout=60)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=30)


def configuration(folder, health, server):
    """One database, and one log file in which the statement of a customer stands as well."""
    entry = {"timestamp": "2026-11-28 02:00:00 UTC", "error_severity": "ERROR", "pid": 77, "state_code": "40P01",
             "message": f"deadlock detected in {ROW}", "statement": ROW, "detail": ROW}
    (folder / "logs" / "server.jsonl").write_text(json.dumps(entry) + "\n")
    resource = {"engine": "postgres", "kind": "instance", "namespace": {"id": "system-identifier", "qualifiers": {}},
                "native": {"id": "member", "qualifiers": {}}}
    decoder = {"engine": "postgres", "format": "json"}
    (folder / "logs" / "rotation.json").write_text(json.dumps({
        "stream": "server-log", "resource": resource, "decoder": decoder,
        "segments": [{"sequence": 0, "file": "server.jsonl", "epoch": "2026-11-28T01:00:00Z", "sealed_bytes": None}]}))
    password = {"kind": "password-environment", "username": USER, "variable": "CULPRIT_FIXTURE_PASSWORD"}

    def target(name, subject, collection):
        return {"id": name, "connection": name, "subject": subject, "shard": "one", "admission_group": name, "schedules": [
            {"id": "read", "every_seconds": 60, "jitter_seconds": 0, "collection": collection}]}

    return {
        "pipeline": "refusals-smoke", "shard": "one", "workspace": str(folder / "workspace"), "state": str(folder / "state"),
        "health_listen": health, "monitoring": {"kind": "explicit"},
        "file_feeds": [{"target": "files", "stream": "server-log", "decoder": decoder,
                        "files": {"inventory": str(folder / "logs" / "rotation.json")}}],
        "inventory": {"targets": [
            target("files", {"kind": "shared", "resource": resource}, {"kind": "snapshot", "dataset": "native-failures"}),
            target("shop", {"kind": "database"}, {"kind": "activity"})]},
        "credentials": {"archive": {"kind": "aws"}, "source": password, "warehouse": password},
        "source_credentials": {"files": "source", "shop": "source"},
        "recovery": {"provider": "s3", "credential": "archive", "options": {
            "bucket": "refusals-fixture", "region": "us-east-1", "prefix": "one", "expected_owner": None, "endpoint": server}},
        "target": {"kind": "clickhouse", "credential": "warehouse", "query": {"endpoint": server, "database": USER},
                   "write": {"insert_quorum": None}},
        "limits": {"max_bytes": 1 << 28, "max_captures": 60}}


def warehouse_columns(program):
    """The columns that this build writes, as a warehouse with the right tables names them."""
    schema = command([program, "collect", "schema", "--store", "clickhouse", "--format", "json"], text=True,
                     stdout=subprocess.PIPE)
    rows = []
    for statement in json.loads(schema.stdout)["commands"]:
        if table := re.match(r"CREATE TABLE IF NOT EXISTS `(\w+)` \(\n", statement):
            # system.columns returns the type separately from the default expression.
            for name, declaration in re.findall(r"^`(\w+)` (.*?),?$", statement, re.MULTILINE):
                rows.append([table[1], name, declaration.partition(" DEFAULT ")[0]])
    return rows


def has_the_row(text):
    """Only the number is the customer's, whatever stands between its digits. The statement around it isn't secret."""
    return CARD.replace(" ", "") in re.sub(r"[\W_]", "", text)


def verify(program, folder, columns, name, form):
    run = RUNS[name]
    stores = Stores(name, run["database"], columns)
    collector = Collector(program, folder / f"{name}-{form}", form, stores)
    tries = 0
    while collector.run("collect", "service", "init", "--config", str(collector.config)):
        if (tries := tries + 1) > 5:
            raise RuntimeError(f"The archive was never initialized: {collector.said[-1]}")
    if not tries:
        raise RuntimeError("The archive was initialized although it refused that")
    stores.is_foreign = True
    if not collector.run("collect", "service", "run", "--config", str(collector.config), "--source-quiescent"):
        raise RuntimeError("The collector took somebody else's record for its own")
    if not stores.answered["wrong record"]:
        raise RuntimeError(f"The collector never read its record: {collector.said[-1]}")
    stores.is_foreign = False
    stores.answered.clear()

    def is_done():
        log = collector.log()
        return (all(stores.answered[what] for what in (*ARCHIVE, *run["asked"]))
                and all(text in log for text in ("culprit_blob_s3", *run["logged"])))
    try:
        collector.serve(is_done)
    except Exception as error:
        raise RuntimeError(f"{name}, {form}: {error}. Answered: {dict(stores.answered)}\n{collector.log()[-6000:]}") from error
    if repeated := [line for text in (collector.log(), *collector.said) for line in text.splitlines() if has_the_row(line)]:
        raise RuntimeError(f"{name}, {form}: the collector repeats the row of a refusal: {repeated[0][:600]}")
    print(f"{name}, {form}: every refusal was in the log after {collector.waited:.0f} of {PATIENCE} seconds", flush=True)
    return sum(stores.answered[what] for what in stores.answered if "refused" in what or "wrong" in what)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--culprit", type=Path, help="an existing program, instead of building one")
    program = parser.parse_args().culprit
    if program is None:
        command(["cargo", "build", "--locked", "-p", "culprit-cli"], timeout=1800)
        program = ROOT / "target" / "debug" / "culprit"
    program = str(program.resolve())
    columns = warehouse_columns(program)
    with tempfile.TemporaryDirectory(prefix="culprit-refusals-") as folder, ThreadPoolExecutor() as runs:
        started = [runs.submit(verify, program, Path(folder).resolve(), columns, name, form) for name in RUNS for form in FORMATS]
        failed = [str(error) for run in started if (error := run.exception())]
    if failed:
        raise SystemExit("\n\n".join(failed))
    refused = sum(run.result() for run in started)
    print(f"{refused} answers with a customer's row in them, and the row is in nothing that the collector says")


if __name__ == "__main__":
    main()
