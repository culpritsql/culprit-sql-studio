#!/usr/bin/env python3
"""Kill the real collector while its queue is full, start it again, and count what reaches the warehouse.

Owned loopback fixtures only: S3-compatible storage is the archive, and one ClickHouse is both the monitored server and
the warehouse. No cloud account.

    python3 -B dev/smoke-restart.py [--culprit PATH | --download]
"""
import argparse
from contextlib import contextmanager
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from telemetry_fixture import ROOT, command

BUCKET = "restart-fixture"
USER, PASSWORD = "culprit_fixture", "owned-fixture-password"
KEYS = {"AWS_ACCESS_KEY_ID": "fixture-access-key", "AWS_SECRET_ACCESS_KEY": "fixture-secret-key"}
DATABASES = ("orders", "billing", "search")
# The least that a collector with these reads starts with. One read can bring several captures, so the queue refuses the next
# one a little below this.
MAX_CAPTURES = 7
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def fixture_module(name):
    specification = importlib.util.spec_from_file_location(name.replace("-", "_"), Path(__file__).with_name(f"{name}.py"))
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def ask(url, *, data=None, headers=None):
    """The status and the text of an answer, or None when nobody answers."""
    try:
        with OPENER.open(urllib.request.Request(url, data=data, headers=headers or {}), timeout=30) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()
    except (urllib.error.URLError, TimeoutError, ConnectionError):
        return None


def wait_until(what, seconds, look, collector=None):
    deadline = time.monotonic() + seconds
    while not (found := look()):
        if collector and collector.poll() is not None:
            raise RuntimeError(f"The collector ended with {collector.returncode} while waiting for {what}")
        if time.monotonic() >= deadline:
            raise RuntimeError(f"Waited {seconds} seconds in vain for {what}")
        time.sleep(0.5)
    return found


class Warehouse:
    def __init__(self, port):
        self.url = f"http://127.0.0.1:{port}"

    def run(self, sql, database=USER):
        answer = ask(f"{self.url}/?database={database}", data=sql.encode(),
                     headers={"X-ClickHouse-User": USER, "X-ClickHouse-Key": PASSWORD})
        if not answer or answer[0] != 200:
            raise RuntimeError(f"ClickHouse refused {sql[:80]!r}: {answer}")
        return answer[1]

    def rows(self, sql):
        return [json.loads(line) for line in self.run(f"{sql} FORMAT JSONEachRow").splitlines()]


class Collector:
    """The real program with its own folders, on this machine."""

    def __init__(self, program, folder, s3_port, warehouse):
        self.program, self.folder, self.process = program, folder, None
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            self.health = f"127.0.0.1:{free.getsockname()[1]}"
        self.config = folder / "collector.json"
        self.environment = {**os.environ, **KEYS, "AWS_EC2_METADATA_DISABLED": "true", "CULPRIT_KEYCHAIN": "off",
                            "CULPRIT_HOME": str(folder / "workspace"), "CULPRIT_FIXTURE_PASSWORD": PASSWORD}
        for name in ("workspace", "state"):
            (folder / name).mkdir()
        for database in DATABASES:
            address = warehouse.url.removeprefix("http://")
            self.run("conn", "add", database, "--env", "development", "--password-env", "CULPRIT_FIXTURE_PASSWORD",
                     "--url", f"clickhouse://{USER}@{address}/{database}?sslmode=disable")
        password = {"kind": "password-environment", "username": USER, "variable": "CULPRIT_FIXTURE_PASSWORD"}
        self.config.write_text(json.dumps({
            "pipeline": "restart-smoke", "shard": "one", "workspace": str(folder / "workspace"),
            "state": str(folder / "state"), "health_listen": self.health,
            "inventory": {"targets": [{"id": database, "connection": database, "subject": {"kind": "database"},
                                       "shard": "one", "admission_group": "one"} for database in DATABASES]},
            "monitoring": {"kind": "standard"},
            "credentials": {"archive": {"kind": "aws"}, "source": password, "warehouse": password},
            "source_credentials": dict.fromkeys(DATABASES, "source"),
            "recovery": {"provider": "s3", "credential": "archive", "options": {
                "bucket": BUCKET, "region": "us-east-1", "prefix": "one", "expected_owner": None,
                "endpoint": f"http://127.0.0.1:{s3_port}"}},
            "target": {"kind": "clickhouse", "credential": "warehouse",
                       "query": {"endpoint": warehouse.url, "database": USER}, "write": {"insert_quorum": None}},
            "limits": {"max_bytes": 1 << 28, "max_captures": MAX_CAPTURES},
        }))
        self.config.chmod(0o600)

    def run(self, *arguments):
        done = command([self.program, *arguments, "--format", "json"], env=self.environment, text=True,
                       stdout=subprocess.PIPE)
        return json.loads(done.stdout) if done.stdout.strip().startswith(("{", "[")) else done.stdout

    def start(self):
        self.process = subprocess.Popen(
            [self.program, "collect", "service", "run", "--config", str(self.config), "--source-quiescent"],
            cwd=ROOT, env=self.environment, stdout=(self.folder / "events.log").open("a"), stderr=subprocess.STDOUT)

    def ready(self):
        """The status of /ready and its reasons, or None as long as nobody listens."""
        answer = ask(f"http://{self.health}/ready")
        return answer and (answer[0], answer[1])

    def says(self, status, reason, seconds):
        def look():
            answer = self.ready()
            return answer and answer[0] == status and reason in answer[1]
        wait_until(f"/ready to answer {status} with {reason!r}", seconds, look, self.process)

    def kill(self):
        self.process.send_signal(signal.SIGKILL)
        self.process.wait(timeout=30)

    def queued(self):
        """What the dead collector has left behind, by capture."""
        status = self.run("collect", "outbox", "status", str(self.folder / "state" / "outbox"), "--limit", "500")
        return {entry["capture"]["observation_id"]: entry["state"] for entry in status["entries"]}


@contextmanager
def silent(container):
    """An archive that takes the connection and answers nothing."""
    command(["docker", "pause", container], stdout=subprocess.DEVNULL)
    try:
        yield
    finally:
        command(["docker", "unpause", container], stdout=subprocess.DEVNULL)


def container_of(port):
    listed = command(["docker", "ps", "--quiet", "--filter", f"publish={port}"], text=True, stdout=subprocess.PIPE)
    container, = listed.stdout.split()
    return container


def published(warehouse):
    """How often each capture was published, by its identity."""
    counts = warehouse.rows("SELECT ObservationId, uniqExact(RangeId) AS ranges FROM CulpritPublishedRangesV1 "
                            "GROUP BY ObservationId")
    return {row["ObservationId"]: int(row["ranges"]) for row in counts}


def create_bucket(port):
    """Signed here, because the curl of Ubuntu 22.04 signs for S3 in a way that no server accepts."""
    now, empty = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()), hashlib.sha256(b"").hexdigest()
    headers = {"host": f"127.0.0.1:{port}", "x-amz-content-sha256": empty, "x-amz-date": now}
    names, scope = ";".join(headers), f"{now[:8]}/us-east-1/s3/aws4_request"
    lines = "".join(f"{name}:{value}\n" for name, value in headers.items())
    asked = hashlib.sha256(f"PUT\n/{BUCKET}\n\n{lines}\n{names}\n{empty}".encode()).hexdigest()
    key = f"AWS4{KEYS['AWS_SECRET_ACCESS_KEY']}".encode()
    for part in (*scope.split("/"), f"AWS4-HMAC-SHA256\n{now}\n{scope}\n{asked}"):
        key = hmac.digest(key, part.encode(), "sha256")
    credential = f"Credential={KEYS['AWS_ACCESS_KEY_ID']}/{scope}, SignedHeaders={names}, Signature={key.hex()}"
    request = urllib.request.Request(f"http://127.0.0.1:{port}/{BUCKET}", method="PUT", headers={
        **headers, "Authorization": f"AWS4-HMAC-SHA256 {credential}"})
    OPENER.open(request, timeout=30).close()


def verify(program, s3_port, warehouse, folder):
    create_bucket(s3_port)
    for database in DATABASES:
        warehouse.run(f"CREATE DATABASE {database}")
    collector = Collector(program, folder, s3_port, warehouse)
    for statement in collector.run("collect", "schema", "--store", "clickhouse")["commands"]:
        warehouse.run(statement)
    collector.run("collect", "service", "init", "--config", str(collector.config))
    archive = container_of(s3_port)
    try:
        collector.start()
        wait_until("the first capture in the warehouse", 180, lambda: published(warehouse), collector.process)
        with silent(archive):
            collector.says(200, "outbox-full", 600)
            collector.kill()
            left = collector.queued()
            ready = {capture for capture, state in left.items() if state == "ready"}
            if len(ready) < 2:
                raise RuntimeError(f"Hardly anything waited in the full queue: {left}")
            # Only the archive can confirm that no other collector owns these databases. A request to it gives up after 30
            # seconds of silence, and until then /ready says that the collector is starting.
            collector.start()
            collector.says(503, "archive-awaited", 240)
        collector.says(200, "", 300)
        try:
            wait_until("every capture that was in the queue", 600, lambda: ready <= set(published(warehouse)),
                       collector.process)
        except RuntimeError as error:
            missing = sorted(ready - set(published(warehouse)))
            raise RuntimeError(f"{error}. {len(missing)} of {len(ready)} never arrived: {missing}") from error
        collector.process.send_signal(signal.SIGTERM)
        collector.process.wait(timeout=120)
    except Exception:
        print((folder / "events.log").read_text()[-20_000:])
        raise
    finally:
        if collector.process and collector.process.poll() is None:
            collector.kill()
    counts = published(warehouse)
    twice = {capture: count for capture, count in counts.items() if count != 1}
    if twice:
        raise RuntimeError(f"Published more than once: {twice}")
    print(f"{len(ready)} captures waited in a full queue when the collector was killed. All of them reached the warehouse "
          f"once, and so did the {len(counts) - len(ready)} others")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--culprit", type=Path, help="an existing program, instead of building one")
    parser.add_argument("--download", action="store_true", help="Only download the images, for a run that comes later")
    args = parser.parse_args()
    s3, clickhouse = fixture_module("smoke-s3"), fixture_module("smoke-clickhouse")
    if args.download:
        for image in (s3.IMAGE, clickhouse.IMAGE):
            command(["docker", "pull", "--quiet", image], timeout=600)
        parser.exit()
    program = args.culprit
    if program is None:
        command(["cargo", "build", "--locked", "-p", "culprit-cli"], timeout=1800)
        program = ROOT / "target" / "debug" / "culprit"
    with (s3.fixture() as archive, clickhouse.fixture() as target,
          tempfile.TemporaryDirectory(prefix="culprit-restart-") as folder):
        verify(str(program.resolve()), int(archive["CULPRIT_TEST_S3_PORT"]), Warehouse(target["CULPRIT_TEST_CLICKHOUSE_PORT"]),
               Path(folder).resolve())


if __name__ == "__main__":
    main()
