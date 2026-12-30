"""What the scripts that measure the cost of Culprit's reads share: the server's container, the build of a test program and the
file that keeps the numbers.
"""

import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time

ROOT = Path(__file__).resolve().parent.parent
# The server sees as many processors as it may use. With a quota alone it would believe that it has all of the machine's.
PROCESSORS = 4
STARTUP_TIMEOUT_SECONDS = 300
STARTUP_POLL_SECONDS = 3
# The collector's own budget, as its chart ships it.
BUDGET = {name: int(value) for name, value in re.findall(
    r"^      (\w+): (\d+)$", (ROOT / "deploy/helm/culprit-collector/values.yaml").read_text(), re.M)
    if name in ("page_rows", "max_snapshot_rows", "page_bytes", "total_bytes", "max_sql_bytes", "max_plan_bytes",
                "max_pages", "max_queries", "statement_timeout_ms", "total_timeout_ms")}


class Container:
    """One server in a container of its own, removed at the end with its data. An attached one is left alone."""

    def __init__(self, attached=None, memory_gb=4, password=None):
        self.attached, self.memory_gb = attached, memory_gb
        self.name = attached or f"culprit-measure-{secrets.token_hex(6)}"
        self.secrets = [password or f"Cost!{secrets.token_hex(16)}Aa9"]

    @property
    def password(self):
        return self.secrets[0]

    def __enter__(self):
        try:
            if not self.attached:
                self.begin()
            self.wait_until_ready()
        except BaseException:
            self.remove_owned()
            raise
        return self

    def __exit__(self, *_):
        self.remove_owned()

    def begin(self):
        self.start()

    def run(self, image, *arguments, port, environment, options=()):
        """Start the server. A secret goes in through the environment, so no list of processes shows it."""
        named = [word for name in environment for word in ("-e", name)]
        subprocess.run(["docker", "run", "--detach", "--name", self.name, "--cpus", str(PROCESSORS), "--cpuset-cpus", f"0-{PROCESSORS - 1}",
                        "--memory", f"{self.memory_gb}g", "-p", f"127.0.0.1::{port}", *options, *named, image, *arguments],
                       check=True, stdout=subprocess.DEVNULL, env={**os.environ, **environment})

    def published(self, port):
        """The port on this machine. A restart gives the server another one."""
        said = subprocess.run(["docker", "port", self.name, str(port)], check=True, capture_output=True, text=True).stdout
        return int(said.split("\n")[0].rpartition(":")[2])

    def wait_for(self, answers, what):
        until = time.monotonic() + STARTUP_TIMEOUT_SECONDS
        while not answers():
            if time.monotonic() > until:
                raise TimeoutError(f"{what} did not become ready")
            time.sleep(STARTUP_POLL_SECONDS)

    def restart(self):
        subprocess.run(["docker", "restart", self.name], check=True, stdout=subprocess.DEVNULL)

    def remove_owned(self):
        if not self.attached:
            subprocess.run(["docker", "rm", "--force", "--volumes", self.name], check=False, stdout=subprocess.DEVNULL)

    def redacted(self, said):
        for secret in self.secrets:
            said = said.replace(secret, "[redacted]")
        return said


def built(arguments):
    """A test program or an example, as Cargo builds it."""
    done = subprocess.run(["cargo", *arguments, "--message-format=json"], cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True)
    programs = [message["executable"] for message in map(json.loads, done.stdout.splitlines()) if message.get("executable")]
    return programs[-1]


class Record:
    """The file with the numbers of an engine's reads. Each number says itself where and when it was measured, because a later run measures
    only some of them again."""

    def __init__(self, path):
        self.path = path
        self.reads = json.loads(path.read_text())["reads"] if path.exists() else {}

    def entry(self, read, statements):
        """If a read sends other statements now, its older numbers say nothing about them."""
        if self.reads.get(read, {}).get("statements") != statements:
            self.reads[read] = {"statements": statements}
        return self.reads[read]

    def write(self):
        lines = [f"  {json.dumps(read)}: {json.dumps(self.reads[read])}" for read in sorted(self.reads)]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text('{"reads": {\n' + ",\n".join(lines) + "\n}}\n")
