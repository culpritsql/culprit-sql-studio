"""What Culprit's reads cost a server: the part that is the same for every engine.

An engine's own script starts the server, brings it to a size and says what the server itself counted for one run of a read. Here are
the container, the test program that sends the reads as the collector sends them, the worst run of each read, and the file that keeps
the numbers. Nothing here judges a number: the test beside that file compares it with the statements that the read sends today.
"""

import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
# The server sees as many processors as it may use. With a quota alone it would believe that it has all of the machine's.
PROCESSORS = 4
STARTUP_TIMEOUT_SECONDS = 300
STARTUP_POLL_SECONDS = 3
# A run that takes this long hangs.
STUCK_SECONDS = 300
TEST = "registry::read_cost::every_chosen_read_is_sent_as_the_collector_sends_it"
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

    def processor_seconds(self):
        """What the whole container has used so far."""
        said = subprocess.run(["docker", "exec", self.name, "cat", "/sys/fs/cgroup/cpu.stat"], check=True, capture_output=True, text=True).stdout
        return int(re.search(r"^usage_usec (\d+)", said, re.M)[1]) / 1e6


def built(arguments):
    """A test program or an example, as Cargo builds it."""
    done = subprocess.run(["cargo", *arguments, "--message-format=json"], cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True)
    programs = [message["executable"] for message in map(json.loads, done.stdout.splitlines()) if message.get("executable")]
    return programs[-1]


def fingerprints(package, release, reads):
    """The fingerprint of the statements that each read of an engine sends to this release, as the engine's own package says it. All that
    are to be measured need one, so this comes before a server is filled."""
    program = built(["test", "--locked", "-p", package, "--lib", "--no-run"])
    listed = subprocess.run([program, "says_what_each_read_sends", "--ignored", "--nocapture"], capture_output=True, text=True,
                            env={**os.environ, "CULPRIT_READ_COST_RELEASE": str(release)})
    found = dict(re.findall(r"STATEMENTS (\S+) ([0-9a-f]{64})$", listed.stdout, re.M))
    if listed.returncode or not found:
        raise RuntimeError(f"{package} doesn't say what its reads send to release {release}:\n{listed.stdout}\n{listed.stderr}")
    if missing := sorted(set(reads) - set(found)):
        raise RuntimeError(f"release {release} has no statements of {', '.join(missing)}")
    return found


def each_alone(server, reads, ask):
    """Ask for one read after the other. `ask` gets the read and the list for its finished runs. A read that fails here keeps its place with
    the reason, and the others are still asked."""
    runs = {}
    for read in sorted(reads):
        finished = []
        try:
            ask(read, finished)
        except Exception as error:
            finished.append({"error": {"message": f"run {len(finished)}: {server.redacted(str(error))}"}, "rows": 0, "elapsed_ms": 0, "used": {}})
        if finished:
            runs[read] = finished
    return runs


def send(server, harness, connection, reads, rounds, window, each=None):
    """Send each read `rounds` times and return its runs: what it answered, and what the server counted for it. `each` gets the time
    when a run began and ended."""
    settings = {**connection, "rounds": rounds, "budget": BUDGET, "from": window[0], "until": window[1]}
    return each_alone(server, reads, lambda read, finished: send_one(server, harness, {**settings, "reads": [read]}, finished, each))


def send_one(server, harness, settings, finished, each):
    """The runs of one read, from a test program of its own. It waits at both ends of a run, so nothing else falls between them."""
    said, asked, failed = [], None, None
    with tempfile.TemporaryFile("w+") as errors:
        process = subprocess.Popen([harness, TEST, "--exact", "--ignored", "--nocapture"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=errors, text=True, env={**os.environ, "CULPRIT_KEYCHAIN": "off", "CULPRIT_LANG": "en",
                                                                 "CULPRIT_READ_COST": json.dumps(settings), "CULPRIT_READ_COST_PASSWORD": server.reader_password})
        # A read ends itself long before this.
        limit = threading.Timer(STUCK_SECONDS * settings["rounds"], process.kill)
        limit.start()
        try:
            for line in process.stdout:
                told = re.search(r"(READY|COST|SKIP) (\{.*\})$", line)
                if not told:
                    said.append(line)
                    continue
                kind, value = told[1], json.loads(told[2])
                if kind == "SKIP":
                    print(f"  {value['read']} wasn't sent: {value['why']}", flush=True)
                    continue
                if kind == "READY":
                    server.start_counting()
                    asked, began = value, time.time()
                else:
                    ended = time.time()
                    finished.append({**value["answer"], "whole_server": asked["whole_server"], "used": server.counted()})
                    if each:
                        each(value["read"], began, ended)
                process.stdin.write("\n")
                process.stdin.flush()
        except BrokenPipeError:
            pass  # The test has ended, and says itself why.
        except Exception as error:
            failed = error
        finally:
            limit.cancel()
            try:
                process.stdin.close()
            except BrokenPipeError:
                pass
            process.stdout.close()
            code = process.wait()
        # The test always fails too if the script gives up, so the script's own reason comes first.
        if failed:
            raise failed
        if code:
            errors.seek(0)
            raise RuntimeError(f"the test program ended with {code}: {''.join(said)[-3000:] + errors.read()[-3000:]}")


def why_not(run):
    """Why this run has no answer, or nothing if it has one. A read that stops early costs less than one that answers."""
    error = run.get("error")
    return (error.get("message") if isinstance(error, dict) else error) or (str(run["stopped"]) if run.get("stopped") else None)


def incomplete(runs):
    """The sources that an answer is without, as the read says it itself. It still cost what it cost."""
    return sorted({f"{source['source']} {source['state']}" for run in runs for source in run.get("sources") or []
                   if source.get("state") in ("partial", "unavailable")})


def told(name, read, runs):
    """One line for people about a read in one stage."""
    most = {field: max(run["used"].get(field) or 0 for run in runs) for field in ("cpu_ms", "duration_ms", "logical_reads")}
    without = sorted({reason for reason in map(why_not, runs) if reason})
    rows = "/".join(map(str, sorted({run.get("rows", 0) for run in runs})))
    return (f"  {name}: {read}: {most['cpu_ms']} ms of processor, {most['duration_ms']} ms, {most['logical_reads']} pages, {rows} rows"
            + (f", NO ANSWER: {'; '.join(without)}" if without else "") + (f", not all of {', '.join(lost)}" if (lost := incomplete(runs)) else ""))


# What happens in these stages is told apart and isn't a cost.
BESIDE = ("waits_for_a_change",)


def worst(stages, cold=("cold",), details=("detail",), beside=BESIDE):
    """The dearest run of one read at one size, over all stages. A stage with details changes the time, so only what it alone sees counts.
    The runs in `cold` find no page in the server's memory. The stages in `beside` don't count."""
    runs = lambda names: [run for name in names for run in stages.get(name, [])]
    ordinary = [name for name in stages if name not in (*cold, *details, *beside)]
    timed, detailed = runs(ordinary), runs(details)
    if not timed:
        return None
    fields = sorted({field for run in timed + runs(cold) + detailed for field, value in run["used"].items() if isinstance(value, (int, float))})
    most = lambda field, some: max((run["used"][field] for run in some if run["used"].get(field) is not None), default=None)
    cost = {}
    for field in fields:
        seen = most(field, timed)
        # Only the server's own record of the plans knows these.
        cost[field] = most(field, detailed) if seen is None else seen
        if field in ("physical_reads", "log_bytes", "duration_ms", "cpu_ms") and cold:
            cost[f"cold_{field}"] = most(field, runs(cold))
    # Whoever needs such a lock as well waits for the read.
    strong = sorted({mode for run in detailed for mode in run["used"].get("strong_locks", ())})
    return cost | {"strong_locks": strong, "rows": max(run.get("rows", 0) for run in timed), "elapsed_ms": max(run["elapsed_ms"] for run in timed),
                   "answered": not any(map(why_not, timed + runs(cold) + detailed))}


def without_answer(reads, result, beside=BESIDE, *, worst=worst, runs=lambda stage: stage, why=why_not):
    """Each read that has no usable numbers at a size, with the reason. A script whose stages look different says itself what a read cost
    in them, which answers a stage has, and why one of them is none."""
    lost = []
    for size, measured in result["sizes"].items():
        for read in reads:
            stages = measured["reads"].get(read, {})
            if not (cost := worst(stages)) or not cost["answered"]:
                reasons = sorted({reason for name, stage in stages.items() if name not in beside for reason in map(why, runs(stage)) if reason})
                lost.append(f"{read} at {size}: {'; '.join(reasons) or 'it was never sent'}")
    return lost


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


def record(result, path):
    """Put the numbers of a run in place of the recorded ones. Returns the reads that weren't recorded, because a run had no answer."""
    kept, without_answer = Record(path), []
    for size, measured in result["sizes"].items():
        origin = {name: result[name] for name in ("server", "measured_on", "emulated_cpu")} | {"memory_gb": measured["size"]["memory_gb"]}
        for read, stages in measured["reads"].items():
            cost = worst(stages)
            if cost and cost["answered"]:
                kept.entry(read, result["statements"][read]).setdefault("sizes", {})[size] = cost | origin
            else:
                without_answer.append(f"{read} at {size}")
    kept.write()
    return without_answer
