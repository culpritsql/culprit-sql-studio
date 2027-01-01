"""What Culprit's reads cost a server: the part that is the same for every engine.

An engine's own script starts the server, brings it to a size and says what the server itself counted for one run of a read. Here are
the container, the test program that sends the reads as the collector sends them, the worst run of each read, and the file that keeps
the numbers. Nothing here judges a number: the test beside that file compares it with the statements that the read sends today.
"""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import textwrap
import threading
import time
from typing import Callable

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

    def wait_for(self, answers, what, within=None):
        until = time.monotonic() + (within or STARTUP_TIMEOUT_SECONDS)
        while not answers():
            if time.monotonic() > until:
                raise TimeoutError(f"{what} did not become ready{self.last_look()}")
            time.sleep(STARTUP_POLL_SECONDS)

    def last_look(self):
        """What the server shows when somebody has waited for it in vain. One run then says why, and nobody has to start another one."""
        return ""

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


def built(arguments, profile=None):
    """A test program or an example, as Cargo builds it."""
    done = subprocess.run(["cargo", *arguments, "--message-format=json"], cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True,
                          env={**os.environ, **(profile or {})})
    programs = [message["executable"] for message in map(json.loads, done.stdout.splitlines()) if message.get("executable")]
    return programs[-1]


def declared(package, release):
    """What an engine's own package says about its reads on this release."""
    program = built(["test", "--locked", "-p", package, "--lib", "--no-run"])
    listed = subprocess.run([program, "says_what_each_read_sends", "--ignored", "--nocapture"], capture_output=True, text=True,
                            env={**os.environ, "CULPRIT_READ_COST_RELEASE": str(release)})
    if listed.returncode or "STATEMENTS" not in listed.stdout:
        raise RuntimeError(f"{package} doesn't say what its reads send to release {release}:\n{listed.stdout}\n{listed.stderr}")
    return listed.stdout


def lock_limits(package, release, places):
    """How many locks each read may have at once on a server with so many places for them."""
    said = re.findall(r"LOCKS (\S+) (\d+)(?: and 1 of (\d+))?$", declared(package, release), re.M)
    return {read: int(own) + (places // int(share) if share else 0) for read, own, share in said}


def fingerprints(package, release, reads):
    """The fingerprint of the statements that each read of an engine sends to this release. All that are to be measured need one, so this
    comes before a server is filled."""
    found = dict(re.findall(r"STATEMENTS (\S+) ([0-9a-f]{64})$", declared(package, release), re.M))
    if missing := sorted(set(reads) - set(found)):
        raise RuntimeError(f"release {release} has no statements of {', '.join(missing)}")
    return found


def rehearsed(chosen, rehearse):
    """The program that sends the reads, once a server has gone through all stages without it. Compiling it takes half an hour, and a
    mistake in a stage shows before that. `chosen` is a program that is there already."""
    if chosen:
        return chosen
    started = time.monotonic()
    rehearse()
    print(f"all stages work without a read: {time.monotonic() - started:.0f} s", flush=True)
    return harness()


def harness():
    """The test program that sends the reads. It sends them with the collector's approvals, so it needs the collector. It's optimized as
    the collector is, because a read waits between its statements as long as it took to read an answer."""
    return built(["test", "--locked", "-p", "culprit-workspace", "--features", "collector", "--lib", "--no-run"],
                 {"CARGO_PROFILE_DEV_OPT_LEVEL": "2", "CARGO_PROFILE_DEV_DEBUG": "0"})


@dataclass(frozen=True)
class Planted:
    """Something that the script put on the server, and how much of it an answer has to show at least. A server can leave rows out
    without an error, and only whoever put them there can tell."""

    # The part of the answer that shows it, by the name that the read gives it.
    source: str
    least: int
    what: str = "rows"
    # Counts it in the records of the answer. Without this, the rows of that part count.
    seen: Callable[[list], int] | None = None
    # The login that the guide sets up may not see it. Then the answer has to name the missing right.
    optional_right: bool = False
    # An answer that has no room for all rows shows these first.
    even_if_cut: bool = False
    # A value of rows that are there. An answer can say why some have none.
    value: bool = False
    # Who waits for whom. The rows of the sessions are there without it, and an answer can say why nobody could be asked.
    blockers: bool = False
    # An answer may show no more than this, because the rest would be wrong.
    most: int | None = None


# How an answer says that it has only a part of the rows.
CUT = ("stopped", "all_rows", "unknown_rest", "costliest", "tables")


def excused(one, part):
    """Whether a part of an answer says why it doesn't show all of this. That the server has no such thing is no reason, because the script put
    it there."""
    if part.get("missing_right"):
        return one.optional_right
    if part.get("error_code") or one.value and part.get("unread_values") or one.blockers and part.get("unread_blockers"):
        return True
    return any(part.get(way) for way in CUT) and (part["state"] == "unavailable" or not one.even_if_cut)


def shown(planted, answer, records):
    """How much an answer shows of each thing that the script put on the server."""
    parts = {part["source"]: part for part in answer.get("sources") or []}
    return [one.seen(records) if one.seen else parts.get(one.source, {}).get("records", 0) for one in planted]


def hidden(planted, answer, records):
    """What an answer shows less of than there is, without saying why. The product itself knows of some of it, and the script of the rest."""
    parts = {part["source"]: part for part in answer.get("sources") or []}
    lost = [f"it lacks a part of {source} and doesn't say why" for source in answer.get("unexplained") or ()]
    lost += [f"it lacks {part['part']} and doesn't say why" for part in answer.get("missing") or () if not part.get("reason")]
    for one, count in zip(planted, shown(planted, answer, records)):
        if count < one.least and not excused(one, parts.get(one.source, {})):
            lost.append(f"it shows {count} of {one.least} {one.what} of {one.source} and doesn't say why")
        if one.most is not None and count > one.most:
            lost.append(f"it shows {count} {one.what} in {one.source}, and there are at most {one.most}")
    return lost


def never_shown(planted, finished):
    """Who waits for whom, if no round of a stage shows it. Each of them may say why, but then nobody knows what the whole answer costs."""
    most = lambda one: max((run.get("seen", {}).get(named(one), 0) for run in finished), default=0)
    return [f"no round shows {one.least} {named(one)}" for one in planted if one.blockers and most(one) < one.least]


def blind(limited, runs):
    """The checks that found nothing in any of these runs, and one of them has it. A check that looks in the wrong place finds nothing
    either, so "there is none" only counts beside a stage in which the same check sees it."""
    return [f"nothing proves that the script can see {name}" for name in sorted(limited) if not any(run.get("seen", {}).get(name) for run in runs)]


def named(one):
    return f"{one.what} of {one.source}"


def names(pattern):
    """Counts the different names in an answer that fit this pattern."""
    return lambda records: len({name for record in records for name in re.findall(pattern, json.dumps(record))})


def rows_with(source, pattern):
    """Counts the rows of one part of an answer that have this pattern in them. Without a part, all rows of the answer."""
    return lambda records: sum(source in (None, record["data"].get("source")) and bool(re.search(pattern, json.dumps(record))) for record in records)


def bodies(records, kind):
    """What the rows of an operational answer hold, if they're of this kind. The product's records have it in here, and nowhere else."""
    return [body["data"] for record in records if (body := record["data"].get("body", {})).get("kind") == kind]


def with_key(value, key):
    """Every object in a record that has this key, however deep it is."""
    if isinstance(value, dict):
        return ([value] if key in value else []) + [found for inner in value.values() for found in with_key(inner, key)]
    return [found for inner in value for found in with_key(inner, key)] if isinstance(value, list) else []


def guide_sql(guide, found_in=ROOT / "docs/providers"):
    """The SQL that a guide tells its reader to run for the login, block by block. A login with other rights would show what nobody has."""
    setup = (found_in / f"{guide}.md").read_text().partition("\n## Permissions and setup\n")[2].partition("\n## ")[0]
    if not (blocks := re.findall(r"^ *```sql\n(.*?)^ *```$", setup, re.S | re.M)):
        raise RuntimeError(f"the guide of {guide} has no SQL for the login")
    return [textwrap.dedent(block) for block in blocks]


def expect_something(reads, planted):
    """Whoever adds a read also says what it has to show. This comes before a server is filled."""
    if silent := sorted(read for read in reads if not planted.get(read)):
        raise RuntimeError(f"the script doesn't say what it put on the server for {', '.join(silent)}")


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


def send(server, harness, connection, reads, rounds, window, planted, each=None):
    """Send each read `rounds` times and return its runs: what it answered, and what the server counted for it. `planted` has for each
    read what its answer has to show now. `each` gets the time when a run began and ended. Without a program, nothing is sent."""
    expect_something(reads, planted)
    if not harness:
        server.start_counting()
        return {}
    settings = {**connection, "rounds": rounds, "budget": BUDGET, "from": window[0], "until": window[1]}
    with tempfile.TemporaryDirectory() as folder:
        settings["records"] = str(Path(folder) / "records")
        return each_alone(server, reads, lambda read, finished: send_one(server, harness, {**settings, "reads": [read]}, finished, planted[read], each))


def cost_of(server, answer):
    """What the server counted for this answer. A read that is refused before it sends anything has no cost, and its own reason says more than that."""
    try:
        return server.counted()
    except RuntimeError:
        if not answer.get("error"):
            raise
        return {}


def send_one(server, harness, settings, finished, planted, each):
    """The runs of one read, from a test program of its own. It waits at both ends of a run, so nothing else falls between them."""
    said, asked, failed = [], None, None
    with tempfile.TemporaryFile("w+") as errors:
        process = subprocess.Popen([harness, TEST, "--exact", "--ignored", "--nocapture"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=errors, text=True, env={**os.environ, "CULPRIT_KEYCHAIN": "off", "CULPRIT_LANG": "en",
                                                                 "CULPRIT_READ_COST": json.dumps(settings), "CULPRIT_READ_COST_PASSWORD": server.reader_password})
        # A read ends itself long before this. Between two looks for a case, the program waits for as long as the collector does.
        limit = threading.Timer(STUCK_SECONDS * (settings["rounds"] + settings.get("case_polls", 0)), process.kill)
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
                    answer = value["answer"]
                    # The records themselves aren't kept.
                    records = [json.loads(line) for line in Path(settings["records"]).read_text().splitlines()] if not why_not(answer) else None
                    lost = [] if records is None else hidden(planted, answer, records)
                    seen = {} if records is None else {named(one): count for one, count in zip(planted, shown(planted, answer, records))}
                    finished.append({**answer, "faults": lost, "seen": seen, "whole_server": asked["whole_server"], "used": cost_of(server, answer)})
                    if each:
                        each(value["read"], began, ended)
                process.stdin.write("\n")
                process.stdin.flush()
            if finished and not any(map(why_not, finished)):
                finished[-1]["faults"] += never_shown(planted, finished)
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
    """Why this run has no answer, or nothing if it has one. A read that stops early costs less than one that answers, and so does one from
    which the server hides something."""
    error = run.get("error")
    if isinstance(error, dict):
        # The second sentence says what somebody can do, for example which right the login lacks. The line of code tells refusals with the
        # same words apart.
        refused_by = (error.get("diagnostic") or {}).get("locator")
        error = " ".join(filter(None, (error.get("message"), error.get("hint"), refused_by and f"({refused_by})")))
    return error or (str(run["stopped"]) if run.get("stopped") else None) or "; ".join(run.get("faults") or []) or None


def incomplete(runs):
    """The sources and the parts that an answer is without, as the read says it itself. It still cost what it cost."""
    return sorted({f"{source['source']} {source['state']}" for run in runs for source in run.get("sources") or []
                   if source.get("state") in ("partial", "unavailable")}
                  | {f"{source['source']}: who waits for whom" for run in runs for source in run.get("sources") or [] if source.get("unread_blockers")}
                  | {f"{part['part']} ({(part.get('reason') or {}).get('kind', 'no reason')})" for run in runs for part in run.get("missing") or []})


def told(name, read, runs):
    """One line for people about a read in one stage."""
    most = {field: max(run["used"].get(field) or 0 for run in runs) for field in ("cpu_ms", "duration_ms", "logical_reads")}
    without = sorted({reason for reason in map(why_not, runs) if reason})
    rows = "/".join(map(str, sorted({run.get("rows", 0) for run in runs})))
    way = ", ".join(sorted({run.get("way", "never opened") for run in runs}))
    own, shared = (max(run["used"].get(kind) or 0 for run in runs) // 1024 for kind in ("own_memory_kb", "shared_memory_kb"))
    return (f"  {name}: {read} ({way}): {most['cpu_ms']} ms of processor, {most['duration_ms']} ms, {most['logical_reads']} pages, {rows} rows"
            + (f", {own} MB of its own memory and {shared} MB of shared pages" if own else "")
            + (f", NO ANSWER: {'; '.join(without)}" if without else "") + (f", not all of {', '.join(lost)}" if (lost := incomplete(runs)) else ""))


def too_many_locks(read, runs, limits):
    """Note each run that had more locks at once than its read declares. All sessions share the server's places for them."""
    for run in runs:
        if (held := run["used"].get("locks") or 0) > limits[read]:
            run.setdefault("faults", []).append(f"it had {held} locks at once and declares at most {limits[read]}")


# What happens in these stages is told apart and isn't a cost.
BESIDE = ("waits_for_a_change", "locks_nearly_all_taken", "locks_fill_up", "slow_storage", "a_hanging_node", "a_full_node")


def worst(stages, cold=("cold",), details=("detail",), beside=BESIDE):
    """The dearest run of one read at one size, over all stages. A stage with details changes the time, so only what it alone sees counts.
    The runs in `cold` find no page in the server's memory. The stages in `beside` don't count."""
    runs = lambda names: [run for name in names for run in stages.get(name, [])]
    ordinary = [name for name in stages if name not in (*cold, *details, *beside)]
    timed, detailed = runs(ordinary), runs(details)
    if not timed:
        return None
    # What nobody could measure stays there as `None`. Without it, a number would seem to be forgotten.
    fields = sorted({field for run in timed + runs(cold) + detailed for field, value in run["used"].items() if value is None or isinstance(value, (int, float))})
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
    # A list that ends early cost less than a whole one, so the number says in which stage that was.
    if parts := {name: missing for name in stages if name not in beside and (missing := incomplete(runs([name])))}:
        cost["incomplete_in"] = parts
    return cost | {"strong_locks": strong, "rows": max(run.get("rows", 0) for run in timed), "elapsed_ms": max(run["elapsed_ms"] for run in timed),
                   "answered": not any(map(why_not, timed + runs(cold) + detailed))}


def without_answer(reads, result, beside=BESIDE, *, worst=worst, runs=lambda stage: stage, why=why_not):
    """Each read that has no usable numbers at a size, with the reason. A script whose stages look different says itself what a read cost
    in them, which answers a stage has, and why one of them is none. In the stages in `beside` a read may fail, but it has to say so."""
    lost = []
    for size, measured in result["sizes"].items():
        for read in reads:
            stages = measured["reads"].get(read, {})
            if not (cost := worst(stages)) or not cost["answered"]:
                reasons = sorted({reason for name, stage in stages.items() if name not in beside for reason in map(why, runs(stage)) if reason})
                lost.append(f"{read} at {size}: {'; '.join(reasons) or 'it was never sent'}")
            else:
                lost += faults_beside([read], {"sizes": {size: measured}}, beside, runs=runs)
    return lost


def faults_beside(reads, result, beside=BESIDE, *, runs=lambda stage: stage):
    """What each read did wrong in the stages in `beside`."""
    lost = []
    for size, measured in result["sizes"].items():
        for read in reads:
            sent = [run for name, stage in measured["reads"].get(read, {}).items() if name in beside for run in runs(stage)]
            faults = {reason for run in sent if isinstance(run, dict) for reason in run.get("faults", ())}
            if faults:
                lost.append(f"{read} at {size}: {'; '.join(sorted(faults))}")
    return lost


class Record:
    """The file with the numbers of an engine's reads. Each number says itself where and when it was measured, because a later run measures
    only some of them again. Some engines have one file for all releases. Then each release has its own reads in it."""

    def __init__(self, path, release=None):
        self.path, self.release = path, release
        kept = json.loads(path.read_text()) if path.exists() else {}
        self.releases = {None: kept} if release is None else kept
        self.reads = self.releases.setdefault(release, {}).setdefault("reads", {})

    def entry(self, read, statements):
        """If a read sends other statements now, its older numbers say nothing about them."""
        if self.reads.get(read, {}).get("statements") != statements:
            self.reads[read] = {"statements": statements}
        return self.reads[read]

    def write(self):
        told = lambda reads: '{"reads": {\n' + ",\n".join(f"  {json.dumps(read)}: {json.dumps(reads[read])}" for read in sorted(reads)) + "\n}}"
        if self.release is None:
            text = told(self.reads)
        else:
            text = "{" + ",\n".join(f'"{release}": {told(self.releases[release]["reads"])}' for release in sorted(self.releases, key=int)) + "}"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(text + "\n")


def record(result, path, *, worst=worst):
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
