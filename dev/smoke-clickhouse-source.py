#!/usr/bin/env python3
"""Exercise the source's actual SQL against an isolated ClickHouse server. Each run owns its container and its optional loopback port."""
import argparse
import json
import os
from datetime import datetime, timezone, timedelta
import subprocess
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlencode

from restart_on_request import restarts_on_request
from side_by_side import uninterrupted
from telemetry_fixture import remove, run_test, test_binary
from test_workspace import launcher

# For the protocols of ClickHouse itself, MySQL and PostgreSQL. The server opens them without being told.
POSTGRES_PORT = 9005
OTHER_PORTS = [9000, 9004, POSTGRES_PORT]
IMAGE = "clickhouse/clickhouse-server:26.8"
# How a text ends that `log_queries_cut_to_length` has cut or left out, as in `query_log.rs`.
CUT_TEXT = "[(](truncated|removed) [0-9]+ characters[)]$"
# What the log names as the database of `numbers()`, `s3()` and every other table function.
OF_FUNCTIONS = "_table_function"
SQL = Path(__file__).resolve().parents[1] / "crates/engines/clickhouse/knowledge/src/reads/sql"


def part_of(moment):
    """The number of the five minutes that this moment is in, as `workload.sql` counts them."""
    return int(datetime.fromisoformat(moment).replace(tzinfo=timezone.utc).timestamp()) // 300


class Server:
    def __init__(self, container, port):
        self.container, self.port = container, port

    def run(self, statement, *options, check=True):
        """Like an application, through ClickHouse's own client. It starts a large program for each statement."""
        return subprocess.run(
            ["docker", "exec", self.container, "clickhouse-client", *options, "--query", statement],
            capture_output=True, text=True, timeout=30, check=check,
        )

    def reply(self, statement, **settings):
        """Starts nothing. So a hundred statements take no time, and two that have to meet do meet."""
        with closing(HTTPConnection("127.0.0.1", self.port, timeout=30)) as server:
            server.request("POST", "/?" + urlencode({"wait_end_of_query": 1} | settings), statement.encode())
            reply = server.getresponse()
            return reply.status == 200, reply.read().decode().strip()

    def ask(self, statement, **settings):
        answered, text = self.reply(statement, **settings)
        if not answered:
            raise RuntimeError(f"ClickHouse refused {statement[:200]}: {text}")
        return text

    def rows(self, statement, **settings):
        return [json.loads(line) for line in self.ask(statement + " FORMAT JSONEachRow", **settings).splitlines()]

    def refused(self, statement, **settings):
        answered, text = self.reply(statement, **settings)
        assert not answered, f"ClickHouse answered {statement[:200]}: {text}"
        return text

    def observe(self, source, **params):
        defaults = dict(culprit_id_pattern="^culprit-[0-9a-f]{32}$", endpoint_labels="", since=self.since, until=self.until, row_limit=32, text_bytes=128,
                        cut_text=CUT_TEXT,
                        profile_events="UserTimeMicroseconds,SelectedParts", least_failures=5, per_thousand=10,
                        first_part=part_of(params.get("since", self.since)))
        sql = (SQL / f"{source}.sql").read_text()
        return self.rows(sql, database="orders", **{f"param_{key}": value for key, value in (defaults | params).items()})

    def utc_now(self):
        return self.ask("SELECT toString(now64(6, 'UTC'))")

    def write_logs(self):
        """Afterwards the log has the end of every request that was answered. Over HTTP, ClickHouse answers first, then logs
        the end, and only then takes the request off its list."""
        running = "FROM system.processes WHERE is_initial_query AND query_id != queryID()"
        deadline = time.monotonic() + 15
        while self.ask(f"SELECT count() {running}") != "0":
            if time.monotonic() > deadline:
                raise AssertionError(f"still running: {self.rows(f'SELECT query_id, elapsed, left(query, 170) AS query {running}')}")
            time.sleep(0.05)
        self.ask("SYSTEM FLUSH LOGS")

    def pressure_rows(self, since, minima):
        self.write_logs()
        return self.observe("execution_pressure", since=since, until=self.utc_now(),
                            min_duration_ms=1000, pressure_events=",".join(minima),
                            pressure_minima=",".join(map(str, minima.values())))

    def requests(self, since, events):
        """Every request since then with its counters, for the message of a check that misses one."""
        counters = ", ".join(f"ProfileEvents['{event}'] AS {event}" for event in events)
        return self.rows("SELECT query_id, type, exception_code, query_start_time_microseconds AS started, query_duration_ms, "
                         f"databases, {counters} FROM system.query_log WHERE type != 'QueryStart' AND is_initial_query "
                         "AND query_start_time_microseconds >= {since:DateTime64(6, 'UTC')} AND NOT startsWith(query, '/* culprit */') "
                         "ORDER BY started", param_since=since)


@contextmanager
def server(image, http, *, cpus="2", settings_xml=""):
    ports = [f"-p=127.0.0.1::{port}" for port in [8123, *OTHER_PORTS]]
    network = ports if http else ["--network", "none"]
    # Newer images let nobody in from outside without a password, unless the users are our own. The port is only open to this machine.
    container = subprocess.check_output(
        ["docker", "create", "-e", "CLICKHOUSE_SKIP_USER_SETUP=1", *network, "--memory", "2g", "--cpus", cpus, image], text=True,
    ).strip()
    try:
        # Older releases grant implicit system-table access unless this server policy is enabled.
        for place, settings in {
            "config.d/source-access.xml": "<access_control_improvements><select_from_system_db_requires_grant>true</select_from_system_db_requires_grant>"
                                          f"</access_control_improvements>{settings_xml}",
            "users.d/default-access.xml": "<users><default><access_management>1</access_management></default></users>",
        }.items():
            with tempfile.NamedTemporaryFile("w", suffix=".xml") as file:
                file.write(f"<clickhouse>{settings}</clickhouse>")
                file.flush()
                os.chmod(file.name, 0o644)
                subprocess.run(["docker", "cp", file.name, f"{container}:/etc/clickhouse-server/{place}"], check=True)
        subprocess.run(["docker", "start", container], check=True, stdout=subprocess.DEVNULL)
        db = Server(container, published_port(container) if http else None)
        for _ in range(60):
            if db.run("SELECT 1", check=False).returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("ClickHouse did not start")
        yield db
    finally:
        with uninterrupted():
            remove(container)


def verify_cli(cli, port, password, db):
    with tempfile.TemporaryDirectory(prefix="culprit-clickhouse-") as directory, launcher() as isolated:
        workspace = Path(directory)
        env = os.environ | {"CULPRIT_SOURCE_PASSWORD": password}

        def run(*args, timeout=50):
            result = subprocess.run([isolated, cli, *args, "--json"], env=env,capture_output=True,text=True,timeout=timeout)
            if result.returncode:
                raise RuntimeError(f"Culprit {args[0]} failed: {result.stderr or result.stdout[-1200:]}")
            return result.stdout

        run("conn", "add", "source", "--url", f"clickhouse://source_reader@127.0.0.1:{port}/orders?sslmode=disable&culprit_endpoints=checkout",
            "--password-env", "CULPRIT_SOURCE_PASSWORD")
        scan = run("scan","source","--full")
        work = json.loads(scan)["snapshot"]["workload"]
        samples = [sample for query in work["queries"] for sample in query["costs"]["native"]["facts"]["examples"]]
        assert any(sample.get("endpoint") == "checkout" and "orders.events" in sample["tables"] for sample in samples)
        assert "clickhouse-health" in scan and "TOO_MANY_PARTS" in scan
        run("collect","outbox","init",str(workspace / "outbox"))
        capture = run("collect","once","source","--collection","operational","--outbox",str(workspace / "outbox"))
        assert "clickhouse-system-tables-v3" in capture or "operational" in capture, capture[:300]
        # One refused insert can happen to anybody. Five runs of the same statement open an incident.
        for _ in range(5):
            assert "TOO_MANY_PARTS" in db.refused("INSERT INTO orders.events VALUES (7)")
        db.write_logs()
        verify_fleet_pair(run, workspace, {"kind": "snapshot", "dataset": "operational"}, "clickhouse.recorded-execution")
        verify_live_followup(db, password, run, workspace)
        verify_node_capture(run, workspace)
        if db.ask("SELECT count() FROM system.columns WHERE database='system' AND table='query_log' "
                  "AND name='query_plan' AND type='JSON'") == "1":
            verify_archived_plan_pair(db, run, workspace, json.loads(capture)["description"]["target"]["identity"])


def captured_facts(capture):
    """What ClickHouse's rows of a capture say."""
    rows = [json.loads(line)["record"]["data"] for line in (capture / "operations.ndjson").read_text().splitlines()]
    return [row["body"]["data"]["fact"]["data"] for row in rows if row["body"]["kind"] == "engine"]


def verify_archived_plan_pair(db, run, workspace, target):
    db.ask("CREATE TABLE orders.plan_pair(n UInt64) ENGINE=MergeTree ORDER BY n")
    db.ask("INSERT INTO orders.plan_pair SELECT number FROM numbers(100000)")
    for query_id, ordered, logged in [("plan-before", 1, 1), ("plan-after", 0, 1), ("plan-absent", 0, 0)]:
        db.ask("SELECT n, count() FROM orders.plan_pair GROUP BY n LIMIT 4", database="orders",
               optimize_aggregation_in_order=ordered, log_query_plans=logged, query_id=query_id)
    db.write_logs()
    terminals = db.rows("SELECT query_id, toUnixTimestamp64Micro(query_start_time_microseconds) AS started_us, "
                        "toUnixTimestamp64Micro(event_time_microseconds) AS ended_us FROM system.query_log "
                        "WHERE query_id IN ('plan-before','plan-after','plan-absent') AND is_initial_query "
                        "AND type='QueryFinish' SETTINGS output_format_json_quote_64bit_integers=0")
    requests = {}
    for row in terminals:
        requests[row["query_id"]] = row | {"node": target["location"]["instance"], "database": target["database"]}

    def followup(recent):
        focus = {"target": target, "table": None, "request": requests[recent], "earlier_request": requests["plan-before"]}
        selection = workspace / "plan-pair.json"
        asked = {"engine": "clickhouse", "fact": {"kind": "click-house-investigation-scope", "data": {"focus": focus}}}
        selection.write_text(json.dumps({"kind": "snapshot", "dataset": "operational", "input": {"kind": "target", "data": asked}}))
        capture = json.loads(run("collect", "once", "source", "--selection", str(selection), "--outbox", str(workspace / "outbox")))
        facts = captured_facts(workspace / "outbox" / "captures" / capture["capture"]["observation_id"])
        assert any(f["kind"] == "execution" and f["observation"]["focus"] == requests[recent] for f in facts), facts
        return [f["observation"] for f in facts if f["kind"] == "plan-comparison"]

    pair, = followup("plan-after")
    assert pair["earlier"] == requests["plan-before"] and pair["recent"] == requests["plan-after"], pair
    assert pair["earlier_shape"]["fingerprint"] != pair["recent_shape"]["fingerprint"], pair
    assert pair["earlier_shape"]["sorts"] < pair["recent_shape"]["sorts"], pair
    assert not followup("plan-absent")
    print("Sealed two native terminal plans with a changed sort and retained the execution with a missing plan.", flush=True)


def verify_fleet_pair(run, workspace, collection, expected, polls=1):
    inventory = workspace / "fleet.json"
    schedule = {"id": "baseline", "every_seconds": 3600 if polls == 1 else 60, "jitter_seconds": 0, "collection": collection}
    target = {"id": "orders", "connection": "source", "subject": {"kind": "database"}, "shard": "one",
              "admission_group": "node", "schedules": [schedule]}
    inventory.write_text(json.dumps({"targets": [target]}))
    output = run("collect", "fleet", "--inventory", str(inventory), "--shard", "one",
                 "--state", str(workspace / expected), "--outbox", str(workspace / "outbox"),
                 "--max-work", str(polls + 1), timeout=180)
    events = [json.loads(line) for line in output.splitlines()]
    assert [event["schedule"] for event in events] == ["baseline"] * polls + [expected], events
    assert all(event["capture"] and not event["error_code"] for event in events), events
    return workspace / "outbox" / "captures" / events[-1]["capture"]["observation_id"]


# Both run for longer than a check looks at them. ClickHouse counts how long a query sleeps, and that is a pause and no work.
PAUSES = "SELECT sleepEachRow(0.25) FROM numbers(600) SETTINGS max_block_size=1 FORMAT Null"
WORKS = "SELECT sum(sipHash64(number)) FROM numbers(1000000000000) SETTINGS max_threads=1 FORMAT Null"


@contextmanager
def running_query(db, password, age_seconds, query_id="smoke-running", statement=PAUSES):
    client = subprocess.Popen(
        ["docker", "exec", db.container, "clickhouse-client", "--user=source_reader", f"--password={password}",
         "--database=orders", f"--query_id={query_id}", "--query", statement],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )
    try:
        for _ in range(age_seconds + 20):
            if client.poll() is not None:
                raise AssertionError(client.stderr.read())
            if db.ask(f"SELECT count() FROM system.processes WHERE query_id='{query_id}' AND elapsed >= {age_seconds}") == "1":
                break
            time.sleep(1)
        else:
            raise AssertionError("the test query did not reach its observation age")
        yield query_id
    finally:
        db.reply(f"KILL QUERY WHERE query_id='{query_id}' SYNC")
        client.communicate(timeout=15)


@contextmanager
def short_requests(db, clients=20):
    """A busy server always runs requests that have just begun. A poll has to answer beside them."""
    ended = threading.Event()

    def go_on():
        while not ended.is_set():
            db.ask("SELECT sleep(0.5)", database="orders")

    with ThreadPoolExecutor(clients) as workers:
        running = [workers.submit(go_on) for _ in range(clients)]
        try:
            yield
        finally:
            ended.set()
    for client in running:
        client.result()


def verify_poll_of_a_busy_server(db, provider_test, env, password):
    """The long requests run for so long that a poll can find them again. Both are of one user, as those of an application are."""
    with running_query(db, password, 20), running_query(db, password, 20, "smoke-running-too"), short_requests(db):
        subprocess.run([provider_test, "--ignored", "--exact", "bindings::clickhouse::tests::running::a_poll_has_each_long_request_beside_those_that_have_just_begun",
                        "--nocapture"], env=env, check=True)


def verify_live_followup(db, password, run, workspace):
    selection = workspace / "focus.json"
    with running_query(db, password, 31, statement=WORKS) as query_id:
        activity = {"kind": "activity", "policy": {"running_after_ms": 1000, "blocked_after_ms": 1000}}
        # A request can work in rounds, and one poll can't tell. So only the second one that sees it opens an incident.
        capture = verify_fleet_pair(run, workspace, activity, "clickhouse.current-request-work", polls=2)
        point, = captured_facts(capture)
        assert point["actor"]["request"]["id"] == query_id and int(point["work"]["read_rows"]) > 0
        manifest = json.loads((capture / "manifest.json").read_text())
        selection.write_text(json.dumps(manifest["request"]["selection"]))

    def binding():
        result = json.loads(run("collect", "once", "source", "--selection", str(selection), "--outbox", str(workspace / "outbox")))
        return result["description"]["observation"]["data"]["header"]["data"]["result"]["binding"]

    assert binding() == "participant-missing"
    with running_query(db, password, 0, statement=WORKS):
        assert binding() == "participant-changed"


def verify_node_capture(run, workspace):
    resources = json.loads(run("collect", "resources", "source", "--kind", "node"))
    assert len(resources) == 1 and resources[0]["identity"]["kind"] == "node"
    node_resource = workspace / "node.json"
    node_resource.write_text(json.dumps(resources[0]["identity"]))
    captured = json.loads(run("collect", "once", "source", "--collection", "operational", "--resource",
                              str(node_resource), "--outbox", str(workspace / "outbox")))
    assert captured["description"]["target"]["identity"] == resources[0]["identity"]


def record_faults(db):
    limited = db.run("SELECT n, count() FROM orders.events GROUP BY n SETTINGS max_rows_to_group_by=1, group_by_overflow_mode='throw'", "--query_id=bounded-group", check=False)
    assert "TOO_MANY_ROWS" in limited.stderr, limited.stderr
    malformed = db.run("""INSERT INTO orders.async_events SETTINGS async_insert=1,wait_for_async_insert=1 FORMAT JSONEachRow {"n":"not-an-integer"}""", check=False)
    assert malformed.returncode != 0
    # Nobody waits for this one, so the log of queries says that it went well.
    db.run("""INSERT INTO orders.async_events SETTINGS async_insert=1,wait_for_async_insert=0 FORMAT JSONEachRow {"n":"not-an-integer"}""", "--query_id=sent-and-left")
    db.ask("CREATE TABLE orders.mutation_test(k UInt64, v String) ENGINE=MergeTree ORDER BY k")
    db.ask("INSERT INTO orders.mutation_test VALUES (1, 'invalid')")
    db.ask("ALTER TABLE orders.mutation_test UPDATE v=toString(toUInt64(v)) WHERE k=1")
    for _ in range(50):
        if db.ask("SELECT count() FROM system.mutations WHERE database='orders' AND table='mutation_test' AND latest_fail_time > 0") == "1":
            return
        time.sleep(0.2)
    raise AssertionError("the test mutation did not record a failed part")


# One server is enough for two replicas of a table, each with a table of its own.
KEEPER = """<keeper_server><tcp_port>9181</tcp_port><server_id>1</server_id>
<log_storage_path>/var/lib/clickhouse/coordination/log</log_storage_path>
<snapshot_storage_path>/var/lib/clickhouse/coordination/snapshots</snapshot_storage_path>
<raft_configuration><server><id>1</id><hostname>localhost</hostname><port>9234</port></server></raft_configuration></keeper_server>
<zookeeper><node><host>localhost</host><port>9181</port></node></zookeeper>"""


def verify_late_replica(image):
    """The queue of a replica says from which one its tasks come."""
    with server(image, True, settings_xml=KEEPER) as db:
        db.since, db.until = db.utc_now(), db.utc_now()
        db.ask("CREATE DATABASE orders")
        for name in ("early", "late"):
            db.ask(f"CREATE TABLE orders.{name}(n UInt64) ENGINE=ReplicatedMergeTree('/tables/orders', '{name}') ORDER BY n")
        db.ask("SYSTEM STOP FETCHES orders.late")
        for value in range(3):
            db.ask(f"INSERT INTO orders.early VALUES ({value})")
        for _ in range(60):
            replicas = {row["table"]: row for row in db.observe("replicas")}
            tasks = [row for row in db.observe("replication_queue") if row["table"] == "late"]
            # The early replica still has its own last part in its queue for a moment.
            if int(replicas["late"]["queue_size"]) >= 3 and int(replicas["early"]["queue_size"]) == 0 and tasks:
                break
            time.sleep(0.25)
        assert int(replicas["early"]["queue_size"]) == 0 and tasks and all(row["source_replica"] == "early" and row["replica_name"] == "late" for row in tasks), (replicas, tasks)
        print(f"{image}: {replicas['late']['queue_size']} tasks of the late replica come from the early one", flush=True)


def exactly(started, ended):
    return dict(started_from=started, started_until=started, ended_from=ended, ended_until=ended)


def verify_named_runs(db, views, stamp):
    """The logs of views and of asynchronous inserts have the ID of a query and one moment of it. The log of queries has its
    end up to 10 minutes later, or a little earlier, and says who ran it."""
    named = [(row["initial_query_id"], row["node"], int(row["ended_us"])) for row in views]
    late = [row for row in db.observe("async_inserts") if row["status"] in ("ParsingError", "FlushError")]
    assert {"view-failure", "view-slow"} <= {query_id for query_id, *_ in named} and "sent-and-left" in {row["query_id"] for row in late}, (views, late)
    for query_id, node, at in named + [(row["query_id"], row["node"], int(row["queued_us"])) for row in late]:
        around = dict(started_from=stamp(0), started_until=stamp(at), ended_from=stamp(at - 60_000_000), ended_until=stamp(at + 600_000_000))
        rows = db.observe("execution", node=node, query_id=query_id, text_bytes=4096, **around)
        assert len(rows) == 1 and rows[0]["user"] and rows[0]["statement"].startswith("INSERT INTO orders."), (query_id, at, rows)
        print(f"{query_id}: {rows[0]['outcome']} by {rows[0]['user']}, {at - int(rows[0]['started_us'])} us after its start and {int(rows[0]['ended_us']) - at} us before its end", flush=True)
    # Whoever asks sees the runs that touched its own database, also if they touched another one. The rest is somebody else's.
    db.ask("CREATE DATABASE elsewhere")
    db.ask("CREATE TABLE elsewhere.copies(n UInt64) ENGINE=MergeTree ORDER BY n")
    db.ask("CREATE TABLE orders.copied(n UInt64) ENGINE=MergeTree ORDER BY n")
    db.ask("CREATE MATERIALIZED VIEW orders.copies TO elsewhere.copies AS SELECT n FROM orders.copied")
    since = stamp(int(db.ask("SELECT toUnixTimestamp64Micro(now64(6))")) - 60_000_000)
    db.ask("INSERT INTO elsewhere.copies VALUES (1)", query_id="only-elsewhere")
    db.ask("INSERT INTO orders.copied VALUES (1)", query_id="here-and-elsewhere")
    db.write_logs()
    until, node = db.utc_now(), db.ask("SELECT hostName()")
    touched = {query_id: db.observe("execution", node=node, query_id=query_id, text_bytes=4096, started_from=since, started_until=until,
                                    ended_from=since, ended_until=until) for query_id in ("only-elsewhere", "here-and-elsewhere")}
    assert touched["only-elsewhere"] == [] and len(touched["here-and-elsewhere"]) == 1, touched


def left_out_on_23(db, what):
    release = db.ask("SELECT version()")
    if not release.startswith("23."):
        return False
    print(f"Left out on {release}: {what}", flush=True)
    return True


def verify_execution_spills(db):
    """Says whether this release counts what a join writes to disk."""
    settings = db.ask("SELECT name FROM system.settings WHERE name LIKE 'max_bytes%before_external%'").splitlines()
    # Without its share of the memory, a sort of an older release goes by the bytes alone.
    sort_share = ",max_bytes_ratio_before_external_sort=0" if "max_bytes_ratio_before_external_sort" in settings else ""
    db.ask("CREATE TABLE orders.spill_input ENGINE=MergeTree ORDER BY n AS "
           "SELECT number AS n, SHA256(toString(number)) AS k FROM numbers(3500000)")
    workloads = {
        "aggregation": ("ExternalAggregationCompressedBytes",
                        "SELECT sleep(1.1), sum(length(k) + c) FROM (SELECT k, count() AS c FROM orders.spill_input GROUP BY k)",
                        "max_bytes_before_external_group_by=2097152"),
        "sort": ("ExternalSortCompressedBytes",
                 "SELECT sleep(1.1), sum(rn*n) FROM (SELECT n, row_number() OVER (ORDER BY k) AS rn FROM orders.spill_input)",
                 "max_bytes_before_external_sort=2097152" + sort_share),
        "join": ("ExternalJoinCompressedBytes",
                 "SELECT sleep(1.1), sum(length(l.k)*r.n) FROM orders.spill_input l INNER JOIN orders.spill_input r ON l.k=r.k",
                 "join_algorithm='grace_hash',grace_hash_join_initial_buckets=32"),
    }
    if "max_bytes_before_external_distinct" in settings:
        workloads["distinct"] = ("ExternalDistinctCompressedBytes",
                                 "SELECT sleep(1.1), sum(length(k)) FROM (SELECT DISTINCT k FROM orders.spill_input)",
                                 "max_bytes_before_external_distinct=2097152,max_bytes_ratio_before_external_distinct=0")
    if "max_bytes_before_external_set" in settings:
        workloads["set"] = ("ExternalSetCompressedBytes",
                            "SELECT sleep(1.1), count() FROM orders.spill_input WHERE k IN "
                            "(SELECT k FROM orders.spill_input WHERE n%3!=0)",
                            "max_bytes_before_external_set=2097152,max_bytes_ratio_before_external_set=0")
    if left_out_on_23(db, "the spill of a join, because this release doesn't count what a join writes to disk"):
        del workloads["join"]
    since = db.utc_now()
    for label, (_, query, tuning) in workloads.items():
        db.run(f"{query} SETTINGS {tuning},max_threads=1 FORMAT Null",
               "--database=orders", f"--query_id=observed-{label}-spill")
    threshold = 64 * 1024 * 1024
    rows = db.pressure_rows(db.since, {event: threshold for event, _, _ in workloads.values()})
    by_execution = {(row["request"]["query_id"], row["event"]): row for row in rows}
    for label, (event, _, _) in workloads.items():
        row = by_execution.get((f"observed-{label}-spill", event))
        assert row, (label, event, rows, db.requests(since, [event for event, _, _ in workloads.values()]))
        request = row["request"]
        assert request["database"] == "orders" and int(request["started_us"]) < int(request["ended_us"]), row
        assert int(row["value"]) >= threshold, row
        print(f"{label} spill: {row['value']} compressed bytes", flush=True)
    return "join" in workloads


def report_pressure_read_cost(db):
    db.write_logs()
    samples = db.rows(
        "SELECT query_duration_ms, read_rows, read_bytes, result_rows, memory_usage, startsWith(query, '/* culprit */') AS marker, startsWith(query_id, 'culprit-') AS owned_id "
        "FROM system.query_log WHERE type='QueryFinish' AND is_initial_query "
        "AND initial_user='source_reader' "
        "AND positionCaseInsensitive(query, 'minima') > 0 ORDER BY event_time_microseconds"
    )
    assert len(samples) >= 2, db.ask(
        "SELECT type, initial_user, query_id, left(query, 170) FROM system.query_log "
        "WHERE positionCaseInsensitive(query, 'minima') > 0 LIMIT 12"
    )
    assert all(int(sample["owned_id"]) for sample in samples), samples
    print(f"Native execution-pressure reads: {json.dumps(samples)}", flush=True)


def published_port(container, port=8123):
    return subprocess.check_output(["docker", "port", container, f"{port}/tcp"], text=True).strip().rsplit(":", 1)[1]


def begin_restart(container):
    subprocess.run(["docker", "restart", container], check=True, stdout=subprocess.DEVNULL)
    return published_port(container)


def verify_lost_read_question(question_test, env, password, *tests):
    logins = {"CULPRIT_SMOKE_LIMITED_USER": "source_reader", "CULPRIT_SMOKE_LIMITED_PASSWORD": password,
              "CULPRIT_SMOKE_USER": "other_reader", "CULPRIT_SMOKE_PASSWORD": password}
    for test in tests:
        run_test(question_test, test, env | logins)


def verify_stopped_statement(db):
    """The provider test left one statement while another one ran. Only the first may have been stopped."""
    db.write_logs()
    rows = db.rows("SELECT query_id, exception_code, query FROM system.query_log WHERE type != 'QueryStart' AND is_initial_query "
                   "AND initial_user='source_reader' AND (query LIKE '%KILL QUERY WHERE%' OR query LIKE '%system.numbers%' "
                   "OR query LIKE '%sleep(3)%') AND query NOT LIKE '%system.processes%'")
    ended, asked = {}, set()
    for row in rows:
        if "KILL QUERY" in row["query"]:
            assert int(row["exception_code"]) == 0, row
            asked.add(row["query"].rsplit("'", 2)[1])
        else:
            ended[row["query_id"]] = int(row["exception_code"])
    cancelled = {query_id for query_id, code in ended.items() if code == 394}
    assert len(ended) == 2 and len(cancelled) == 1 and sum(ended.values()) == 394, rows
    assert asked == cancelled, rows
    print("Leaving a statement stopped it with KILL QUERY, and the one beside it finished", flush=True)


def verify_cpu_slot_contention(db):
    if db.ask("EXISTS TABLE system.server_settings") != "1":
        return
    preemption = db.ask("SELECT count() FROM system.server_settings WHERE name='cpu_slot_preemption' "
                        "AND lower(value) IN ('1','true')")
    if preemption != "1":
        return
    db.ask("CREATE RESOURCE fixture_cpu (MASTER THREAD, WORKER THREAD)")
    db.ask("CREATE WORKLOAD all_work")
    db.ask("CREATE WORKLOAD default IN all_work")
    db.ask("CREATE WORKLOAD one_slot IN all_work SETTINGS max_concurrent_threads=1")
    query = ("SELECT sum(reinterpretAsUInt64(SHA256(toString(n*96+i)))) FROM orders.spill_input "
             "ARRAY JOIN range(96) AS i SETTINGS workload='one_slot',use_concurrency_control=1,max_threads=1,"
             # The two share the slot for as long on a slow machine as on a fast one.
             "max_execution_time=6,timeout_overflow_mode='break' FORMAT Null")
    identifiers = {"first-slot-request", "second-slot-request"}
    since = db.utc_now()
    with ThreadPoolExecutor(max_workers=2) as workers:
        clients = [workers.submit(db.ask, query, database="orders", query_id=key) for key in identifiers]
        for client in clients:
            client.result()
    rows = db.pressure_rows(since, {"ConcurrencyControlWaitMicroseconds": 1_000_000})
    matched = {row["request"]["query_id"]: int(row["value"]) for row in rows}
    assert matched.keys() == identifiers and min(matched.values()) >= 1_000_000, (
        rows, db.requests(since, ["ConcurrencyControlWaitMicroseconds", "ConcurrencyControlPreemptions", "OSCPUWaitMicroseconds",
                                  "OSCPUVirtualTimeMicroseconds"]))
    print(f"Native CPU-slot wait in microseconds: {matched}", flush=True)


def await_fixture_state(db, future, predicate, name):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if db.ask(predicate) == "1":
            return
        if future.done():
            future.result()
            raise AssertionError(f"{name} finished before the expected state")
        time.sleep(0.1)
    raise AssertionError(f"{name} never reached the expected state")


def verify_part_cleanup_observation(db):
    if db.ask("SELECT count() FROM system.columns WHERE database='system' AND table='parts' "
              "AND name IN ('removal_state','last_removal_attempt_time')") != "2":
        return
    table = "orders.retention_probe"
    db.ask(f"CREATE TABLE {table} (n UInt64) ENGINE=MergeTree PARTITION BY intDiv(n,1000000) ORDER BY n "
           "SETTINGS index_granularity=1,old_parts_lifetime=0")
    db.ask(f"SYSTEM STOP MERGES {table}")
    for offset in (0, 100000):
        db.ask(f"INSERT INTO {table} SELECT number+{offset} FROM numbers(100000)")
    db.ask(f"INSERT INTO {table} VALUES (1000001)")
    node = db.ask("SELECT hostName()")
    with ThreadPoolExecutor(max_workers=1) as workers:
        read = workers.submit(db.refused, f"SELECT n,sleepEachRow(0.00010) FROM {table} WHERE n<1000000 "
                              "SETTINGS max_block_size=256,max_threads=1 FORMAT Null", query_id="retention-reader")
        await_fixture_state(db, read, "SELECT count() FROM system.processes "
                            "WHERE query_id='retention-reader' AND elapsed>0.5", "part reader")
        db.ask(f"SYSTEM START MERGES {table}")
        db.ask(f"OPTIMIZE TABLE {table} PARTITION 0 FINAL")
        # Removing this fixture-only partition also makes the cleaner inspect the old parts held by the reader.
        db.ask(f"ALTER TABLE {table} DROP PARTITION 1")
        retained = db.observe("part_retention", table="retention_probe", node=node, row_limit=17)
        # The dropped part can still have an owner for a moment too. The reader only holds those of the other partition.
        held = [part for part in retained if part["removal_state"] == "Part ownership is not unique" and part["part_name"].startswith("0_")]
        assert len(held) == 2 and all(part["table"] == "retention_probe" and int(part["bytes_on_disk"]) > 0
                                      and 0 < int(part["attempted_s"]) <= int(part["observed_us"]) // 1000000
                                      for part in held), retained
        db.ask("KILL QUERY WHERE query_id='retention-reader'")
        assert "QUERY_WAS_CANCELLED" in read.result(), read.result()
    print("Native cleanup recorded shared ownership for two inactive parts", flush=True)


def verify_packed_part_spill(db):
    available = db.ask("SELECT count() FROM system.merge_tree_settings WHERE name='max_bytes_to_buffer_for_packed_part'")
    if available == "0":
        return
    db.ask("CREATE TABLE orders.packed_output(n UInt64, k FixedString(32)) ENGINE=MergeTree ORDER BY n "
           "SETTINGS min_bytes_for_full_part_storage=1099511627776, min_rows_for_full_part_storage=1000000000, "
           "min_level_for_full_part_storage=100, max_bytes_to_buffer_for_packed_part=131072")
    since = db.utc_now()
    # Both input and output belong to orders.
    db.ask("INSERT INTO orders.packed_output SELECT n,k FROM orders.spill_input "
           "WHERE (SELECT sleep(1.2) FROM orders.spill_input LIMIT 1)=0 SETTINGS max_threads=1", database="orders", query_id="packed-part-insert")
    event = "ExternalPackedPartWriterCompressedBytes"
    rows = db.pressure_rows(since, {event: 64 << 20})
    spill = next((row for row in rows if row["request"]["query_id"] == "packed-part-insert"), None)
    assert spill, (rows, db.requests(since, [event]))
    assert spill["event"] == event and spill["request"]["database"] == "orders" and int(spill["value"]) >= 64 << 20
    print(f"Native packed-part temporary writes in bytes: {spill['value']}", flush=True)


def verify_memory_overcommit_wait(db):
    if left_out_on_23(db, "the wait for memory, because the second query needs more memory there than this test gives it"):
        return
    db.ask("CREATE USER overcommit_reader")
    db.ask("GRANT SELECT ON orders.spill_input TO overcommit_reader")
    options = dict(database="orders", user="overcommit_reader", max_threads=1)
    sleeps = options | {"function_sleep_max_microseconds_per_block": 20_000_000}
    since = db.utc_now()
    with ThreadPoolExecutor(max_workers=3) as workers:
        try:
            # Whoever waits, waits for the query that the server would rather stop. If that one ends, the server forgets the
            # others, although its memory has just become free, and in one of five runs they fail. So it gets one that has
            # nothing to give back, and that outlives the holder.
            picked = workers.submit(db.refused, "SELECT sleepEachRow(20) FORMAT Null", **sleeps, query_id="overcommit-picked",
                                    memory_overcommit_ratio_denominator=1)
            # Both arrays fit individually. Holding the first array leaves too little headroom to build the second.
            holder = workers.submit(db.refused, "SELECT length(values), sleepEachRow(20) "
                                    "FROM (SELECT groupArray(n) AS values FROM orders.spill_input) FORMAT Null",
                                    **sleeps, query_id="overcommit-holder", memory_overcommit_ratio_denominator=1 << 40)
            await_fixture_state(db, picked, "SELECT count() FROM system.processes WHERE query_id='overcommit-picked' "
                                "AND memory_usage>0", "the query that the server would stop")
            await_fixture_state(db, holder, "SELECT count() FROM system.processes WHERE query_id='overcommit-holder' "
                                "AND read_rows>=3500000 AND memory_usage>=28000000", "the memory holder")
            waiter = workers.submit(db.ask, "SELECT count(), sipHash64(groupArray(n)) FROM orders.spill_input WHERE n < 1400000",
                                    **options, query_id="overcommit-waiter", memory_overcommit_ratio_denominator=0,
                                    max_memory_usage_for_user=62000000, memory_usage_overcommit_max_wait_microseconds=20_000_000)
            await_fixture_state(db, waiter, "SELECT value FROM system.metrics WHERE metric='ThreadsInOvercommitTracker'",
                                "the wait for memory")
            time.sleep(1.1)  # Culprit reads waits of a second and more.
            db.ask("KILL QUERY WHERE query_id='overcommit-holder'")
            assert waiter.result().split()[0] == "1400000"
        finally:
            db.ask("KILL QUERY WHERE user='overcommit_reader'")
        for query in (picked, holder):
            assert "QUERY_WAS_CANCELLED" in query.result(), query.result()
    rows = db.pressure_rows(since, {"MemoryOvercommitWaitTimeMicroseconds": 1_000_000})
    wait = next((row for row in rows if row["request"]["query_id"] == "overcommit-waiter"), None)
    assert wait, (rows, db.requests(since, ["MemoryOvercommitWaitTimeMicroseconds"]))
    assert wait["request"]["database"] == "orders" and int(wait["value"]) >= 1_000_000, wait
    print(f"Native overcommit wait in microseconds: {wait['value']}", flush=True)


def verify_read_behind_a_table_lock(db, question_test, env, password):
    """A read of Culprit's own never lets a change of a locked table in too early, whether it gives up or not."""
    db.ask("CREATE TABLE orders.held_probe (n UInt64) ENGINE=Memory")
    db.ask("INSERT INTO orders.held_probe SELECT number FROM numbers(12800000)")
    query = ("SELECT sum(reinterpretAsUInt64(SHA256(toString(n*96+i)))) FROM orders.held_probe "
             "ARRAY JOIN range(96) AS i SETTINGS max_threads=1 FORMAT Null")
    waiting = "SELECT value > 0 FROM system.metrics WHERE metric='RWLockWaitingWriters'"
    with ThreadPoolExecutor(max_workers=2) as workers:
        holder = workers.submit(db.reply, query, database="orders", query_id="held-by")
        try:
            await_fixture_state(db, holder, "SELECT count() FROM system.processes WHERE query_id='held-by' AND elapsed>=0.3",
                                "the initial reader")
            writer = workers.submit(db.ask, "TRUNCATE TABLE orders.held_probe SYNC", database="orders")
            await_fixture_state(db, writer, waiting, "the queued writer")
            verify_lost_read_question(question_test, env, password,
                                      "native_tests::list_of_columns_never_lets_a_change_in_while_a_table_is_locked")
            assert db.ask(waiting) == "1", "the read let the change in while another read still held the table"
        finally:
            db.ask("KILL QUERY WHERE query_id='held-by'")
        writer.result()


def verify_logins_with_a_fixed_lock_limit(db, question_test, env, password):
    for number, constraint in enumerate(["lock_acquire_timeout=120 CONST", "lock_acquire_timeout=1 MAX 1"]):
        user = f"constrained_reader_{number}"
        db.ask(f"CREATE USER {user} IDENTIFIED BY '{password}' SETTINGS {constraint}")
        db.ask(f"GRANT SELECT ON system.* TO {user}")
        refused = db.refused("SELECT 1", user=user, password=password, lock_acquire_timeout=15)
        assert "Code: 452" in refused, f"the profile lets a statement change the limit: {refused}"
        run_test(question_test, "native_tests::login_whose_profile_fixes_the_lock_limit_still_reads",
                 env | {"CULPRIT_SMOKE_LIMITED_USER": user, "CULPRIT_SMOKE_LIMITED_PASSWORD": password})


def verify_answers_that_never_block(db, question_test, env, password):
    db.ask(f"CREATE USER one_row_reader IDENTIFIED BY '{password}' SETTINGS max_result_rows=1")
    asked = OTHER_PORTS
    if left_out_on_23(db, "PostgreSQL's port, because this release takes a request there and never answers"):
        asked = [port for port in asked if port != POSTGRES_PORT]
    ports = ",".join(published_port(db.container, port) for port in asked)
    run_test(question_test, "native_tests::a_wrong_port_and_a_result_that_is_too_large_never_block_the_connection",
             env | {"CULPRIT_TEST_CLICKHOUSE_OTHER_PORTS": ports, "CULPRIT_SMOKE_USER": "source_reader",
                    "CULPRIT_SMOKE_PASSWORD": password, "CULPRIT_SMOKE_LIMITED_USER": "one_row_reader",
                    "CULPRIT_SMOKE_LIMITED_PASSWORD": password})


def verify_counted_failures(db, question_test, env, password):
    """Fill the log with more failures than one read shows. Each case has its own database, and so its own read."""
    for database, groups in {
        "many_kinds": [(64, 5, 5, 0)], "always_fails": [(1, 13000, 13000, 0)], "no_room": [(300, 5, 5, 0)],
        "noisy_and_rare": [(1, 13000, 13000, 0), (1, 6, 6, 200)], "rarely_fails": [(1, 10000, 50, 0)],
    }.items():
        db.ask(f"CREATE DATABASE {database}")
        db.ask(f"GRANT SELECT ON {database}.* TO source_reader")
        for number, (kinds, runs, failures, seconds_ago) in enumerate(groups):
            failed, total = f"intDiv(number, {kinds}) < {failures}", kinds * runs
            db.ask("INSERT INTO system.query_log (type, event_time_microseconds, event_time, event_date, query_start_time_microseconds, "
                   "query_start_time, query_id, initial_query_id, is_initial_query, normalized_query_hash, databases, query, exception_code) "
                   f"SELECT if({failed}, 'ExceptionWhileProcessing', 'QueryFinish'), "
                   f"now64(6) - toIntervalMicrosecond(toUInt64({1 + seconds_ago} * 1000000 + number * 600000000 / {total})) AS at, "
                   f"toDateTime(at), toDate(at), at, toDateTime(at), concat('{database}-{number}-', toString(number)) AS id, id, 1, "
                   f"{1 + number * 1000} + number % {kinds}, ['{database}'], 'INSERT INTO events VALUES', if({failed}, 241, 0) "
                   f"FROM numbers({total})")
    verify_lost_read_question(question_test, env, password, "native_tests::failures_open_an_incident_however_many_there_are")


def verify_table_lock_contention(db):
    db.ask("CREATE TABLE orders.lock_probe (n UInt64) ENGINE=Memory")
    # The holder reads one row a second, however fast the machine is. ClickHouse sleeps for each block that was inserted.
    db.ask("INSERT INTO orders.lock_probe SELECT number FROM numbers(25) "
           "SETTINGS max_block_size=1,min_insert_block_size_rows=1,min_insert_block_size_bytes=1")
    since = db.utc_now()
    query = "SELECT sum(sleepEachRow(1)) FROM orders.lock_probe SETTINGS max_threads=1 FORMAT Null"
    with ThreadPoolExecutor(max_workers=3) as workers:
        holder = workers.submit(db.refused, query, database="orders", query_id="lock-holder")
        await_fixture_state(db, holder,
                            "SELECT count() FROM system.processes WHERE query_id='lock-holder' AND elapsed>=0.3",
                            "the initial reader")
        writer = workers.submit(db.ask, "TRUNCATE TABLE orders.lock_probe SYNC",
                                database="orders", query_id="waiting-writer")
        await_fixture_state(db, writer,
                            "SELECT value > 0 FROM system.metrics WHERE metric='RWLockWaitingWriters'",
                            "the queued writer")
        # A fresh reader queues behind the writer. The empty table proves this read ran after the truncate.
        reader = workers.submit(db.ask, "SELECT sum(n) FROM orders.lock_probe", database="orders", query_id="waiting-reader")
        await_fixture_state(db, reader, "SELECT value > 0 FROM system.metrics WHERE metric='RWLockWaitingReaders'",
                            "the queued reader")
        time.sleep(1.1)  # Culprit reads waits of a second and more.
        db.ask("KILL QUERY WHERE query_id='lock-holder'")
        assert "QUERY_WAS_CANCELLED" in holder.result(), holder.result()
        assert reader.result() == "0"
        writer.result()
    expected = {"waiting-writer": "RWLockWritersWaitMilliseconds", "waiting-reader": "RWLockReadersWaitMilliseconds"}
    rows = db.pressure_rows(since, dict.fromkeys(expected.values(), 1000))
    observed = {row["request"]["query_id"]: int(row["value"]) for row in rows
                if row["request"]["database"] == "orders" and expected.get(row["request"]["query_id"]) == row["event"]}
    assert observed.keys() == expected.keys() and min(observed.values()) >= 1000, (rows, db.requests(since, expected.values()))
    print(f"Native table lock waits in milliseconds: {observed}", flush=True)


def verify_distributed_regression(db):
    """A distributed table and a table function both send a query to other servers. The log only says whose tables a function
    reads if this server is one of them."""
    db.ask("CREATE TABLE orders.distributed_events AS orders.events ENGINE=Distributed('default', 'orders', 'events')")
    sent = {"orders.distributed_events": 0, "cluster('default', orders.events)": 1}
    def batch(delay):
        with ThreadPoolExecutor() as workers:
            for run in [workers.submit(db.ask, f"SELECT sleep({delay}), max(n) FROM {table}", database="orders",
                                       prefer_localhost_replica=here) for table, here in sent.items() for _ in range(5)]:
                run.result()
    batch(0.01)
    # The boundary between the two windows is now.
    compared_since, since, upper = (db.ask(f"SELECT toString(now64(6, 'UTC') + INTERVAL {minutes} MINUTE)")
                                    for minutes in (-15, 0, 15))
    batch(1.2)
    db.write_logs()
    rows = db.observe("distributed_regressions", compared_since=compared_since, since=since, until=upper, min_runs=5, factor=2, delta_ms=1000)
    # They slept for longer, and read as many rows as before.
    slower = [row for row in rows if int(row["earlier_runs"]) == 5 and int(row["recent_runs"]) == 5 and row["earlier_example"][0] != row["example"][0]
              and int(row["earlier_rows"]) == int(row["recent_rows"]) > 0
              and int(row["earlier_example"][2]) < int(row["boundary_us"]) <= int(row["example"][2])]
    assert len(slower) == len(sent), (rows, db.requests(compared_since, ["Query"]))


def verify_table_functions(db):
    """Loading through a table function is everyday work. Such a query is one of this database, unless it also touches
    another one. One that reads nothing but a table function is nobody's, also if that function reads from another server."""
    db.ask("CREATE TABLE orders.loaded(n UInt64) ENGINE=MergeTree ORDER BY n")
    since = db.utc_now()

    def loads(value):
        rows = f"SELECT number + {value} FROM numbers(10)"
        return {"only-here": f"INSERT INTO orders.loaded {rows}", "also-elsewhere": f"INSERT INTO orders.loaded {rows} WHERE number NOT IN (SELECT n FROM elsewhere.copies)",
                "nowhere": rows}

    # Without the setting, 26.12 hands a small insert over to its queue, and the log then has a second statement that writes it.
    for name, query in loads("throwIf(number = 5)").items():
        for number in range(5):
            db.refused(query, query_id=f"fails-{name}-{number}", async_insert=0)
    with ThreadPoolExecutor() as workers:
        for run in [workers.submit(db.ask, query, query_id=f"slow-{name}", async_insert=0) for name, query in loads("sleepEachRow(0.13)").items()]:
            run.result()
    # The server that answers a part of it knows whose tables these are, and the one that asks doesn't.
    db.ask("SELECT count() FROM cluster('default', orders.events) WHERE n IN (SELECT number FROM numbers(10))", query_id="sent-away", prefer_localhost_replica=0)
    slow = {row["request"]["query_id"] for row in db.pressure_rows(since, {"RealTimeMicroseconds": 1})}
    until = db.utc_now()
    logged = db.rows("SELECT query_id, type, is_initial_query, databases, query_duration_ms FROM system.query_log WHERE type != 'QueryStart' AND event_time_microseconds >= {since:DateTime64(6, 'UTC')} "
                     "AND (initial_query_id LIKE 'fails-%' OR initial_query_id LIKE 'slow-%' OR initial_query_id = 'sent-away') ORDER BY query_id", param_since=since)
    print(f"With a table function: {json.dumps(logged)}", flush=True)
    assert slow == {"slow-only-here"} and all(int(row["query_duration_ms"]) >= 1000 for row in logged if row["query_id"].startswith("slow-")), (slow, logged)
    failed = {row["query_id"].rsplit("-", 1)[0] for row in db.observe("failures", since=since, until=until)}
    assert failed == {"fails-only-here"}, (failed, logged)
    families = db.observe("workload", since=since, until=until, text_bytes=4096)
    loaded = [(row["sample_sql"], int(row["executions"]), int(row["failures"])) for row in families if "loaded" in row["sample_sql"] or "throwIf" in row["sample_sql"]]
    here = [query for of in ("throwIf(number = 5)", "sleepEachRow(0.13)") for name, query in loads(of).items() if name == "only-here"]
    assert sorted(loaded) == sorted([(here[0], 5, 5), (here[1], 1, 0)]), (families, logged)
    timeline = db.observe("timeline", since=since, until=until, width_us=3_600_000_000, families="[]")
    assert sum(int(row["executions"]) for row in timeline) == 6, (timeline, logged)
    assert "sent-away" in {row["initial_query_id"] for row in db.observe("worker_executions", since=since, until=until)}, logged


def verify_who_was_at_work(db):
    """A node that is short of workers, or late with its merges, says which statements had the threads and made the parts:
    the log those that ended, and the list of processes those that still run."""
    password = uuid.uuid4().hex
    db.ask("CREATE TABLE orders.small_batches(n UInt64) ENGINE=MergeTree ORDER BY n")
    db.ask("CREATE TABLE orders.slow_rows(n UInt64) ENGINE=Memory")
    db.ask("INSERT INTO orders.slow_rows SELECT number FROM numbers(40) "
           "SETTINGS max_block_size=1,min_insert_block_size_rows=1,min_insert_block_size_bytes=1")
    functions = "CREATE TEMPORARY TABLE ON *.*"
    jobs = {"night_import": f"INSERT ON orders.small_batches, {functions}", "night_count": "SELECT ON orders.slow_rows", "night_numbers": functions}
    for user, right in jobs.items():
        db.ask(f"CREATE USER {user} IDENTIFIED BY '{password}'")
        db.ask(f"GRANT {right} TO {user}")
    # Each block of one row takes a tenth of a second.
    count = "SELECT sum(sleepEachRow(0.1)) FROM orders.slow_rows WHERE n < 25 SETTINGS max_threads=1"
    # For each user the statement that did the most. 26.12 runs a small INSERT ... SELECT as an asynchronous one: it only hands over
    # its rows, and a second statement of the same user, the flush, makes the parts.
    at_work = lambda source, since: {row["by_user"]: row for row in reversed(db.observe(source, since=since, until=db.utc_now(), row_limit=8, text_bytes=4096))}
    since = db.utc_now()
    for value in range(5):
        db.ask(f"INSERT INTO orders.small_batches SELECT {value} FROM numbers(1)", user="night_import", password=password, database="default")
    db.ask("SELECT sum(sleepEachRow(0.1)) FROM numbers(10)", user="night_numbers", password=password, database="orders")
    with ThreadPoolExecutor() as workers:
        counting = workers.submit(db.ask, count, user="night_count", password=password, database="orders")
        await_fixture_state(db, counting, "SELECT count() FROM system.processes WHERE user='night_count' AND elapsed >= 0.5", "the slow count")
        running = at_work("running_statements", since)
        assert counting.result() == "0"
    row = running["night_count"]
    assert int(row["runs"]) == 1 and 400 <= int(row["threads_ms"]) <= int(row["all_threads_ms"]) and row["used_database"] == "orders", running
    assert "night_import" not in running and int(row["from_us"]) < int(row["until_us"]), running
    db.write_logs()
    until, ended = db.utc_now(), at_work("node_statements", since)
    writer, reader = ended["night_import"], ended["night_count"]
    assert int(writer["runs"]) == int(writer["new_parts"]) == 5 and 5 <= int(writer["all_new_parts"]), ended
    assert int(reader["runs"]) == 1 and 2_500 <= int(reader["threads_ms"]) <= int(reader["all_threads_ms"]), ended
    # The log counts a table function as a database of its own. Nobody would find a statement there.
    assert {row["used_database"] for row in (writer, reader, ended["night_numbers"])} == {"orders"}, ended
    assert reader["family"] == row["family"] and reader["host"] and "?" in reader["statement"] and "25" not in reader["statement"], (row, reader)
    assert "night_count" not in at_work("running_statements", since), "it has ended"
    # Of a run that began before, only the part within the time counts.
    half = db.ask(f"SELECT toString(fromUnixTimestamp64Micro(toInt64({(int(reader['from_us']) + int(reader['until_us'])) // 2}), 'UTC'))")
    part = int(at_work("node_statements", half)["night_count"]["threads_ms"])
    assert abs(part * 2 - int(reader["threads_ms"])) <= 2, (part, reader)
    print(f"At work between {since} and {until}: {writer['new_parts']} parts by {writer['by_user']}, "
          f"{row['threads_ms']} and later {reader['threads_ms']} ms of threads by {reader['by_user']}", flush=True)


def verify_who_stopped_the_sending(db):
    """The queue of a distributed table says that it's stopped. The log has the statement, however somebody wrote the table."""
    password = uuid.uuid4().hex
    db.ask("CREATE TABLE orders.received(n UInt64) ENGINE=MergeTree ORDER BY n")
    db.ask("CREATE TABLE orders.sent AS orders.received ENGINE=Distributed('default', 'orders', 'received')")
    db.ask(f"CREATE USER operator IDENTIFIED BY '{password}'")
    db.ask("GRANT SYSTEM DISTRIBUTED SENDS ON *.* TO operator")
    since = db.utc_now()
    db.ask("SELECT 'SYSTEM STOP DISTRIBUTED SENDS orders.sent'", database="orders")

    def newest():
        """The newest statements, and what the queue of the table says."""
        db.write_logs()
        [queue] = [row for row in db.observe("distribution_queue") if row["table"] == "sent"]
        return db.observe("sending_stops", since=since, until=db.utc_now(), row_limit=128, text_bytes=4096), queue

    for text, is_stop in [
        ("SYSTEM STOP DISTRIBUTED SENDS orders.sent", 1),
        ('/* over */ system start distributed sends "orders"."sent"', 0),
        ("SYSTEM STOP\nDISTRIBUTED SENDS `sent`", 1),
        ("SYSTEM/**/START/* a * b */DISTRIBUTED -- why\n SENDS # and who\n orders /* here */ . sent/* now */;", 0),
        ("/* one */ SYSTEM STOP /* two */ DISTRIBUTED /* three\n*/ SENDS sent -- until later", 1),
    ]:
        db.ask(text, user="operator", password=password, database="orders")
        if is_stop:
            db.ask("INSERT INTO orders.sent SETTINGS prefer_localhost_replica=0, insert_distributed_sync=0 VALUES (1)")
        rows, queue = newest()
        [row] = [row for row in rows if row["of_table"] == "sent"]
        assert (int(row["is_stop"]), row["by_user"]) == (is_stop, "operator") and "sent" in row["statement"], (text, rows)
        assert int(queue["is_blocked"]) == is_stop and (int(queue["data_files"]) > 0 or not is_stop), (text, queue)
    # Nobody can read all of these two, so the answer has them without a table, and with nothing of their text.
    start, comment = "SYSTEM START DISTRIBUTED SENDS", "x" * 200
    for name, text, settings in [("escaped", f"{start} orders.`\\x73ent`", {}),
                                 ("cut", f"{start} -- {comment}\n orders.sent", {"log_queries_cut_to_length": 100})]:
        db.ask(text, query_id=name, **settings)
        (unread, older), queue = newest()
        assert unread["query_id"] == name, (name, unread)
        assert (int(unread["is_read"]), unread["of_table"], unread["statement"]) == (0, "", ""), unread
        assert (int(older["is_read"]), older["of_table"]) == (1, "sent"), older
        assert int(unread["ended_us"]) > int(older["ended_us"]) and int(queue["is_blocked"]) == 0, (unread, older, queue)
    # A server without Keeper refuses these, so the test writes them into the log itself.
    for number, (rest, table) in enumerate([
        ("ON CLUSTER '{cluster}' orders.sent", "sent"), ("orders.sent ON CLUSTER everywhere;", "sent"),
        ("ON CLUSTER everywhere", ""), ("ON CLUSTER everywhere orders.`\\x73ent`", None),
        ("ON CLUSTER 'every\\x77here' orders.sent", None), ("orders.sent ON CLUSTER 'every\\x77here'", None),
        ("ON CLUSTER 'every\\x77here'", None),
    ]):
        db.ask("INSERT INTO system.query_log (type, query_kind, event_time_microseconds, event_time, event_date, query_start_time_microseconds, "
               "query_start_time, query_id, is_initial_query, current_database, user, query) SELECT 'QueryFinish', 'System', now64(6) AS at, "
               "toDateTime(at), toDate(at), at, toDateTime(at), {id:String}, 1, 'orders', 'operator', {text:String}",
               param_id=f"cluster-{number}", param_text=f"{start} {rest}".replace("\\", "\\\\"))
        row_of_it = newest()[0][0]
        assert row_of_it["query_id"] == f"cluster-{number}", (rest, row_of_it)
        assert (int(row_of_it["is_read"]), row_of_it["of_table"]) == (int(table is not None), table or ""), (rest, row_of_it)
        assert bool(row_of_it["statement"]) == (table is not None), (rest, row_of_it)
    # With ON CLUSTER each server runs the statement as nobody. The one where somebody sent it has that row too.
    for number, sender in enumerate(["operator", ""]):
        for query_id, is_own, user, text in [(f"sent-{number}", 1, sender, f"{start} ON CLUSTER everywhere orders.sent"),
                                             (f"worker-{number}", 0, "", f"/* ddl_entry=query-0 */ {start} orders.sent")][not sender:]:
            db.ask("INSERT INTO system.query_log (type, query_kind, event_time_microseconds, event_time, event_date, query_start_time_microseconds, "
                   "query_start_time, query_id, initial_query_id, is_initial_query, current_database, user, initial_user, client_hostname, query) "
                   "SELECT 'QueryFinish', 'System', now64(6) AS at, toDateTime(at), toDate(at), at, toDateTime(at), {id:String}, {sent:String}, "
                   "{own:UInt8}, 'default', {user:String}, {user:String}, if({own:UInt8} = 1, 'desk', ''), {text:String}",
                   param_id=query_id, param_sent=f"sent-{number}", param_own=is_own, param_user=user, param_text=text)
        row_of_it = newest()[0][0]
        found = (row_of_it["query_id"], row_of_it["by_user"], row_of_it["host"])
        assert found[:2] == (f"worker-{number}", sender) and (found[2] == "desk") == bool(sender), row_of_it
    # Newer releases stop every table at once, from any database. An older one refuses that.
    for text, is_stop in [("SYSTEM STOP DISTRIBUTED SENDS", 1), ("SYSTEM START DISTRIBUTED SENDS -- all", 0)]:
        answered, reply = db.reply(text, user="operator", password=password, database="default")
        if not answered:
            assert "SYNTAX_ERROR" in reply, reply
            print("This release can't stop every distributed table at once", flush=True)
            break
        rows, queue = newest()
        [every] = [row for row in rows if int(row["is_read"]) == 1 and row["of_table"] == ""]
        assert (int(every["is_stop"]), every["by_user"], int(queue["is_blocked"])) == (is_stop, "operator", is_stop), (rows, queue)
        assert "DISTRIBUTED SENDS" in every["statement"], every
    db.ask("SYSTEM START DISTRIBUTED SENDS orders.sent")
    print(f"The sending was stopped by {row['by_user']} with {row['statement']!r}", flush=True)


def verify_statement_texts(db):
    """The page shows the text of a query without its values, and none if the server has only a part of it. Says which of
    these queries it is whole for."""
    since = db.utc_now()
    db.ask("CREATE TABLE orders.notes(v String) ENGINE=MergeTree ORDER BY tuple()")
    count = lambda name: f"SELECT count() AS {name.replace('-', '_')} FROM orders.events WHERE toString(n) ="
    cut = {"log_queries_cut_to_length": 170}
    long = "private-value " * 12
    whole = {
        "text-with-a-list": f"{count('text-with-a-list')} 'private-value' AND n IN (1, 2, 3) -- private-value",
        "text-with-a-heredoc": f"{count('text-with-a-heredoc')} $tag$private-value$tag$",
        "text-with-an-unnamed-heredoc": f"{count('text-with-an-unnamed-heredoc')} $$private-value$$",
        "text-with-two-quotes": f"{count('text-with-two-quotes')} 'it''s private'",
        "text-with-an-escaped-quote": rf"{count('text-with-an-escaped-quote')} 'it\'s private'",
        "text-with-a-comment": f"{count('text-with-a-comment')} /* private-value */ '7'",
        # The log keeps such a query without its rows.
        "text-of-an-insert": "INSERT INTO orders.notes VALUES ('private-value')",
    }
    parts = {
        "cut-in-a-string": (f"{count('cut-in-a-string')} '{long}'", cut),
        "cut-in-a-heredoc": (f"{count('cut-in-a-heredoc')} $tag${long}$tag$", cut),
        "cut-behind-a-string": (f"{count('cut-behind-a-string')} 'private-value'" + " OR n = 1" * 12, cut),
        "left-out-of-the-log": (f"{count('left-out-of-the-log')} 'private-value'", {"log_queries_cut_to_length": 20}),
    }
    for name, (query, settings) in ({name: (query, {}) for name, query in whole.items()} | parts).items():
        db.ask(query, database="orders", query_id=name, **settings)
    broken = db.refused(f"{count('never-closed')} 'private-value", database="orders", query_id="never-closed")
    assert "Code: 62" in broken, broken
    db.write_logs()
    logged = {row["query_id"]: row for row in db.rows(
        "SELECT query_id, query, databases, hostName() AS node, normalizeQueryKeepNames(query) AS normalized, "
        "toString(query_start_time_microseconds, 'UTC') AS started, toString(event_time_microseconds, 'UTC') AS ended "
        "FROM system.query_log WHERE type != 'QueryStart' AND query_start_time_microseconds >= {since:DateTime64(6, 'UTC')} "
        "AND query_id IN {names:Array(String)}", param_since=since, param_names=str([*whole, *parts, "never-closed"]))}
    assert logged.keys() == whole.keys() | parts.keys() | {"never-closed"}, logged

    def shown(name, **params):
        row = logged[name]
        return db.observe("execution", node=row["node"], query_id=name, **exactly(row["started"], row["ended"]), **params)

    for name, row in logged.items():
        print(f"{name}: the log has {row['query']!r}; the server alone would say {row['normalized']!r}", flush=True)
    # Otherwise nothing has shown what happens to a value that the log has a part of.
    for name in ("cut-in-a-string", "cut-in-a-heredoc", "cut-behind-a-string"):
        assert "private-value" in logged[name]["query"] and "characters)" in logged[name]["query"], logged[name]
    # The server can't tell which database such a query is for, so no read about a database has it.
    assert logged["never-closed"]["databases"] == [] and not shown("never-closed"), logged["never-closed"]
    seen = {name: shown(name, text_bytes=4096)[0] for name in [*whole, *parts]}
    for name, row in seen.items():
        flags = {key: int(row[key]) for key in ("statement_complete", "statement_closed")}
        print(f"{name}: {flags}, {row['statement']!r}", flush=True)
        assert "private" not in row["statement"], row
        assert bool(row["statement"]) == (name in whole) == (flags["statement_complete"] == 1), row
        assert name not in whole or flags["statement_closed"] == 1, row
    first = seen["text-with-a-list"]
    assert first["statement"] == f"{count('text-with-a-list')} ? AND n IN (?..)", first
    assert first["user"] == "default" and first["host"], first
    assert int(shown("text-with-a-list", text_bytes=20)[0]["statement_complete"]) == 0
    # The regular report has the values taken out by Culprit itself, and it says there too which texts aren't whole.
    families = db.observe("workload", since=since, until=db.utc_now(), text_bytes=4096)
    cut_short = [row for row in families if "characters)" in row["sample_sql"]]
    assert len(cut_short) == len(parts) and all(int(row["sample_complete"]) == 0 for row in cut_short), families
    return {name: name in whole for name in seen}


def verify_work_in_parts(db):
    """What a report says about each five minutes is what the log says when somebody counts its runs one by one."""
    first, families = part_of(db.since), db.observe("workload", row_limit=500)
    runs = db.rows(
        "SELECT toString(normalized_query_hash) AS family, toUnixTimestamp(event_time) AS second, query_duration_ms AS ms, "
        "ProfileEvents['UserTimeMicroseconds'] + ProfileEvents['SystemTimeMicroseconds'] AS cpu_us, "
        "empty(ProfileEvents) AND type != 'ExceptionBeforeStart' AS without_profile, databases FROM system.query_log "
        f"WHERE event_time_microseconds >= toDateTime64('{db.since}', 6, 'UTC') AND event_time_microseconds < toDateTime64('{db.until}', 6, 'UTC') "
        "AND type != 'QueryStart' AND is_initial_query AND NOT match(query_id, '^culprit-[0-9a-f]{32}$')")
    runs = [run for run in runs if set(run["databases"]) - {OF_FUNCTIONS} == {"orders"}]
    assert any(OF_FUNCTIONS in run["databases"] for run in runs), runs
    counted, everything = {}, [0] * 10
    for run in runs:
        part, numbers = int(run["second"]) // 300 - first, counted.setdefault(run["family"], [0] * 10)
        if part in (0, 1):
            for of, amount in enumerate((1, run["ms"], run["cpu_us"], run["without_profile"])):
                numbers[2 * of + part] += int(amount)
            numbers[8 + part] = 1
    for numbers in counted.values():
        everything = [one + other for one, other in zip(everything, numbers)]
    assert families and everything[0] + everything[1] >= len(families), (everything, families)
    for row in families:
        assert [int(number) for number in row["parts"]] == counted[row["family"]][:8], (row, counted[row["family"]])
        assert [int(number) for number in row["population_parts"]] == everything, (row, everything)


def record_investigation_inputs(db):
    db.ask("CREATE TABLE orders.view_input(v String) ENGINE=MergeTree ORDER BY tuple()")
    db.ask("CREATE MATERIALIZED VIEW orders.mv ENGINE=MergeTree ORDER BY n AS SELECT toUInt64(v) AS n FROM orders.view_input")
    # What the server records about these is checked. Over HTTP it also formats the answer, and that changes the memory.
    failed = db.run("INSERT INTO orders.view_input VALUES ('invalid')", "--query_id=view-failure", "--async_insert=0", "--log_query_views=1", check=False)
    assert failed.returncode
    db.ask("CREATE MATERIALIZED VIEW orders.slow_mv ENGINE=MergeTree ORDER BY tuple() AS SELECT v, sleepEachRow(1.1) AS delay FROM orders.view_input")
    db.run("INSERT INTO orders.view_input VALUES ('42')", "--query_id=view-slow", "--async_insert=0", "--log_query_views=1")
    # The log has the name of this one in quotes. It has a table of its own, because it computes for as long as it takes. It
    # compares each letter with each other one, which needs seconds and hardly any memory.
    db.ask("CREATE TABLE orders.busy_input(n UInt64) ENGINE=MergeTree ORDER BY tuple()")
    db.ask("CREATE MATERIALIZED VIEW orders.`busy-mv` ENGINE=MergeTree ORDER BY tuple() AS "
           "SELECT editDistance(repeat('a', n), repeat('b', n)) AS far FROM orders.busy_input")
    db.run("INSERT INTO orders.busy_input VALUES (50000)", "--query_id=view-busy", "--async_insert=0", "--log_query_views=1")
    db.run("SELECT max(n) FROM remote('127.0.0.1', 'orders', 'events')", "--database=orders", "--prefer_localhost_replica=0", "--query_id=distributed-read")
    metrics = db.ask("SELECT count() FROM system.settings WHERE name='query_metric_log_interval'") == "1"
    if metrics:
        db.run("SELECT sleep(0.8), sum(n) FROM orders.events", "--query_id=sample-memory", "--query_metric_log_interval=100")
    return metrics


def verify(image, provider_test, question_test, cli):
    with server(image, True) as db:
        db.ask("CREATE DATABASE orders")
        db.ask("CREATE TABLE orders.events(n UInt64) ENGINE=MergeTree ORDER BY n SETTINGS parts_to_delay_insert=2, parts_to_throw_insert=3")
        db.ask("SYSTEM STOP MERGES orders.events")
        db.since = db.ask("SELECT toString(now64(6, 'UTC'))")
        for value in range(3):
            db.run(f"INSERT INTO orders.events VALUES ({value})", f"--query_id=insert-{value}")
        refused = db.run("INSERT INTO orders.events VALUES (7)", "--query_id=refused", check=False)
        assert "TOO_MANY_PARTS" in refused.stderr, refused.stderr
        # The server creates the table of a log with its first rows. Until then, every release seems to save no plans.
        db.write_logs()
        recorded_plans = db.ask("SELECT count() FROM system.columns WHERE database='system' "
                                "AND table='query_log' AND name='query_plan' AND type='JSON'") == "1"
        record_plan = ["--log_query_plans=1"] if recorded_plans else []
        for value in (1, 2):
            db.run(f"SELECT sum(n) FROM orders.events WHERE n > {value}", "--log_comment=checkout", *record_plan)
        db.run("SELECT countIf(toString(n) = 'fixture-private-value') FROM orders.events")
        db.run("SELECT count() FROM orders.events WHERE n IN (SELECT number FROM numbers(3))")
        db.run("/* culprit */ SELECT avg(n) FROM orders.events", "--query_id=probe-self")
        # Some servers drop the leading comment when expanding typed parameters. The reserved
        # native ID must still exclude our read, while a similarly prefixed application ID survives.
        probe = "SELECT max(n * n) AS marker_regression FROM orders.events WHERE n > {cutoff:UInt64}"
        db.run("/* culprit */ " + probe, "--param_cutoff=1", "--query_id=culprit-" + "a" * 32)
        db.run(probe, "--param_cutoff=1", "--query_id=culprit-customer-job")
        db.ask("CREATE TABLE orders.async_events(n UInt64) ENGINE=MergeTree ORDER BY n")
        db.run("INSERT INTO orders.async_events SETTINGS async_insert=1,wait_for_async_insert=1 VALUES (2)")
        record_faults(db)
        metrics = record_investigation_inputs(db)
        db.write_logs()
        db.until = db.ask("SELECT toString(now64(6, 'UTC'))")
        assert db.observe("identity")[0]["database"] == "orders"
        views = db.observe("view_events", slow_ms=1000)
        assert any(row["view_name"] == "orders.mv" and row["initial_query_id"] == "view-failure" and int(row["exception_code"]) > 0 for row in views), views
        assert any(row["view_name"] == "orders.slow_mv" and row["initial_query_id"] == "view-slow" and int(row["view_duration_ms"]) >= 1000 and row["outcome"] == "QueryFinish" for row in views), views
        # Only the one that computed did the work itself. The other one slept.
        computed = {row["view_name"]: int(row["cpu_us"] or 0) / 1000 >= int(row["view_duration_ms"]) / 2 for row in views if row["outcome"] == "QueryFinish"}
        assert computed == {"orders.slow_mv": False, "orders.`busy-mv`": True}, views
        workers = db.observe("worker_executions")
        initial = db.ask("SELECT toUnixTimestamp64Micro(query_start_time_microseconds) FROM system.query_log WHERE is_initial_query AND type='QueryFinish' AND query_id='distributed-read'")
        assert any(row["initial_query_id"] == "distributed-read" and int(row["initial_started_us"]) == int(initial) for row in workers), workers
        if metrics:
            node = db.ask("SELECT hostName()")
            samples = db.observe("query_samples", node=node, query_id="sample-memory")
            assert samples and all(int(row["peak_memory_usage"]) >= int(row["memory_usage"]) for row in samples), samples
            assert not db.observe("query_samples", node=node, query_id="unknown-request")
        parts = db.observe("active_parts")
        assert any(row["table"] == "events" and int(row["active_parts"]) == 3 for row in parts)
        queries = db.observe("workload")
        assert sum(int(q["executions"]) for q in queries if "marker_regression" in q["sample_sql"]) == 1, queries
        assert any(int(q["executions"]) == 2 and "SELECT sum(n)" in q["sample_sql"] for q in queries)
        assert all("/* culprit */" not in q["sample_sql"] for q in queries)
        verify_work_in_parts(db)
        family = next(row for row in queries if "SELECT sum(n)" in row["sample_sql"])
        assert int(family["latency_samples"]) == 2 and family["p95_ms"] is not None
        assert family["examples"] and all(sample[-1] is None for sample in family["examples"])
        assert all(sample[11] == "default" and sample[12] for sample in family["examples"]), family["examples"]
        writes = [row for row in queries if int(row["bytes_written"])]
        assert any(sample[6] and "orders.events" in sample[10] for row in writes for sample in row["examples"]), queries
        assert int(family["bytes_written"]) == 0, family
        labeled = next(row for row in db.observe("workload", endpoint_labels="checkout") if "SELECT sum(n)" in row["sample_sql"])
        assert all(sample[-1] == "checkout" for sample in labeled["examples"])
        failed = db.observe("failures")
        rejection = next(row for row in failed if row["query_id"] == "refused")
        assert rejection["exception_name"] == "TOO_MANY_PARTS"
        assert any(row["exception_name"] == "TOO_MANY_ROWS" for row in failed), db.ask("SELECT type, exception_code, databases, tables FROM system.query_log WHERE query_id='bounded-group'")
        assert any(row["latest_failed_part"] for row in db.observe("mutations"))
        assert any(row["status"] in ("ParsingError","FlushError") for row in db.observe("async_inserts"))
        for source in ["merges", "replicas", "replication_queue", "distribution_queue", "live"]:
            db.observe(source)
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        stamp = lambda value: (epoch + timedelta(microseconds=int(value))).strftime("%Y-%m-%d %H:%M:%S.%f")
        focus = dict(node=rejection["node"], query_id="refused", **exactly(stamp(rejection["started_us"]), stamp(rejection["ended_us"])))
        assert len(db.observe("execution", **focus)) == 1
        assert not db.observe("execution", **(focus | {"query_id": "not-the-request"}))
        verify_named_runs(db, views, stamp)
        actual = db.observe("part_history", table="events", node=rejection["node"])
        assert sum(row["event"] == "NewPart" for row in actual) == 3
        texts = verify_statement_texts(db)
        counts_join_spills = verify_execution_spills(db)
        if provider_test or cli:
            password = uuid.uuid4().hex
            db.ask(f"CREATE USER source_reader IDENTIFIED BY '{password}'")
            db.ask("GRANT SELECT ON system.* TO source_reader")
            db.ask("GRANT SELECT ON orders.* TO source_reader")
            db.ask(f"CREATE USER catalog_reader IDENTIFIED BY '{password}'")
            db.ask("GRANT SELECT ON orders.* TO catalog_reader")
            for system_table in ["databases", "tables", "columns"]:
                db.ask(f"GRANT SELECT ON system.{system_table} TO catalog_reader")
            port = published_port(db.container)
            env = os.environ | {"CULPRIT_TEST_CLICKHOUSE_PORT": port, "CULPRIT_TEST_CLICKHOUSE_PASSWORD": password,
                                "CULPRIT_TEST_CLICKHOUSE_LOGGED_PLANS": str(int(recorded_plans)),
                                "CULPRIT_TEST_CLICKHOUSE_JOIN_SPILLS": str(int(counts_join_spills)),
                                "CULPRIT_TEST_CLICKHOUSE_TEXTS": json.dumps(texts)}
            if cli:
                verify_cli(cli,port,password,db)
            if provider_test:
                subprocess.run([provider_test, "--ignored", "--exact", "bindings::clickhouse::tests::disposable_http_source", "--nocapture"], env=env, check=True)
                verify_poll_of_a_busy_server(db, provider_test, env, password)
                db.ask(f"CREATE USER other_reader IDENTIFIED BY '{password}'")
                # It's asked whether its own read has ended.
                db.ask("GRANT SELECT ON system.* TO other_reader")
                verify_lost_read_question(question_test, env, password,
                                          "native_tests::question_about_a_cut_read_is_answered_for_a_login_without_extra_rights",
                                          "native_tests::question_about_the_read_of_another_login_stays_open")
                verify_stopped_statement(db)
                # It stops two more statements, so it comes after the check that counts them.
                verify_lost_read_question(question_test, env, password,
                                          "native_tests::a_statement_ends_with_its_caller_and_whoever_stays_is_told",
                                          "native_tests::a_server_answers_every_read_of_the_table",
                                          "native_tests::scripted_rows::a_real_server_has_every_column_and_every_error_that_the_scripted_ones_answer_with")
                report_pressure_read_cost(db)
        verify_who_was_at_work(db)
        verify_who_stopped_the_sending(db)
        verify_distributed_regression(db)
        verify_table_functions(db)
        verify_cpu_slot_contention(db)
        verify_part_cleanup_observation(db)
        verify_packed_part_spill(db)
        verify_memory_overcommit_wait(db)
        verify_table_lock_contention(db)
        if provider_test:
            verify_read_behind_a_table_lock(db, question_test, env, password)
            verify_logins_with_a_fixed_lock_limit(db, question_test, env, password)
            verify_answers_that_never_block(db, question_test, env, password)
            verify_counted_failures(db, question_test, env, password)
            # Last, because Docker gives the restarted container another port.
            with restarts_on_request(lambda: begin_restart(db.container)) as restarts:
                verify_lost_read_question(question_test, env | restarts, password,
                                          "native_tests::restarted_server_has_ended_a_cut_read")
    verify_late_replica(image)
    print(f"{image}: native workload, bounded follow-up, execution spills, materialized view failure, worker chain and distributed regression passed", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--provider-test", help="The compiled culprit-provider-roster library tests. Without it, they are built first")
    parser.add_argument("--question-test", help="The compiled culprit-clickhouse-provider library tests")
    parser.add_argument("--cli", help="Verify connection, scan and sealed outbox capture with this CLI binary")
    args = parser.parse_args()
    verify(args.image, args.provider_test or test_binary("culprit-provider-roster"),
           args.question_test or test_binary("culprit-clickhouse-provider"), args.cli)
