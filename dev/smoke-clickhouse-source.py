#!/usr/bin/env python3
"""Exercise the source's actual SQL against an isolated ClickHouse server. Each run owns its container and its optional loopback port."""
import argparse
import json
import os
from datetime import datetime, timezone, timedelta
import subprocess
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlencode

from restart_on_request import restarts_on_request
from telemetry_fixture import run_test, test_binary
from test_workspace import launcher

# For the protocols of ClickHouse itself, MySQL and PostgreSQL. The server opens them without being told.
POSTGRES_PORT = 9005
OTHER_PORTS = [9000, 9004, POSTGRES_PORT]
SQL = Path(__file__).resolve().parents[1] / "crates/engines/clickhouse/knowledge/src/reads/sql"


class Server:
    def __init__(self, container):
        self.container = container

    def run(self, statement, *options, check=True):
        return subprocess.run(
            ["docker", "exec", self.container, "clickhouse-client", *options, "--query", statement],
            capture_output=True, text=True, timeout=30, check=check,
        )

    def run_http(self, statement, *, check=True, **settings):
        # Coordinate overlapping queries without native client startup time consuming the observed wait.
        url = "http://127.0.0.1:8123/?" + urlencode({"wait_end_of_query": 1} | settings)
        result = subprocess.run(
            ["docker", "exec", self.container, "wget", "-O", "-", "--content-on-error", "--tries=1", "--timeout=25",
             "--post-data", statement, url], capture_output=True, text=True, timeout=30,
        )
        if check and result.returncode:
            raise RuntimeError(f"ClickHouse HTTP request failed: {result.stdout or result.stderr}")
        return result

    def observe(self, source, **params):
        defaults = dict(culprit_id_pattern="^culprit-[0-9a-f]{32}$", endpoint_labels="", since=self.since, until=self.until, row_limit=32, text_bytes=128,
                        profile_events="UserTimeMicroseconds,SelectedParts", least_failures=5, per_thousand=10)
        sql = (SQL / f"{source}.sql").read_text()
        args = [f"--param_{key}={value}" for key, value in (defaults | params).items()]
        reply = self.run(sql + " FORMAT JSONEachRow", "--database=orders", *args, check=False)
        if reply.returncode:
            raise AssertionError(f"{source}: {reply.stderr}")
        return [json.loads(row) for row in reply.stdout.splitlines()]

    def utc_now(self):
        return self.run("SELECT toString(now64(6, 'UTC'))").stdout.strip()

    def pressure_rows(self, since, minima):
        self.run("SYSTEM FLUSH LOGS")
        return self.observe("execution_pressure", since=since, until=self.utc_now(),
                            min_duration_ms=1000, pressure_events=",".join(minima),
                            pressure_minima=",".join(map(str, minima.values())))


@contextmanager
def server(image, http, *, cpus="2", settings_xml=""):
    ports = [f"-p=127.0.0.1::{port}" for port in [8123, *OTHER_PORTS]]
    network = ports if http else ["--network", "none"]
    container = subprocess.check_output(
        ["docker", "create", "-e", "CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1", *network, "--memory", "2g", "--cpus", cpus, image], text=True,
    ).strip()
    try:
        # Older releases grant implicit system-table access unless this server policy is enabled.
        with tempfile.NamedTemporaryFile("w", suffix=".xml") as settings:
            settings.write("<clickhouse><access_control_improvements>"
                           "<select_from_system_db_requires_grant>true</select_from_system_db_requires_grant>"
                           f"</access_control_improvements>{settings_xml}</clickhouse>")
            settings.flush()
            os.chmod(settings.name, 0o644)
            subprocess.run(["docker", "cp", settings.name, container + ":/etc/clickhouse-server/config.d/source-access.xml"], check=True)
        subprocess.run(["docker", "start", container], check=True, stdout=subprocess.DEVNULL)
        db = Server(container)
        for _ in range(60):
            if db.run("SELECT 1", check=False).returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("ClickHouse did not start")
        yield db
    finally:
        subprocess.run(["docker", "rm", "-fv", container], check=True, stdout=subprocess.DEVNULL)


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
        samples = [sample for query in work["queries"] for sample in query["costs"]["clickhouse"]["examples"]]
        assert any(sample.get("endpoint") == "checkout" and "orders.events" in sample["tables"] for sample in samples)
        assert "clickhouse-health" in scan and "TOO_MANY_PARTS" in scan
        run("collect","outbox","init",str(workspace / "outbox"))
        capture = run("collect","once","source","--collection","operational","--outbox",str(workspace / "outbox"))
        assert "clickhouse-system-tables-v3" in capture or "operational" in capture, capture[:300]
        verify_fleet_pair(run, workspace, {"kind": "snapshot", "dataset": "operational"}, "clickhouse.recorded-execution")
        verify_live_followup(db, password, run, workspace)
        verify_node_capture(run, workspace)
        if db.run("SELECT count() FROM system.columns WHERE database='system' AND table='query_log' "
                  "AND name='query_plan' AND type='JSON'").stdout.strip() == "1":
            verify_archived_plan_pair(db, run, workspace, json.loads(capture)["description"]["target"]["identity"])


def verify_archived_plan_pair(db, run, workspace, target):
    db.run("CREATE TABLE orders.plan_pair(n UInt64) ENGINE=MergeTree ORDER BY n")
    db.run("INSERT INTO orders.plan_pair SELECT number FROM numbers(100000)")
    for query_id, ordered, logged in [("plan-before", 1, 1), ("plan-after", 0, 1), ("plan-absent", 0, 0)]:
        db.run("SELECT n, count() FROM orders.plan_pair GROUP BY n LIMIT 4", "--database=orders",
               f"--optimize_aggregation_in_order={ordered}", f"--log_query_plans={logged}", f"--query_id={query_id}")
    db.run("SYSTEM FLUSH LOGS")
    terminals = db.run("SELECT query_id, toUnixTimestamp64Micro(query_start_time_microseconds) AS started_us, "
                       "toUnixTimestamp64Micro(event_time_microseconds) AS ended_us FROM system.query_log "
                       "WHERE query_id IN ('plan-before','plan-after','plan-absent') AND is_initial_query "
                       "AND type='QueryFinish' SETTINGS output_format_json_quote_64bit_integers=0 FORMAT JSONEachRow")
    requests = {}
    for line in terminals.stdout.splitlines():
        row = json.loads(line)
        requests[row["query_id"]] = row | {"node": target["location"]["instance"], "database": target["database"]}

    def followup(recent):
        focus = {"target": target, "table": None, "request": requests[recent], "earlier_request": requests["plan-before"]}
        selection = workspace / "plan-pair.json"
        selection.write_text(json.dumps({"kind": "click-house-investigation", "focus": focus}))
        capture = json.loads(run("collect", "once", "source", "--selection", str(selection), "--outbox", str(workspace / "outbox")))
        original = workspace / "outbox" / "captures" / capture["capture"]["observation_id"] / "operations.ndjson"
        facts = [json.loads(line)["record"]["data"]["fact"]["data"] for line in original.read_text().splitlines()]
        assert any(f["kind"] == "execution" and f["observation"]["focus"] == requests[recent] for f in facts), facts
        return [f["observation"] for f in facts if f["kind"] == "plan-comparison"]

    pair, = followup("plan-after")
    assert pair["earlier"] == requests["plan-before"] and pair["recent"] == requests["plan-after"], pair
    assert pair["earlier_shape"]["fingerprint"] != pair["recent_shape"]["fingerprint"], pair
    assert pair["earlier_shape"]["sorts"] < pair["recent_shape"]["sorts"], pair
    assert not followup("plan-absent")
    print("Sealed two native terminal plans with a changed sort and retained the execution with a missing plan.", flush=True)


def verify_fleet_pair(run, workspace, collection, expected):
    inventory = workspace / "fleet.json"
    schedule = {"id": "baseline", "every_seconds": 3600, "jitter_seconds": 0, "collection": collection}
    target = {"id": "orders", "connection": "source", "subject": {"kind": "database"}, "shard": "one",
              "admission_group": "node", "schedules": [schedule]}
    inventory.write_text(json.dumps({"targets": [target]}))
    output = run("collect", "fleet", "--inventory", str(inventory), "--shard", "one",
                 "--state", str(workspace / expected), "--outbox", str(workspace / "outbox"),
                 "--max-work", "2", timeout=120)
    events = [json.loads(line) for line in output.splitlines()]
    assert [event["schedule"] for event in events] == ["baseline", expected], events
    assert all(event["capture"] and not event["error_code"] for event in events), events
    return workspace / "outbox" / "captures" / events[-1]["capture"]["observation_id"]


@contextmanager
def running_query(db, password, age_seconds):
    query_id = "smoke-running"
    client = subprocess.Popen(
        ["docker", "exec", db.container, "clickhouse-client", "--user=source_reader", f"--password={password}",
         "--database=orders", f"--query_id={query_id}", "--query",
         "SELECT sleepEachRow(0.25) FROM numbers(600) SETTINGS max_block_size=1 FORMAT Null"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )
    try:
        for _ in range(age_seconds + 20):
            if client.poll() is not None:
                raise AssertionError(client.stderr.read())
            if db.run(f"SELECT count() FROM system.processes WHERE query_id='{query_id}' AND elapsed >= {age_seconds}").stdout.strip() == "1":
                break
            time.sleep(1)
        else:
            raise AssertionError("the test query did not reach its observation age")
        yield query_id
    finally:
        db.run(f"KILL QUERY WHERE query_id='{query_id}' SYNC", check=False)
        client.communicate(timeout=15)


def verify_live_followup(db, password, run, workspace):
    selection = workspace / "focus.json"
    with running_query(db, password, 31) as query_id:
        activity = {"kind": "activity", "policy": {"running_after_ms": 1000, "blocked_after_ms": 1000}}
        capture = verify_fleet_pair(run, workspace, activity, "clickhouse.current-request-work")
        rows = [json.loads(line) for line in (capture / "operations.ndjson").read_text().splitlines()]
        assert len(rows) == 1
        point = rows[0]["record"]["data"]["fact"]["data"]
        assert point["actor"]["request"]["id"] == query_id and int(point["native"]["work"]["read_rows"]) > 0
        manifest = json.loads((capture / "manifest.json").read_text())
        selection.write_text(json.dumps(manifest["request"]["selection"]))

    def binding():
        result = json.loads(run("collect", "once", "source", "--selection", str(selection), "--outbox", str(workspace / "outbox")))
        return result["description"]["observation"]["data"]["result"]["binding"]

    assert binding() == "participant-missing"
    with running_query(db, password, 0):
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
    db.run("CREATE TABLE orders.mutation_test(k UInt64, v String) ENGINE=MergeTree ORDER BY k")
    db.run("INSERT INTO orders.mutation_test VALUES (1, 'invalid')")
    db.run("ALTER TABLE orders.mutation_test UPDATE v=toString(toUInt64(v)) WHERE k=1")
    for _ in range(50):
        if db.run("SELECT count() FROM system.mutations WHERE database='orders' AND table='mutation_test' AND latest_fail_time > 0").stdout.strip() == "1":
            return
        time.sleep(0.2)
    raise AssertionError("the test mutation did not record a failed part")


def left_out_on_23(db, what):
    release = db.run("SELECT version()").stdout.strip()
    if not release.startswith("23."):
        return False
    print(f"Left out on {release}: {what}", flush=True)
    return True


def verify_execution_spills(db):
    """Says whether this release counts what a join writes to disk."""
    settings = db.run("SELECT name FROM system.settings WHERE name LIKE 'max_bytes%before_external%'").stdout.splitlines()
    # Without its share of the memory, a sort of an older release goes by the bytes alone.
    sort_share = ",max_bytes_ratio_before_external_sort=0" if "max_bytes_ratio_before_external_sort" in settings else ""
    db.run("CREATE TABLE orders.spill_input ENGINE=MergeTree ORDER BY n AS "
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
    for label, (_, query, tuning) in workloads.items():
        db.run(f"{query} SETTINGS {tuning},max_threads=1 FORMAT Null",
               "--database=orders", f"--query_id=observed-{label}-spill")
    threshold = 64 * 1024 * 1024
    rows = db.pressure_rows(db.since, {event: threshold for event, _, _ in workloads.values()})
    by_execution = {(row["request"]["query_id"], row["event"]): row for row in rows}
    for label, (event, _, _) in workloads.items():
        row = by_execution[(f"observed-{label}-spill", event)]
        request = row["request"]
        assert request["database"] == "orders" and int(request["started_us"]) < int(request["ended_us"]), row
        assert int(row["value"]) >= threshold, row
        print(f"{label} spill: {row['value']} compressed bytes", flush=True)
    return "join" in workloads


def report_pressure_read_cost(db):
    db.run("SYSTEM FLUSH LOGS")
    metrics = db.run(
        "SELECT query_duration_ms, read_rows, read_bytes, result_rows, memory_usage, startsWith(query, '/* culprit */') AS marker, startsWith(query_id, 'culprit-') AS owned_id "
        "FROM system.query_log WHERE type='QueryFinish' AND is_initial_query "
        "AND initial_user='source_reader' "
        "AND positionCaseInsensitive(query, 'minima') > 0 ORDER BY event_time_microseconds FORMAT JSONEachRow"
    )
    samples = [json.loads(line) for line in metrics.stdout.splitlines()]
    assert len(samples) >= 2, db.run(
        "SELECT type, initial_user, query_id, left(query, 170) FROM system.query_log "
        "WHERE positionCaseInsensitive(query, 'minima') > 0 LIMIT 12"
    ).stdout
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
    db.run("SYSTEM FLUSH LOGS")
    rows = db.run("SELECT query_id, exception_code, query FROM system.query_log WHERE type != 'QueryStart' AND is_initial_query "
                  "AND initial_user='source_reader' AND (query LIKE '%KILL QUERY WHERE%' OR query LIKE '%system.numbers%' "
                  "OR query LIKE '%sleep(3)%') AND query NOT LIKE '%system.processes%' FORMAT JSONEachRow")
    ended, asked = {}, set()
    for row in map(json.loads, rows.stdout.splitlines()):
        if "KILL QUERY" in row["query"]:
            assert int(row["exception_code"]) == 0, row
            asked.add(row["query"].rsplit("'", 2)[1])
        else:
            ended[row["query_id"]] = int(row["exception_code"])
    cancelled = {query_id for query_id, code in ended.items() if code == 394}
    assert len(ended) == 2 and len(cancelled) == 1 and sum(ended.values()) == 394, rows.stdout
    assert asked == cancelled, rows.stdout
    print("Leaving a statement stopped it with KILL QUERY, and the one beside it finished", flush=True)


def verify_cpu_slot_contention(db):
    if db.run("EXISTS TABLE system.server_settings").stdout.strip() != "1":
        return
    preemption = db.run("SELECT count() FROM system.server_settings WHERE name='cpu_slot_preemption' "
                        "AND lower(value) IN ('1','true')")
    if preemption.stdout.strip() != "1":
        return
    db.run("CREATE RESOURCE fixture_cpu (MASTER THREAD, WORKER THREAD)")
    db.run("CREATE WORKLOAD all_work")
    db.run("CREATE WORKLOAD default IN all_work")
    db.run("CREATE WORKLOAD one_slot IN all_work SETTINGS max_concurrent_threads=1")
    query = ("SELECT sum(reinterpretAsUInt64(SHA256(toString(n*96+i)))) FROM orders.spill_input "
             "ARRAY JOIN range(96) AS i WHERE n<1200000 "
             "SETTINGS workload='one_slot',use_concurrency_control=1,max_threads=1 FORMAT Null")
    identifiers = {"first-slot-request", "second-slot-request"}
    since = db.utc_now()
    with ThreadPoolExecutor(max_workers=2) as workers:
        clients = [workers.submit(db.run, query, "--database=orders", f"--query_id={key}") for key in identifiers]
        for client in clients:
            client.result()
    rows = db.pressure_rows(since, {"ConcurrencyControlWaitMicroseconds": 1_000_000})
    matched = {row["request"]["query_id"]: int(row["value"]) for row in rows}
    assert matched.keys() == identifiers and min(matched.values()) >= 1_000_000, rows
    print(f"Native CPU-slot wait in microseconds: {matched}", flush=True)


def await_fixture_state(db, future, predicate, name):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if db.run_http(predicate).stdout.strip() == "1":
            return
        if future.done():
            future.result()
            raise AssertionError(f"{name} finished before the expected state")
        time.sleep(0.1)
    raise AssertionError(f"{name} never reached the expected state")


def verify_part_cleanup_observation(db):
    if db.run("SELECT count() FROM system.columns WHERE database='system' AND table='parts' "
              "AND name IN ('removal_state','last_removal_attempt_time')").stdout.strip() != "2":
        return
    table = "orders.retention_probe"
    db.run(f"CREATE TABLE {table} (n UInt64) ENGINE=MergeTree PARTITION BY intDiv(n,1000000) ORDER BY n "
           "SETTINGS index_granularity=1,old_parts_lifetime=0")
    db.run(f"SYSTEM STOP MERGES {table}")
    for offset in (0, 100000):
        db.run(f"INSERT INTO {table} SELECT number+{offset} FROM numbers(100000)")
    db.run(f"INSERT INTO {table} VALUES (1000001)")
    node = db.run("SELECT hostName()").stdout.strip()
    with ThreadPoolExecutor(max_workers=1) as workers:
        read = workers.submit(db.run, f"SELECT n,sleepEachRow(0.00010) FROM {table} WHERE n<1000000 "
                              "SETTINGS max_block_size=256,max_threads=1 FORMAT Null", "--query_id=retention-reader")
        await_fixture_state(db, read, "SELECT count() FROM system.processes "
                            "WHERE query_id='retention-reader' AND elapsed>0.5", "part reader")
        db.run(f"SYSTEM START MERGES {table}")
        db.run(f"OPTIMIZE TABLE {table} PARTITION 0 FINAL")
        # Removing this fixture-only partition also makes the cleaner inspect the old parts held by the reader.
        db.run(f"ALTER TABLE {table} DROP PARTITION 1")
        retained = db.observe("part_retention", table="retention_probe", node=node, row_limit=17)
        held = [part for part in retained if part["removal_state"] == "Part ownership is not unique"]
        assert len(held) == 2 and all(part["table"] == "retention_probe" and int(part["bytes_on_disk"]) > 0
                                      and 0 < int(part["attempted_s"]) <= int(part["observed_us"]) // 1000000
                                      for part in held), retained
        read.result()
    print("Native cleanup recorded shared ownership for two inactive parts", flush=True)


def verify_packed_part_spill(db):
    available = db.run("SELECT count() FROM system.merge_tree_settings WHERE name='max_bytes_to_buffer_for_packed_part'")
    if available.stdout.strip() == "0":
        return
    db.run("CREATE TABLE orders.packed_output(n UInt64, k FixedString(32)) ENGINE=MergeTree ORDER BY n "
           "SETTINGS min_bytes_for_full_part_storage=1099511627776, min_rows_for_full_part_storage=1000000000, "
           "min_level_for_full_part_storage=100, max_bytes_to_buffer_for_packed_part=131072")
    since = db.utc_now()
    # Both input and output belong to orders. A numbers() table function would change the logged database roster.
    db.run("INSERT INTO orders.packed_output SELECT n,k FROM orders.spill_input "
           "WHERE (SELECT sleep(1.2) FROM orders.spill_input LIMIT 1)=0 SETTINGS max_threads=1",
           "--database=orders", "--query_id=packed-part-insert")
    event = "ExternalPackedPartWriterCompressedBytes"
    rows = db.pressure_rows(since, {event: 64 << 20})
    spill = next(row for row in rows if row["request"]["query_id"] == "packed-part-insert")
    assert spill["event"] == event and spill["request"]["database"] == "orders" and int(spill["value"]) >= 64 << 20
    print(f"Native packed-part temporary writes in bytes: {spill['value']}", flush=True)


def verify_memory_overcommit_wait(db):
    if left_out_on_23(db, "the wait for memory, because the second query needs more memory there than this test gives it"):
        return
    db.run("CREATE USER overcommit_reader")
    db.run("GRANT SELECT ON orders.spill_input TO overcommit_reader")
    # Both arrays fit individually. Holding the first array leaves too little headroom to build the second.
    options = dict(database="orders", user="overcommit_reader", max_threads=1)
    holder_query = ("SELECT sipHash64(values), sleepEachRow(2.9) "
                    "FROM (SELECT groupArray(n) AS values FROM orders.spill_input) FORMAT Null")
    since = db.utc_now()
    with ThreadPoolExecutor(max_workers=1) as worker:
        holder = worker.submit(db.run_http, holder_query, **options, query_id="overcommit-holder",
                               memory_overcommit_ratio_denominator=1, check=False)
        await_fixture_state(db, holder, "SELECT count() FROM system.processes WHERE query_id='overcommit-holder' "
                            "AND read_rows>=3500000 AND memory_usage>=28000000 AND elapsed>=0.25", "the memory holder")
        waiter = db.run_http("SELECT count(), sipHash64(groupArray(n)) FROM orders.spill_input WHERE n < 1400000",
                             **options, query_id="overcommit-waiter", memory_overcommit_ratio_denominator=0,
                             max_memory_usage_for_user=62000000, memory_usage_overcommit_max_wait_microseconds=6000000)
        assert waiter.stdout.split()[0] == "1400000"
        released = holder.result()
        if released.returncode and "MEMORY_LIMIT_EXCEEDED" not in released.stdout:
            raise AssertionError(released.stdout or released.stderr)
    rows = db.pressure_rows(since, {"MemoryOvercommitWaitTimeMicroseconds": 1_000_000})
    wait = next(row for row in rows if row["request"]["query_id"] == "overcommit-waiter")
    assert wait["request"]["database"] == "orders" and int(wait["value"]) >= 1_000_000, wait
    print(f"Native overcommit wait in microseconds: {wait['value']}", flush=True)


def verify_read_behind_a_table_lock(db, question_test, env, password):
    """A read of Culprit's own never lets a change of a locked table in too early, whether it gives up or not."""
    db.run("CREATE TABLE orders.held_probe (n UInt64) ENGINE=Memory")
    db.run("INSERT INTO orders.held_probe SELECT number FROM numbers(12800000)")
    query = ("SELECT sum(reinterpretAsUInt64(SHA256(toString(n*96+i)))) FROM orders.held_probe "
             "ARRAY JOIN range(96) AS i SETTINGS max_threads=1 FORMAT Null")
    waiting = "SELECT value > 0 FROM system.metrics WHERE metric='RWLockWaitingWriters'"
    with ThreadPoolExecutor(max_workers=2) as workers:
        holder = workers.submit(db.run_http, query, database="orders", query_id="held-by", check=False)
        try:
            await_fixture_state(db, holder, "SELECT count() FROM system.processes WHERE query_id='held-by' AND elapsed>=0.3",
                                "the initial reader")
            writer = workers.submit(db.run_http, "TRUNCATE TABLE orders.held_probe SYNC", database="orders")
            await_fixture_state(db, writer, waiting, "the queued writer")
            verify_lost_read_question(question_test, env, password,
                                      "native_tests::list_of_columns_never_lets_a_change_in_while_a_table_is_locked")
            assert db.run_http(waiting).stdout.strip() == "1", "the read let the change in while another read still held the table"
        finally:
            db.run_http("KILL QUERY WHERE query_id='held-by'")
        writer.result()


def verify_logins_with_a_fixed_lock_limit(db, question_test, env, password):
    for number, constraint in enumerate(["lock_acquire_timeout=120 CONST", "lock_acquire_timeout=1 MAX 1"]):
        user = f"constrained_reader_{number}"
        db.run(f"CREATE USER {user} IDENTIFIED BY '{password}' SETTINGS {constraint}")
        db.run(f"GRANT SELECT ON system.* TO {user}")
        refused = db.run_http("SELECT 1", check=False, user=user, password=password, lock_acquire_timeout=15).stdout
        assert "Code: 452" in refused, f"the profile lets a statement change the limit: {refused}"
        run_test(question_test, "native_tests::login_whose_profile_fixes_the_lock_limit_still_reads",
                 env | {"CULPRIT_SMOKE_LIMITED_USER": user, "CULPRIT_SMOKE_LIMITED_PASSWORD": password})


def verify_answers_that_never_block(db, question_test, env, password):
    db.run(f"CREATE USER one_row_reader IDENTIFIED BY '{password}' SETTINGS max_result_rows=1")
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
        db.run(f"CREATE DATABASE {database}")
        db.run(f"GRANT SELECT ON {database}.* TO source_reader")
        for number, (kinds, runs, failures, seconds_ago) in enumerate(groups):
            failed, total = f"intDiv(number, {kinds}) < {failures}", kinds * runs
            db.run("INSERT INTO system.query_log (type, event_time_microseconds, event_time, event_date, query_start_time_microseconds, "
                   "query_start_time, query_id, initial_query_id, is_initial_query, normalized_query_hash, databases, query, exception_code) "
                   f"SELECT if({failed}, 'ExceptionWhileProcessing', 'QueryFinish'), "
                   f"now64(6) - toIntervalMicrosecond(toUInt64({1 + seconds_ago} * 1000000 + number * 600000000 / {total})) AS at, "
                   f"toDateTime(at), toDate(at), at, toDateTime(at), concat('{database}-{number}-', toString(number)) AS id, id, 1, "
                   f"{1 + number * 1000} + number % {kinds}, ['{database}'], 'INSERT INTO events VALUES', if({failed}, 241, 0) "
                   f"FROM numbers({total})")
    verify_lost_read_question(question_test, env, password, "native_tests::failures_open_an_incident_however_many_there_are")


def verify_table_lock_contention(db):
    db.run("CREATE TABLE orders.lock_probe (n UInt64) ENGINE=Memory")
    db.run("INSERT INTO orders.lock_probe SELECT number FROM numbers(1600000)")
    since = db.utc_now()
    query = ("SELECT sum(reinterpretAsUInt64(SHA256(toString(n*96+i)))) FROM orders.lock_probe "
             "ARRAY JOIN range(96) AS i SETTINGS max_threads=1 FORMAT Null")
    with ThreadPoolExecutor(max_workers=2) as workers:
        holder = workers.submit(db.run_http, query, database="orders", query_id="lock-holder")
        await_fixture_state(db, holder,
                            "SELECT count() FROM system.processes WHERE query_id='lock-holder' AND elapsed>=0.3",
                            "the initial reader")
        writer = workers.submit(db.run_http, "TRUNCATE TABLE orders.lock_probe SYNC",
                                database="orders", query_id="waiting-writer")
        await_fixture_state(db, writer,
                            "SELECT value > 0 FROM system.metrics WHERE metric='RWLockWaitingWriters'",
                            "the queued writer")
        # A fresh reader queues behind the writer. The empty table proves this read ran after the truncate.
        reader = db.run_http("SELECT sum(n) FROM orders.lock_probe", database="orders", query_id="waiting-reader")
        assert reader.stdout.strip() == "0"
        writer.result()
        holder.result()
    expected = {"waiting-writer": "RWLockWritersWaitMilliseconds", "waiting-reader": "RWLockReadersWaitMilliseconds"}
    rows = db.pressure_rows(since, dict.fromkeys(expected.values(), 1000))
    observed = {row["request"]["query_id"]: int(row["value"]) for row in rows
                if row["request"]["database"] == "orders" and expected.get(row["request"]["query_id"]) == row["event"]}
    assert observed.keys() == expected.keys() and min(observed.values()) >= 1000, observed
    print(f"Native table lock waits in milliseconds: {observed}", flush=True)


def verify_distributed_regression(db):
    db.run("CREATE TABLE orders.distributed_events AS orders.events ENGINE=Distributed('default', 'orders', 'events')")
    def batch(delay):
        for _ in range(5):
            db.run(f"SELECT sleep({delay}), max(n) FROM orders.distributed_events", "--database=orders", "--prefer_localhost_replica=0")
    batch(0.01)
    # The boundary between the two windows is now.
    compared_since, since, upper = (db.run(f"SELECT toString(now64(6, 'UTC') + INTERVAL {minutes} MINUTE)").stdout.strip()
                                    for minutes in (-15, 0, 15))
    batch(1.2)
    db.run("SYSTEM FLUSH LOGS")
    rows = db.observe("distributed_regressions", compared_since=compared_since, since=since, until=upper, min_runs=5, factor=2, delta_ms=1000)
    assert any(int(row["earlier_runs"]) == 5 and int(row["recent_runs"]) == 5 and row["earlier_example"][0] != row["example"][0]
               and int(row["earlier_example"][2]) < int(row["boundary_us"]) <= int(row["example"][2]) for row in rows), rows


def record_investigation_inputs(db):
    db.run("CREATE TABLE orders.view_input(v String) ENGINE=MergeTree ORDER BY tuple()")
    db.run("CREATE MATERIALIZED VIEW orders.mv ENGINE=MergeTree ORDER BY n AS SELECT toUInt64(v) AS n FROM orders.view_input")
    failed = db.run("INSERT INTO orders.view_input VALUES ('invalid')", "--query_id=view-failure", "--async_insert=0", "--log_query_views=1", check=False)
    assert failed.returncode
    db.run("CREATE MATERIALIZED VIEW orders.slow_mv ENGINE=MergeTree ORDER BY tuple() AS SELECT v, sleepEachRow(1.1) AS delay FROM orders.view_input")
    db.run("INSERT INTO orders.view_input VALUES ('42')", "--query_id=view-slow", "--async_insert=0", "--log_query_views=1")
    db.run("SELECT max(n) FROM remote('127.0.0.1', 'orders', 'events')", "--database=orders", "--prefer_localhost_replica=0", "--query_id=distributed-read")
    metrics = db.run("SELECT count() FROM system.settings WHERE name='query_metric_log_interval'").stdout.strip() == "1"
    if metrics:
        db.run("SELECT sleep(0.8), sum(n) FROM orders.events", "--query_id=sample-memory", "--query_metric_log_interval=100")
    return metrics


def verify(image, provider_test, question_test, cli):
    with server(image, bool(provider_test or cli)) as db:
        db.run("CREATE DATABASE orders")
        db.run("CREATE TABLE orders.events(n UInt64) ENGINE=MergeTree ORDER BY n SETTINGS parts_to_delay_insert=2, parts_to_throw_insert=3")
        db.run("SYSTEM STOP MERGES orders.events")
        db.since = db.run("SELECT toString(now64(6, 'UTC'))").stdout.strip()
        for value in range(3):
            db.run(f"INSERT INTO orders.events VALUES ({value})", f"--query_id=insert-{value}")
        refused = db.run("INSERT INTO orders.events VALUES (7)", "--query_id=refused", check=False)
        assert "TOO_MANY_PARTS" in refused.stderr, refused.stderr
        recorded_plans = db.run("SELECT count() FROM system.columns WHERE database='system' "
                                "AND table='query_log' AND name='query_plan' AND type='JSON'").stdout.strip() == "1"
        record_plan = ["--log_query_plans=1"] if recorded_plans else []
        for value in (1, 2):
            db.run(f"SELECT sum(n) FROM orders.events WHERE n > {value}", "--log_comment=checkout", *record_plan)
        db.run("SELECT countIf(toString(n) = 'fixture-private-value') FROM orders.events")
        db.run("/* culprit */ SELECT avg(n) FROM orders.events", "--query_id=probe-self")
        # Some servers drop the leading comment when expanding typed parameters. The reserved
        # native ID must still exclude our read, while a similarly prefixed application ID survives.
        probe = "SELECT max(n * n) AS marker_regression FROM orders.events WHERE n > {cutoff:UInt64}"
        db.run("/* culprit */ " + probe, "--param_cutoff=1", "--query_id=culprit-" + "a" * 32)
        db.run(probe, "--param_cutoff=1", "--query_id=culprit-customer-job")
        db.run("CREATE TABLE orders.async_events(n UInt64) ENGINE=MergeTree ORDER BY n")
        db.run("INSERT INTO orders.async_events SETTINGS async_insert=1,wait_for_async_insert=1 VALUES (2)")
        record_faults(db)
        metrics = record_investigation_inputs(db)
        db.run("SYSTEM FLUSH LOGS")
        db.until = db.run("SELECT toString(now64(6, 'UTC'))").stdout.strip()
        assert db.observe("identity")[0]["database"] == "orders"
        views = db.observe("view_events", slow_ms=1000)
        assert any(row["view_name"] == "orders.mv" and row["initial_query_id"] == "view-failure" and int(row["exception_code"]) > 0 for row in views), views
        assert any(row["view_name"] == "orders.slow_mv" and row["initial_query_id"] == "view-slow" and int(row["view_duration_ms"]) >= 1000 and row["outcome"] == "QueryFinish" for row in views), views
        workers = db.observe("worker_executions")
        initial = db.run("SELECT toUnixTimestamp64Micro(query_start_time_microseconds) FROM system.query_log WHERE is_initial_query AND type='QueryFinish' AND query_id='distributed-read'").stdout.strip()
        assert any(row["initial_query_id"] == "distributed-read" and int(row["initial_started_us"]) == int(initial) for row in workers), workers
        if metrics:
            node = db.run("SELECT hostName()").stdout.strip()
            samples = db.observe("query_samples", node=node, query_id="sample-memory")
            assert samples and all(int(row["peak_memory_usage"]) >= int(row["memory_usage"]) for row in samples), samples
            assert not db.observe("query_samples", node=node, query_id="unknown-request")
        parts = db.observe("active_parts")
        assert any(row["table"] == "events" and int(row["active_parts"]) == 3 for row in parts)
        queries = db.observe("workload")
        assert sum(int(q["executions"]) for q in queries if "marker_regression" in q["sample_sql"]) == 1, queries
        assert any(int(q["executions"]) == 2 and "SELECT sum(n)" in q["sample_sql"] for q in queries)
        assert all("/* culprit */" not in q["sample_sql"] for q in queries)
        family = next(row for row in queries if "SELECT sum(n)" in row["sample_sql"])
        assert int(family["latency_samples"]) == 2 and family["p95_ms"] is not None
        assert family["examples"] and all(sample[-1] is None for sample in family["examples"])
        labeled = next(row for row in db.observe("workload", endpoint_labels="checkout") if "SELECT sum(n)" in row["sample_sql"])
        assert all(sample[-1] == "checkout" for sample in labeled["examples"])
        for name in ["node_minutes", "activity_minutes", "part_minutes", "part_limits", "disk_space"]:
            db.observe(name)
        failed = db.observe("failures")
        rejection = next(row for row in failed if row["query_id"] == "refused")
        assert rejection["exception_name"] == "TOO_MANY_PARTS"
        assert any(row["exception_name"] == "TOO_MANY_ROWS" for row in failed), db.run("SELECT type, exception_code, databases, tables FROM system.query_log WHERE query_id='bounded-group'").stdout
        assert any(row["latest_failed_part"] for row in db.observe("mutations"))
        assert any(row["status"] in ("ParsingError","FlushError") for row in db.observe("async_inserts"))
        for source in ["merges", "replicas", "replication_queue", "distribution_queue", "live"]:
            db.observe(source)
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        stamp = lambda value: (epoch + timedelta(microseconds=int(value))).strftime("%Y-%m-%d %H:%M:%S.%f")
        focus = dict(node=rejection["node"], query_id="refused", started=stamp(rejection["started_us"]), ended=stamp(rejection["ended_us"]))
        assert len(db.observe("execution", **focus)) == 1
        assert not db.observe("execution", **(focus | {"query_id": "not-the-request"}))
        actual = db.observe("part_history", table="events", node=rejection["node"])
        assert sum(row["event"] == "NewPart" for row in actual) == 3
        counts_join_spills = verify_execution_spills(db)
        if provider_test or cli:
            password = uuid.uuid4().hex
            db.run(f"CREATE USER source_reader IDENTIFIED BY '{password}'")
            db.run("GRANT SELECT ON system.* TO source_reader")
            db.run("GRANT SELECT ON orders.* TO source_reader")
            db.run(f"CREATE USER catalog_reader IDENTIFIED BY '{password}'")
            db.run("GRANT SELECT ON orders.* TO catalog_reader")
            for system_table in ["databases", "tables", "columns"]:
                db.run(f"GRANT SELECT ON system.{system_table} TO catalog_reader")
            port = published_port(db.container)
            env = os.environ | {"CULPRIT_TEST_CLICKHOUSE_PORT": port, "CULPRIT_TEST_CLICKHOUSE_PASSWORD": password,
                                "CULPRIT_TEST_CLICKHOUSE_LOGGED_PLANS": str(int(recorded_plans)),
                                "CULPRIT_TEST_CLICKHOUSE_JOIN_SPILLS": str(int(counts_join_spills))}
            if cli:
                verify_cli(cli,port,password,db)
            if provider_test:
                subprocess.run([provider_test, "--ignored", "--exact", "tests::disposable_http_source", "--nocapture"], env=env, check=True)
                db.run(f"CREATE USER other_reader IDENTIFIED BY '{password}'")
                # It's asked whether its own read has ended.
                db.run("GRANT SELECT ON system.* TO other_reader")
                verify_lost_read_question(question_test, env, password,
                                          "native_tests::question_about_a_cut_read_is_answered_for_a_login_without_extra_rights",
                                          "native_tests::question_about_the_read_of_another_login_stays_open")
                verify_stopped_statement(db)
                # It stops two more statements, so it comes after the check that counts them.
                verify_lost_read_question(question_test, env, password,
                                          "native_tests::a_statement_ends_with_its_caller_and_whoever_stays_is_told")
                report_pressure_read_cost(db)
        verify_distributed_regression(db)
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
        print(f"{image}: native workload, bounded follow-up, execution spills, materialized view failure, worker chain and distributed regression passed", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="clickhouse/clickhouse-server:26.8")
    parser.add_argument("--provider-test", help="The compiled culprit-clickhouse-host library tests. Without it, they are built first")
    parser.add_argument("--question-test", help="The compiled culprit-clickhouse-provider library tests")
    parser.add_argument("--cli", help="Verify connection, scan and sealed outbox capture with this CLI binary")
    args = parser.parse_args()
    verify(args.image, args.provider_test or test_binary("culprit-clickhouse-host"),
           args.question_test or test_binary("culprit-clickhouse-provider"), args.cli)
