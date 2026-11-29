#!/usr/bin/env python3
"""Reproduce the automatic node queue incident in a CPU-limited, loopback-only ClickHouse fixture."""
import argparse
import json
import os
import runpy
import subprocess
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener

server = runpy.run_path(str(Path(__file__).with_name("smoke-clickhouse-source.py")))["server"]
CLIENTS = 24
CLOSED_MINUTES = 5
POOL_CONFIGURATION = """
<background_schedule_pool_size>8</background_schedule_pool_size>
<background_message_broker_schedule_pool_size>2</background_message_broker_schedule_pool_size>
<background_distributed_schedule_pool_size>2</background_distributed_schedule_pool_size>
<background_buffer_flush_schedule_pool_size>2</background_buffer_flush_schedule_pool_size>
<max_thread_pool_size>512</max_thread_pool_size><max_thread_pool_free_size>4</max_thread_pool_free_size>
<metric_log><flush_interval_milliseconds>1500</flush_interval_milliseconds></metric_log>
"""
WORK = b"SELECT sum(cityHash64(number)) FROM numbers(80000) SETTINGS max_threads=1, use_concurrency_control=0, max_execution_time=8, max_memory_usage=33554432"


def run_client(endpoint, password, stop):
    client = build_opener(ProxyHandler({}))
    request = Request(endpoint, data=WORK, headers={"X-ClickHouse-User": "fixture_load", "X-ClickHouse-Key": password})
    completed = 0
    while not stop.is_set():
        with client.open(request, timeout=15) as reply:
            int(reply.read(64))
        completed += 1
    return completed


def load_closed_minutes(db, endpoint, password):
    started = int(db.run("SELECT toUnixTimestamp(now())").stdout)
    # The first partial minute never supplies one of the five required native buckets.
    finish = (started // 60 + 1 + CLOSED_MINUTES) * 60 + 3
    stop = threading.Event()
    with ThreadPoolExecutor(max_workers=CLIENTS) as clients:
        futures = [clients.submit(run_client, endpoint, password, stop) for _ in range(CLIENTS)]
        deadline = time.monotonic() + finish - started
        try:
            while time.monotonic() < deadline:
                stop.wait(min(30, deadline - time.monotonic()))
                for future in futures:
                    if future.done():
                        future.result()
                print(f"{max(0, int(deadline - time.monotonic()))} seconds until the five-minute window closes", flush=True)
        finally:
            stop.set()
        print(f"Completed {sum(future.result() for future in futures)} workload reads", flush=True)
    db.run("SYSTEM FLUSH LOGS")


def verify(cli, directory, image):
    with server(image, True, cpus="0.8", settings_xml=POOL_CONFIGURATION) as db:
        mapping = subprocess.check_output(["docker", "port", db.container, "8123/tcp"], text=True).strip()
        host, port = mapping.rsplit(":", 1)
        assert host == "127.0.0.1" and port.isdigit(), mapping
        password = uuid.uuid4().hex
        db.run("CREATE DATABASE orders")
        for user in ("fixture_load", "source_reader"):
            db.run(f"CREATE USER {user} IDENTIFIED BY '{password}'")
        db.run("GRANT SELECT ON system.* TO source_reader")
        db.run("GRANT SELECT ON orders.* TO source_reader")

        def run(*args):
            completed = subprocess.run([cli, *args, "--json"], text=True, capture_output=True, timeout=90,
                                       env=os.environ | {"CULPRIT_HOME": str(directory / "workspace"),
                                                         "CULPRIT_KEYCHAIN": "off", "CULPRIT_SOURCE_PASSWORD": password})
            if completed.returncode:
                raise RuntimeError(completed.stderr or completed.stdout[-1000:])
            return json.loads(completed.stdout)

        run("conn", "add", "source", "--url", f"clickhouse://source_reader@{mapping}/orders?sslmode=disable",
            "--password-env", "CULPRIT_SOURCE_PASSWORD")
        run("collect", "outbox", "init", directory / "outbox")
        [node] = run("collect", "resources", "source", "--kind", "node")
        schedule = {"id": "node-health", "every_seconds": 3600, "jitter_seconds": 0,
                    "collection": {"kind": "snapshot", "dataset": "operational"}}
        target = {"id": "fixture", "connection": "source", "subject": {"kind": "shared", "resource": node["identity"]},
                  "shard": "fixture", "admission_group": "node", "schedules": [schedule]}
        inventory = directory / "fleet.json"
        inventory.write_text(json.dumps({"targets": [target]}))
        load_closed_minutes(db, f"http://{mapping}/", password)
        event = run("collect", "fleet", "--inventory", inventory, "--state", directory / "state", "--shard", "fixture",
                    "--outbox", directory / "outbox", "--max-work", "1")
        assert event["capture"] and event["error_code"] is None, event
    verify_offline(directory / "outbox", event["capture"]["observation_id"])


def verify_offline(outbox, original):
    capture = outbox / "captures" / original
    facts = [json.loads(line)["record"]["data"]["fact"] for line in (capture / "operations.ndjson").read_text().splitlines()]
    [window] = [fact["data"]["observation"] for fact in facts if fact.get("data", {}).get("kind") == "worker-pool-window"]
    print("Sealed node window", json.dumps(window), flush=True)
    minutes = window["minutes"]
    assert len(minutes) == CLOSED_MINUTES and all(int(entry["wait_us"]) >= 60_000_000 for entry in minutes)
    found = []
    for path in (outbox / "captures").glob("*/operations.ndjson"):
        for line in path.read_text().splitlines():
            fact = json.loads(line)["record"]["data"]["fact"]
            if fact["kind"] == "diagnostic-revision":
                episode = fact["data"]["episode"]
                if episode["signal"]["condition"].get("incident") == "global-worker-queue-delay":
                    found.append(fact["data"])
    assert len(found) == 1, f"Expected one recorded global worker queue episode, found {len(found)}"
    revision = found[0]
    scope = revision["episode"]["scope"]
    node = scope["target"]["identity"]["native"]["qualifiers"]["node"]
    assert scope["target"]["scope"] == "shared" and scope["measurement_scope"] == "node" and node == window["node"]
    first = revision["episode"]["first"]
    assert first in revision["inputs"] and first["capture"]["observation_id"] == original
    print("Verified the automatic incident from its original node capture after the server stopped.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--image", default="clickhouse/clickhouse-server@sha256:d426d2f612e1e189c90f9a3f8dcd85a03c6851273833817a296bb327e63aa7a7")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="culprit-clickhouse-worker-") as temporary:
        verify(args.cli.resolve(), Path(temporary), args.image)
