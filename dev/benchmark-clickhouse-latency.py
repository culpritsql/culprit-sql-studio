#!/usr/bin/env python3
"""Measure foreground request latency during scheduled ClickHouse catalog reads on a disposable two-CPU node."""

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
import json
import math
from pathlib import Path
import runpy
import secrets
import subprocess
import time
from urllib.parse import urlencode

benchmark = runpy.run_path(str(Path(__file__).with_name("benchmark-clickhouse-source.py")))
QUERIES = (
    "SELECT count(), sum(amount) FROM orders.sales WHERE tenant = {tenant:UInt16}",
    "SELECT max(amount) FROM orders.sales WHERE tenant = {tenant:UInt16} AND seq >= {seq:UInt32}",
    "SELECT argMax(amount, seq) FROM orders.sales WHERE tenant = {tenant:UInt16}",
    "SELECT category, sum(amount) FROM orders.sales WHERE seq >= {seq:UInt32} GROUP BY category",
)


def seed_sales(db, password):
    db.run("""CREATE TABLE orders.sales ENGINE=MergeTree ORDER BY (tenant, seq) AS
        SELECT toUInt16(number % 256) AS tenant, toUInt32(intDiv(number, 256)) AS seq,
               toUInt8(number % 31) AS category, cityHash64(number) % 10000 AS amount
        FROM numbers(2000000)""")
    db.run(f"CREATE USER app_reader IDENTIFIED BY '{password}'")
    db.run("GRANT SELECT ON orders.sales TO app_reader")
    db.run(f"CREATE USER collector_reader IDENTIFIED BY '{password}'")
    for database in ("orders", "bench", "system"):
        db.run(f"GRANT SELECT ON {database}.* TO collector_reader")


def execute(connection, sql, params, user, password):
    path = "/?" + urlencode({"database": "orders", "wait_end_of_query": 1} | params)
    connection.request("POST", path, sql, {"X-ClickHouse-User": user, "X-ClickHouse-Key": password})
    response = connection.getresponse()
    body = response.read()
    if response.status != 200:
        raise RuntimeError(f"{user} HTTP {response.status} {body[:400]!r}")


def await_schedule(due):
    time.sleep(max(0, due - time.monotonic()))


def foreground(port, password, start, args, worker):
    samples = []
    spacing = args.clients / args.qps
    offset = worker / args.qps
    sequence = 0
    with closing(HTTPConnection("127.0.0.1", port, timeout=10)) as connection:
        while offset < args.seconds:
            due = start + offset
            await_schedule(due)
            ordinal = sequence * args.clients + worker
            params = {"param_tenant": (ordinal * 17) % 256, "param_seq": 4000 + ordinal % 3500, "max_threads": 2}
            execute(connection, QUERIES[ordinal % len(QUERIES)], params, "app_reader", password)
            # Measure from intended arrival so a queued request still counts toward application latency.
            samples.append((time.monotonic() - due) * 1000)
            sequence += 1
            offset = worker / args.qps + sequence * spacing
    return samples


def collect(port, password, start, args, readers, client_options):
    params = dict(option.removeprefix("--").split("=", 1) for option in client_options)
    durations = []
    with closing(HTTPConnection("127.0.0.1", port, timeout=15)) as connection:
        for offset in range(0, args.seconds, args.cadence):
            await_schedule(start + offset)
            began = time.monotonic()
            for _, sql in readers:
                execute(connection, sql + " FORMAT JSON", params, "collector_reader", password)
            elapsed = time.monotonic() - began
            if elapsed > args.cadence:
                raise RuntimeError(f"Capture took {elapsed:.2f}s, exceeding cadence {args.cadence}s")
            durations.append(elapsed * 1000)
    return durations


def measure(port, password, args, readers, options):
    start = time.monotonic() + 0.1
    with ThreadPoolExecutor(max_workers=args.clients + 1) as pool:
        clients = [pool.submit(foreground, port, password, start, args, i) for i in range(args.clients)]
        collector = pool.submit(collect, port, password, start, args, readers, options) if readers else None
        requests = [elapsed for client in clients for elapsed in client.result()]
        captures = collector.result() if collector else []
    return requests, captures


def percentiles(samples):
    ordered = sorted(samples)
    return {f"p{p}_ms": round(ordered[math.ceil(len(ordered) * p / 100) - 1], 2) for p in (50, 95, 99)}


def run(args):
    catalogs = {"before": benchmark["catalog"](args.baseline), "after": benchmark["catalog"](None)}
    with benchmark["smoke"]["server"](args.image, True) as db:
        benchmark["populate"](db, args.rows, 1000)
        password = secrets.token_hex(24)
        seed_sales(db, password)
        port = int(subprocess.check_output(["docker", "port", db.container, "8123/tcp"], text=True).rsplit(":", 1)[1])
        options = benchmark["reader_settings"](db, catalogs)
        conditions = ["idle", "before", "after"]
        samples = defaultdict(list)
        durations = defaultdict(list)
        # Warm both catalogs and all four application queries before recording the counterbalanced rounds.
        for name in ("before", "after"):
            measure(port, password, argparse.Namespace(**(vars(args) | {"seconds": 2})), catalogs[name], options[name])
        for iteration in range(args.rounds):
            shift = iteration % len(conditions)
            for name in conditions[shift:] + conditions[:shift]:
                requests, captures = measure(port, password, args, catalogs.get(name, []), options.get(name, []))
                samples[name].extend(requests)
                durations[name].extend(captures)
                print(json.dumps({"round": iteration + 1, "condition": name, "requests": len(requests),
                                  "captures": len(captures), **percentiles(requests)}), flush=True)
        for name in conditions:
            print(json.dumps({"condition": name, "requests": len(samples[name]), "captures": len(durations[name]),
                              "application": percentiles(samples[name]),
                              "collection": percentiles(durations[name]) if durations[name] else None}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, help="Git revision of the previous collector SQL")
    parser.add_argument("--image", default="clickhouse/clickhouse-server:26.8")
    parser.add_argument("--rows", type=int, default=50000)
    parser.add_argument("--clients", type=int, default=4)
    parser.add_argument("--qps", type=int, default=40, help="Total offered application requests per second")
    parser.add_argument("--seconds", type=int, default=30, help="Duration per condition per round")
    parser.add_argument("--cadence", type=int, default=10, help="Seconds between baseline collections")
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args()
    if min(args.rows, args.clients, args.qps, args.seconds, args.cadence, args.rounds) < 1:
        parser.error("All workload sizes, durations and rates must be positive")
    run(args)
