#!/usr/bin/env python3
"""One open ALTER PROCEDURE that 20 sessions wait for must be one incident. Runs the whole collector beside it.

usage: python3 -B dev/open_change_incidents.py [--minutes 4] [--culprit PROGRAM] [--sessions PROGRAM] [--attach CONTAINER]

It starts a disposable SQL Server, holds the change open, runs `culprit collect fleet`, and counts the incidents that the
collector stored. It fails if there is more than one, or if the one doesn't name the session that holds the change.
"""

import argparse
import collections
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

from measure_investigations import BUDGET, IMAGE, Load, Server, built

CALLERS = 20
PASSWORD = "CULPRIT_COST_SA_PASSWORD"
SETUP = [
    "CREATE OR ALTER PROCEDURE dbo.PlaceOrder @order int AS UPDATE dbo.PlacedOrders SET changes += 1 WHERE id = @order;",
    "DROP TABLE IF EXISTS dbo.PlacedOrders; CREATE TABLE dbo.PlacedOrders(id int PRIMARY KEY, changes int NOT NULL); "
    "INSERT dbo.PlacedOrders SELECT value, 0 FROM STRING_SPLIT('" + ",".join(map(str, range(CALLERS))) + "', ',');",
]
CHANGE = ("BEGIN TRAN; EXEC('ALTER PROCEDURE dbo.PlaceOrder @order int AS "
          "UPDATE dbo.PlacedOrders SET changes += 2 WHERE id = @order')")


def collect(program, server, folder, seconds):
    """The collector with one activity schedule, as a cluster runs it. Returns the last revision of each incident."""
    home = folder / "home"
    home.mkdir(mode=0o700)
    connection = home / "connections.toml"
    connection.touch(mode=0o600)
    connection.write_text(
        '[connections.changed]\nengine = "mssql"\nenvironment = "development"\nhost = "127.0.0.1"\n'
        f'port = {server.port}\ndatabase = "measured"\nuser = "sa"\nauth = "password"\npassword_env = "{PASSWORD}"\n'
        '[connections.changed.options]\nencrypt = "false"\ntrustServerCertificate = "true"\n')
    activity = {"id": "activity", "every_seconds": 60, "jitter_seconds": 0, "collection": {"kind": "activity"},
                "budget": {**BUDGET, "max_queries": 25, "statement_timeout_ms": 1000, "total_timeout_ms": 15000}}
    inventory = folder / "inventory.json"
    inventory.write_text(json.dumps({"targets": [{
        "id": "changed", "connection": "changed", "subject": {"kind": "database"}, "shard": "one", "admission_group": "one",
        "schedules": [activity]}]}))
    environment = {**os.environ, "CULPRIT_HOME": str(home), PASSWORD: server.password}
    subprocess.run([program, "collect", "outbox", "init", folder / "outbox"], check=True, stdout=subprocess.DEVNULL, env=environment)
    with open(folder / "events", "w") as events:
        fleet = subprocess.Popen([program, "collect", "fleet", "--inventory", inventory, "--shard", "one", "--state", folder / "state",
                                  "--outbox", folder / "outbox"], stdout=events, env=environment)
        try:
            fleet.wait(timeout=seconds)
            raise RuntimeError(f"the collector ended early with status {fleet.returncode}")
        except subprocess.TimeoutExpired:
            fleet.send_signal(signal.SIGINT)
            fleet.wait(timeout=60)
    last = {}
    for path in (folder / "outbox").glob("captures/*/operations.ndjson"):
        for line in path.read_text().splitlines():
            body = json.loads(line)["record"]["data"].get("body", {})
            if body.get("kind") == "diagnostic-revision":
                episode = body["data"]["episode"]
                if int(episode["revision"]) >= int(last.get(episode["id"], episode)["revision"]):
                    last[episode["id"]] = episode
    return list(last.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--minutes", type=float, default=4)
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--attach", help="a running container, with its password in CULPRIT_COST_SA_PASSWORD")
    parser.add_argument("--culprit", help="the built culprit program")
    parser.add_argument("--sessions", help="the built mssql_workload example")
    chosen = parser.parse_args()
    program = chosen.culprit or built(["build", "--locked", "-p", "culprit-cli"])
    sessions = chosen.sessions or built(["build", "--locked", "-p", "culprit-mssql-provider", "--example", "mssql_workload"])
    with Server(chosen.attach, chosen.image) as server, tempfile.TemporaryDirectory() as folder:
        server.sql("IF DB_ID(N'measured') IS NULL CREATE DATABASE measured;")
        for statement in SETUP:
            server.sql(statement, database="measured")
        with Load(server, sessions, [("release", 1, "once", CHANGE), ("shop", CALLERS, "once", "EXEC dbo.PlaceOrder @n")]):
            changing = server.value("SELECT session_id FROM sys.dm_exec_sessions WHERE program_name = 'release'")
            waiting = server.value("SELECT COUNT(*) FROM sys.dm_exec_requests r JOIN sys.dm_exec_sessions s ON s.session_id = r.session_id "
                                   "WHERE s.program_name = 'shop' AND r.wait_type LIKE 'LCK%'")
            if waiting != str(CALLERS):
                raise RuntimeError(f"{waiting} of {CALLERS} sessions wait for the change, so there is nothing to count")
            incidents = collect(program, server, Path(folder), chosen.minutes * 60)
    kinds = collections.Counter(incident["signal"].get("condition", incident["signal"]["kind"]) for incident in incidents)
    print(f"{len(incidents)} incidents: {dict(kinds)}")
    if len(incidents) != 1:
        return f"one open change with {CALLERS} waiting sessions opened {len(incidents)} incidents"
    if f'"id": "{changing}"' not in json.dumps(incidents[0]):
        return f"the incident doesn't name session {changing}, which holds the change"
    return 0


if __name__ == "__main__":
    sys.exit(main())
