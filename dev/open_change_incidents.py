#!/usr/bin/env python3
"""One open ALTER PROCEDURE that other sessions wait for is one incident, and its first answer names the change.

usage: python3 -B dev/open_change_incidents.py [--waiting 3,8,20] [--minutes 2.2] [--culprit PROGRAM] [--sessions PROGRAM]
                                               [--attach CONTAINER] [--keep FOLDER]

It starts a disposable SQL Server. For each number of waiting sessions it holds the change open, runs `culprit collect
fleet` beside it, and judges what the collector stored. It says what is wrong with each run, and fails if anything is.
The collector polls once a minute, so a run has to last longer than that to see a second poll of the same change.
"""

import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

from measure_investigations import BUDGET, IMAGE, Load, Server, built

SECONDS_TO_THE_ANSWER = 10
PASSWORD = "CULPRIT_COST_SA_PASSWORD"
SETUP = [
    "CREATE OR ALTER PROCEDURE dbo.PlaceOrder @order int AS UPDATE dbo.PlacedOrders SET changes += 1 WHERE id = @order;",
    "DROP TABLE IF EXISTS dbo.PlacedOrders; CREATE TABLE dbo.PlacedOrders(id int PRIMARY KEY, changes int NOT NULL); "
    "INSERT dbo.PlacedOrders SELECT TOP (64) ROW_NUMBER() OVER (ORDER BY object_id) - 1, 0 FROM sys.all_objects;",
]
STATEMENT = "ALTER PROCEDURE dbo.PlaceOrder"
VALUE = "4711"
# The change is a batch of its own, as a deployment tool sends it.
CHANGE = f"BEGIN TRAN\nGO\n{STATEMENT} @order int AS UPDATE dbo.PlacedOrders SET changes += {VALUE} WHERE id = @order"


def collect(program, server, folder, seconds):
    """The collector with one activity schedule, as a cluster runs it. It leaves its events and its outbox in the folder."""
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


def versions(folder):
    """What the collector wrote about each incident, the oldest version first."""
    incidents = {}
    for path in folder.glob("outbox/captures/*/operations.ndjson"):
        for line in path.read_text().splitlines():
            body = json.loads(line)["record"]["data"].get("body", {})
            if body.get("kind") == "diagnostic-revision":
                incidents.setdefault(body["data"]["episode"]["id"], []).append(body["data"])
    return [sorted(written, key=lambda version: int(version["episode"]["revision"])) for written in incidents.values()]


def unanswered(folder, incident, changing, waiting):
    """Why the first answer about the change isn't good enough, or nothing."""
    answered = next((version for version in incident if version["episode"]["analysis"] == "analyzed"), None)
    if answered is None:
        issues = [version["episode"]["issue"] for version in incident if version["episode"].get("issue")]
        reasons = sorted({issue.get("stopped") or issue["kind"] for issue in issues})
        return f"the incident has no answer after {len(incident)} versions, only {', '.join(reasons) or 'an open question'}"
    took = datetime.fromisoformat(answered["analyzed_at"]) - datetime.fromisoformat(answered["episode"]["first_seen_at"])
    capture = answered["episode"]["report"]["observation"]["capture"]["observation_id"]
    manifest = json.loads((folder / "outbox/captures" / capture / "manifest.json").read_text())
    result = manifest["description"]["observation"]["data"]["header"]["data"]["result"]
    chain = result.get("chain", {})
    answers, left_out = chain.get("answers", []), chain.get("left_out", 0)
    head = next((answer for answer in answers if answer["key"]["session"]["id"] == changing), None)
    if head is None:
        return f"the first answer doesn't say anything about session {changing}, which holds the change"
    shown = [head["statement"].get("text", ""), (head.get("code") or {}).get("content", {}).get("text", {}).get("text", "")]
    if not any(STATEMENT in text for text in shown):
        return f"the first answer shows {max(shown, key=len) or 'nothing'!r} and not {STATEMENT!r}"
    if any(VALUE in text for text in shown):
        return "the first answer shows a value of the statement"
    if not ((head.get("held") or {}).get("mode") or {}).get("changes_object"):
        return "the first answer doesn't say that the session changes an object"
    if (head.get("lock") or {}).get("kind") != "last-request-changes-object":
        return f"the first answer says {head.get('lock')} about the batch that changes the procedure"
    if not any((answer.get("waited_for") or {}).get("name") == "dbo.PlaceOrder" for answer in answers):
        return "the first answer doesn't name the procedure"
    if len(answers) + left_out != 1 + len(waiting):
        return f"the first answer names {len(answers)} sessions and counts {left_out} more, but {1 + len(waiting)} take part"
    if took.total_seconds() > SECONDS_TO_THE_ANSWER:
        return f"the first answer came after {took.total_seconds():.1f} s, and {SECONDS_TO_THE_ANSWER} s are allowed"
    return None


def judge(folder, changing, waiting):
    """What is wrong with one run. `waiting` are the sessions that the change holds up."""
    involved = {changing, *waiting}
    incidents = versions(folder)
    about = [incident for incident in incidents if incident[0]["episode"]["signal"]["key"]["session"]["id"] in involved]
    print(f"{len(waiting)} waiting sessions: {len(about)} incidents about the change, {len(incidents) - len(about)} about others")
    wrong = []
    if len(about) != 1:
        wrong.append(f"one change opened {len(about)} incidents")
    wrong += filter(None, (unanswered(folder, incident, changing, waiting) for incident in about))
    for event in map(json.loads, (folder / "events").read_text().splitlines()):
        if event["status"]["state"] != "complete":
            wrong.append(f"{event['schedule']} ended with {event['status'].get('reason')}")
    return wrong


def held_open(program, sessions, server, folder, waiting, seconds):
    with Load(server, sessions, [("release", 1, "once", CHANGE), ("shop", waiting, "once", "EXEC dbo.PlaceOrder @n")]):
        changing = server.value("SELECT session_id FROM sys.dm_exec_sessions WHERE program_name = 'release'")
        held = server.value("SELECT r.session_id FROM sys.dm_exec_requests r JOIN sys.dm_exec_sessions s ON s.session_id = r.session_id "
                            "WHERE s.program_name = 'shop' AND r.wait_type LIKE 'LCK%'").split()
        if len(held) != waiting:
            raise RuntimeError(f"{len(held)} of {waiting} sessions wait for the change, so there is nothing to judge")
        collect(program, server, folder, seconds)
    return judge(folder, changing, held)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--waiting", default="3,8,20", help="how many sessions wait, one run for each number")
    parser.add_argument("--minutes", type=float, default=2.2)
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--attach", help="a running container, with its password in CULPRIT_COST_SA_PASSWORD")
    parser.add_argument("--culprit", help="the built culprit program")
    parser.add_argument("--sessions", help="the built mssql_workload example")
    parser.add_argument("--keep", type=Path, help="keep what the collector stored in this folder")
    chosen = parser.parse_args()
    program = chosen.culprit or built(["build", "--locked", "-p", "culprit-cli"])
    sessions = chosen.sessions or built(["build", "--locked", "-p", "culprit-mssql-provider", "--example", "mssql_workload"])
    with Server(chosen.attach, chosen.image) as server, tempfile.TemporaryDirectory() as folder:
        server.sql("IF DB_ID(N'measured') IS NULL CREATE DATABASE measured;")
        for statement in SETUP:
            server.sql(statement, database="measured")
        failed = False
        for waiting in map(int, chosen.waiting.split(",")):
            run = (chosen.keep or Path(folder)) / str(waiting)
            run.mkdir(parents=True, mode=0o700)
            wrong = held_open(program, sessions, server, run, waiting, chosen.minutes * 60)
            print("".join(f"  wrong: {problem}\n" for problem in wrong) or "  the first answer names the change\n", end="", flush=True)
            failed |= bool(wrong)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
