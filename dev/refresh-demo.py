#!/usr/bin/env python3
"""Refresh the browser demo with today's analysis, without connecting to a database.

Run `python3 dev/refresh-demo.py` after changing findings or plan advice. The saved
snapshots stay the inputs; reports and their derived browser sidecars move together.
"""

import json
from pathlib import Path
import subprocess

from test_workspace import launcher


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def cli(isolated, *args):
    return json.loads(subprocess.check_output([isolated, str(ROOT / "target/debug/culprit"), "--json", *map(str, args)], cwd=ROOT))


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def refresh(isolated):
    paths = sorted(FIXTURES.glob("*.report.json"))
    # Replay the demo inputs locally. The CLI's JSON report is a disclosure projection.
    analyses = json.loads(subprocess.check_output([
        isolated, "cargo", "run", "--locked", "-p", "culprit-workspace", "--example", "replay_demo_reports",
        "--", *map(str, paths),
    ], cwd=ROOT))
    reports = list(zip(paths, analyses, strict=True))
    for path, report in reports:
        # Match the desktop projection: replay evidence belongs in saved scan artifacts, not the browser bundle.
        report.pop("evidence", None)
        write(path, report)
    write(FIXTURES / "checks.sample.json", cli(isolated, "checks"))
    for filename, command in [("dashboard.sample.json", "dashboard"), ("index-advice.sample.json", "indexes")]:
        write(FIXTURES / filename, {
            report["snapshot"]["connection"]: cli(isolated, command, path)
            for path, report in reports
        })
    # Historical wait views are projections of these reports, including accumulated native timing and activity.
    # Refresh them together; independent live samples below are retained as captured.
    waits_path = FIXTURES / "waits.sample.json"
    waits = json.loads(waits_path.read_text())
    for path, report in reports:
        connection = report["snapshot"]["connection"]
        projected = cli(isolated, "waits", "--file", path)["waits"]
        if projected is None:
            waits["reports"].pop(connection, None)
        else:
            waits["reports"][connection] = projected
    # Preserve the captured sidecar's existing order and one-space indentation.
    waits_path.write_text(json.dumps(waits, indent=1, ensure_ascii=False) + "\n")
    run(isolated, "cargo", "run", "--locked", "-p", "culprit-workspace", "--example", "insights_sample")
    run(isolated, "cargo", "run", "--locked", "-p", "culprit-workspace", "--example", "share_sample")
    run(isolated, "cargo", "run", "--locked", "-p", "culprit-workspace", "--example", "dashboard_live_sample")
    run(isolated, "cargo", "run", "--locked", "-p", "culprit-workspace", "--example", "plan_view_sample")
    run(isolated, "cargo", "run", "--locked", "-p", "culprit-workspace", "--example", "replication_sample")
    run(isolated, "cargo", "run", "--locked", "-p", "culprit-workspace", "--example", "storage_sample")
    run(isolated, "cargo", "run", "--locked", "-p", "culprit-workspace", "--example", "session_census_sample")
    run(isolated, "cargo", "run", "--locked", "-p", "culprit-workspace", "--example", "instance_resources_sample")
    run(isolated, "cargo", "run", "--locked", "-p", "culprit-workspace", "--example", "change_capture_sample")
    run(isolated, "cargo", "run", "--locked", "-p", "culprit-workspace", "--example", "incident_history_sample")
    run(isolated, "cargo", "run", "--locked", "-p", "culprit-workspace", "--example", "memory_participants_sample")


def main():
    run("cargo", "build", "--locked", "-p", "culprit-cli")
    with launcher() as isolated:
        refresh(isolated)


if __name__ == "__main__":
    main()
