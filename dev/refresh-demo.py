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


SIDECARS = (
    "insights_sample",
    "share_sample",
    "dashboard_live_sample",
    "plan_view_sample",
    "replication_sample",
    "storage_sample",
    "session_census_sample",
    "instance_resources_sample",
    "change_capture_sample",
    "incident_history_sample",
    "memory_participants_sample",
)


def build_tools():
    """Build the CLI and the fixture writers in one Cargo graph, then run them in dependency order."""
    examples = ("replay_demo_reports", *SIDECARS)
    command = [
        "cargo", "build", "--locked", "--message-format=json-render-diagnostics",
        "-p", "culprit-cli", "-p", "culprit-workspace", "--bin", "culprit",
    ]
    for example in examples:
        command.extend(("--example", example))
    result = subprocess.run(command, cwd=ROOT, check=True, text=True, stdout=subprocess.PIPE)
    programs = {}
    for line in result.stdout.splitlines():
        message = json.loads(line)
        if message["reason"] == "compiler-artifact" and message.get("executable"):
            programs[message["target"]["name"]] = message["executable"]
    missing = {"culprit", *examples} - programs.keys()
    if missing:
        raise RuntimeError(f"Cargo omitted required programs {sorted(missing)}")
    return programs


def write(path, value, *, indent=2, sort_keys=True):
    text = json.dumps(value, indent=indent, sort_keys=sort_keys, ensure_ascii=False) + "\n"
    if not path.exists() or path.read_text() != text:
        path.write_text(text)


def refresh_reports(isolated, replay, source, *, project_only=False):
    paths = sorted(source.glob("*.report.json"))
    output = FIXTURES / "demo" / source.relative_to(FIXTURES)
    output.mkdir(parents=True, exist_ok=True)
    analyses = json.loads(subprocess.check_output([
        isolated, replay, *(["--project-only"] if project_only else []), *paths,
    ], cwd=ROOT))
    views = {}
    for path, analysis in zip(paths, analyses, strict=True):
        if not project_only:
            write(path, analysis["wire"])
            views[analysis["wire"]["snapshot"]["connection"]] = analysis["views"]
        write(output / path.name, analysis["browser"])
    return views


def refresh(isolated, programs):
    replay = programs["replay_demo_reports"]
    views = refresh_reports(isolated, replay, FIXTURES)
    refresh_reports(isolated, replay, FIXTURES / "report-sections", project_only=True)
    checks = subprocess.check_output([isolated, programs["culprit"], "--json", "checks"], cwd=ROOT)
    write(FIXTURES / "checks.sample.json", json.loads(checks))
    # Local demo views use desktop disclosure. Public CLI output masks the planted demo data.
    for filename, key in [("dashboard.sample.json", "dashboard"), ("index-advice.sample.json", "indexes")]:
        write(FIXTURES / filename, {name: data[key] for name, data in views.items()})
    # Historical wait views are projections of these reports, including accumulated native timing and activity.
    # Refresh them together; independent live samples below are retained as captured.
    waits_path = FIXTURES / "waits.sample.json"
    waits = json.loads(waits_path.read_text())
    for connection, data in views.items():
        projected = data["waits"]
        if projected is None:
            waits["reports"].pop(connection, None)
        else:
            waits["reports"][connection] = projected
    # Preserve the captured sidecar's existing order and one-space indentation.
    write(waits_path, waits, indent=1, sort_keys=False)
    for name in SIDECARS:
        subprocess.run([isolated, programs[name]], cwd=ROOT, check=True)


def main():
    programs = build_tools()
    with launcher() as isolated:
        refresh(isolated, programs)


if __name__ == "__main__":
    main()
