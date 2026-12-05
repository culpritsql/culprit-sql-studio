#!/usr/bin/env python3
"""Migrate tracked format-64 fixture documents, including snapshots embedded in reports."""

import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
FLAGS = (
    "collect_shared_resources",
    "collect_request_memory",
    "collect_memory_failures",
    "collect_native_failures",
    "collect_session_memory",
    "collect_page_wait_targets",
    "collect_task_space",
)
NUMBERS = ("window_minutes", "top_queries", "plans")
RETRIES = ("retries", "conflict_retries", "read_restarts")


def snapshot_object(value):
    return {"format", "id", "server", "taken_at"} <= value.keys()


def scan_request(value):
    if value is None:
        return None, None
    required = set(NUMBERS)
    if not isinstance(value, dict) or not required <= value.keys() or value.keys() - {*FLAGS, *NUMBERS, "workload_population"}:
        raise ValueError("unexpected saved scan options")
    for field in NUMBERS:
        number = value[field]
        if type(number) is not int or not 0 <= number < 2**32:
            raise ValueError(f"{field} is not a u32")
    for field in FLAGS:
        if type(value.get(field, False)) is not bool:
            raise ValueError(f"{field} is not a flag")
    selector = value.get("workload_population")
    if selector is not None and (not isinstance(selector, dict) or not isinstance(selector.get("id"), str)):
        raise ValueError("unrecognized workload selector")
    return {
        **{field: value[field] for field in NUMBERS},
        "population": "default" if selector is None else "explicit",
        **{field: value.get(field, False) for field in FLAGS},
    }, selector


def migrate_retry_counts(snapshot):
    if snapshot["server"].get("engine") != "yugabyte":
        return
    for row in (snapshot.get("workload") or {}).get("queries", []):
        costs = (row.get("costs") or {}).get("docdb")
        if costs is None:
            continue
        for field in RETRIES:
            number = costs.get(field)
            if number is not None:
                if isinstance(number, float) and number.is_integer() and abs(number) < 2**53:
                    number = int(number)
                if type(number) is not int or not 0 <= number < 2**64:
                    raise ValueError(f"{field} is not an exact u64")
                costs[field] = str(number)


def migrate(value):
    if isinstance(value, list):
        return sum(migrate(child) for child in value)
    if not isinstance(value, dict):
        return 0
    snapshots = 0
    if snapshot_object(value) and value["format"] == 64:
        if "scan_request" in value or "native_workload_selector" in value:
            raise ValueError("mixed format-64 and format-65 fields")
        summary, selector = scan_request(value.pop("options", None))
        value["format"] = 65
        value["scan_request"] = summary
        if selector is not None:
            value["native_workload_selector"] = selector
        migrate_retry_counts(value)
        # A declared suspect_pages read, when present, stays at the snapshot root.
        # Its clocks, exact counters and custody data belong to that read's schema.
        snapshots = 1
    return snapshots + sum(migrate(child) for child in value.values())


def main():
    tracked = subprocess.check_output(["git", "ls-files", "-z", "--", "fixtures", "crates", "tests", "app"], cwd=ROOT)
    changed = {}
    total = 0
    for name in tracked.decode().split("\0"):
        path = ROOT / name
        if path.suffix not in {".json", ".jsonl", ".ndjson"} or name.startswith("app/src/gen/"):
            continue
        if name.startswith("crates/") and "tests" not in path.relative_to(ROOT).parts:
            continue
        original = path.read_text()
        if not re.search(r'"format"\s*:\s*64\b', original):
            continue
        if path.suffix == ".json":
            document = json.loads(original)
            count = migrate(document)
            multiline = "\n" in original.strip()
            indent = re.search(r"^([ \t]+)\S", original, re.MULTILINE)
            encoded = json.dumps(document, indent=indent[1] if multiline and indent else None,
                                 separators=None if multiline else (",", ":"), ensure_ascii=False)
        else:
            documents = [json.loads(line) for line in original.splitlines()]
            count = sum(migrate(document) for document in documents)
            encoded = "\n".join(json.dumps(doc, separators=(",", ":"), ensure_ascii=False) for doc in documents)
        if count:
            changed[path] = encoded + ("\n" if original.endswith("\n") else "")
            total += count
    for path, contents in changed.items():
        path.write_text(contents)
    print(f"Migrated {total} snapshots in {len(changed)} files")


if __name__ == "__main__":
    main()
