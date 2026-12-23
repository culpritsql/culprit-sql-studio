#!/usr/bin/env python3
"""Counts that may only fall, kept in dev/budgets.toml.

Fails when a count is over its limit, when the limit has room left (so an improvement is kept), and when a limit is
higher than the lowest one ever committed or is gone. The last two need the full Git history.

    python3 -B dev/budgets.py
"""
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUDGET = "dev/budgets.toml"
GUARD = re.compile(r"dev/(check-boundaries|boundary_\w+)\.py")
NAME_LOOKUP = re.compile(r'\.(?:optional_)?saved_route\((?!")')
TIMESTAMP = re.compile(r"parse_from_rfc3339|Rfc3339|parse_rfc3339")
# A format string, a date built from numbers that were read, or a hand-written calendar (days in 400 years, days to 1970).
CLOCK = re.compile(r"\bparse_from_str\(|\bfrom_ymd(?:_opt)?\((?!\s*-?\d)|\b146_?097\b|\b719_?(?:468|162|163)\b")


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, encoding="utf-8").stdout


def tracked(root, *paths):
    """Files Git knows or would add, so a new file counts before it is committed."""
    listed = git(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", *paths)
    return sorted({name for name in listed.split("\0") if name and (root / name).is_file()})


def guard_lines(root):
    return sum((root / name).read_text(encoding="utf-8").count("\n")
               for name in tracked(root, "dev") if GUARD.fullmatch(name))


def production(root, *paths):
    """The text of each Rust file that isn't a test file."""
    return [(root / name).read_text(encoding="utf-8") for name in tracked(root, *paths)
            if name.endswith(".rs") and "/tests/" not in name and not name.endswith("tests.rs")]


def timestamp_files(root):
    return sum(bool(TIMESTAMP.search(text)) for text in production(root, "crates", "app/src-tauri"))


def clock_files(root):
    return sum(bool(CLOCK.search(text)) for text in production(root, "crates", "app/src-tauri"))


def name_lookups(root):
    return sum(len(NAME_LOOKUP.findall(text)) for text in production(root, "crates/culprit-workspace"))


COUNTS = {"clock-files": clock_files, "guard-lines": guard_lines, "name-lookups": name_lookups,
          "timestamp-files": timestamp_files}


def tightest(root):
    """The lowest limit ever committed for each count."""
    if git(root, "rev-parse", "--is-shallow-repository").strip() == "true":
        sys.exit("The budget check needs the full history: fetch with `git fetch --unshallow`.")
    lowest = {}
    # --full-history keeps versions that a merge dropped.
    for commit in git(root, "log", "--full-history", "--diff-filter=AM", "--format=%H", "--", BUDGET).split():
        try:
            limits = tomllib.loads(git(root, "show", f"{commit}:{BUDGET}")).get("limits", {})
        except tomllib.TOMLDecodeError:
            continue  # That commit failed its own check, and no later one can repair it.
        for name, limit in limits.items():
            lowest[name] = min(limit, lowest.get(name, limit))
    return lowest


def problems(budget, counts, lowest):
    limits, loosened = budget["limits"], budget.get("loosened", {})
    for name in sorted(limits.keys() | counts.keys() | lowest.keys()):
        allowed = loosened.get(name, {})
        if allowed and not allowed.get("reason", "").strip():
            yield f"{name}: [loosened] needs a reason."
        if name not in limits:
            if name in counts:
                yield f"{name}: add its limit, {counts[name]}."
            elif not allowed or "to" in allowed:
                yield f"{name}: this limit was removed. Put it back, or give the reason under [loosened]."
            continue
        limit = limits[name]
        if name not in counts:
            yield f"{name}: nothing in dev/budgets.py measures this limit."
            continue
        ceiling = max(lowest.get(name, limit), allowed.get("to", 0))
        if limit > ceiling:
            yield f"{name}: the limit is {limit}, but it was {ceiling} before. Limits only go down."
        elif counts[name] > limit:
            yield f"{name}: {counts[name]} now, and the limit is {limit}."
        elif counts[name] < limit:
            yield f"{name}: down to {counts[name]}. Lower the limit from {limit} to keep the improvement."


def main(root=ROOT):
    budget = tomllib.loads((root / BUDGET).read_text(encoding="utf-8"))
    counts = {name: count(root) for name, count in COUNTS.items()}
    for name, allowed in budget.get("loosened", {}).items():
        print(f"LOOSENED {name}: {allowed.get('reason', 'no reason given')}")
    found = list(problems(budget, counts, tightest(root)))
    print("\n".join(found) if found else ", ".join(f"{name} {count}" for name, count in counts.items()))
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())
