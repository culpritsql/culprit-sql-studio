#!/usr/bin/env python3
"""Review whole recovery generations from local metadata. No storage client or cleanup action."""
import argparse
import hashlib
import json
import re
from bisect import bisect_right
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

STORES = ("archive", "pvc")
MAX_MEMBERS = 500
ZERO_COUNTS = (
    "pending_captures", "undelivered_ranges", "pending_diagnoses", "quarantined",
    "recovery_references", "investigation_references", "plan_references",
)


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def read_object(line):
    item = json.loads(line, object_pairs_hook=unique_fields)
    if not isinstance(item, dict):
        raise ValueError("expected a JSON object")
    return item


def natural(value, minimum=0):
    return type(value) is int and value >= minimum


def instant(value):
    if not isinstance(value, str) or not value.endswith("Z") or "T" not in value:
        raise ValueError("expected a UTC timestamp ending in Z")
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        raise ValueError("invalid UTC timestamp") from None


def path_parts(path):
    if not isinstance(path, str) or not re.fullmatch(r"[a-zA-Z0-9._/-]+", path):
        raise ValueError("expected a relative storage path")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("invalid storage path component")
    return parts


@dataclass(frozen=True)
class ReviewWindow:
    listed_at: datetime
    now: datetime
    retention: timedelta

    def covers(self, evidence, retired_at):
        checked, expires = evidence.get("checked_at"), evidence.get("valid_until")
        return checked and expires and retired_at <= instant(checked) <= self.listed_at <= self.now < instant(expires)


class Inventory:
    def __init__(self, environment, generation, store, root):
        self.count = 0
        self.size = 0
        self.newest = None
        # Aliases and file versions can repeat in another environment or on a reused claim.
        scope = json.dumps([environment, generation, store, root], separators=(",", ":"))
        self.digest = hashlib.sha256((scope + "\n").encode())

    def add(self, item, modified):
        self.count += 1
        self.size += item["bytes"]
        self.newest = modified if self.newest is None else max(self.newest, modified)
        data = json.dumps(item, sort_keys=True, separators=(",", ":"))
        self.digest.update((data + "\n").encode())

    def summary(self):
        return {"count": self.count, "bytes": self.size, "sha256": self.digest.hexdigest()}


class Storage:
    """A path belongs to exactly one generation. Nested or repeated roots invalidate the declaration."""

    def __init__(self, store, policy):
        declarations = policy["generations"]
        limit = policy["capacity_bytes"][store]
        if not natural(limit, 1):
            raise ValueError(f"{store} needs a positive capacity budget")
        self.limit = limit
        self.size = 0
        self.unknown = 0
        self.by_generation = {}
        self.roots = {}
        for name, declaration in declarations.items():
            root = declaration.get(store)
            if not isinstance(root, str) or not root.endswith("/") or len(path_parts(root[:-1])) < 2:
                raise ValueError(f"{store} needs a scoped directory or prefix ending in /")
            self.roots[root] = name
            self.by_generation[name] = Inventory(policy["environment"], name, store, root)
        self.prefixes = sorted(self.roots)
        overlap = any(b.startswith(a) for a, b in zip(self.prefixes, self.prefixes[1:]))
        if len(self.roots) != len(declarations) or overlap:
            raise ValueError(f"overlapping {store} roots")

    def add(self, item, modified):
        self.size += item["bytes"]
        key = item["path"]
        index = bisect_right(self.prefixes, key) - 1
        if index < 0 or not key.startswith(self.prefixes[index]):
            self.unknown += 1
            return None
        name = self.roots[self.prefixes[index]]
        self.by_generation[name].add(item, modified)
        return name

    def summary(self):
        return {
            "bytes": self.size,
            "count": sum(bucket.count for bucket in self.by_generation.values()) + self.unknown,
            "capacity_bytes": self.limit,
            "at_capacity": self.size >= self.limit,
            "unassigned_items": self.unknown,
        }


def scan(lines, stores, listed_at, requested, after):
    """Keep at most one requested page, even for an inventory with millions of entries."""
    members = []
    previous = None
    for line_number, line in enumerate(lines, start=2):
        item = read_object(line)
        if set(item) != {"store", "path", "bytes", "modified", "version"}:
            raise ValueError(f"incomplete or unexpected metadata on line {line_number}")
        store = item["store"]
        path_parts(item["path"])
        key = store, item["path"]
        if store not in STORES or (previous and key <= previous):
            raise ValueError(f"invalid store, duplicate or unsorted inventory on line {line_number}")
        previous = key
        modified = instant(item["modified"])
        has_version = isinstance(item["version"], str) and item["version"].strip()
        if modified > listed_at or not natural(item["bytes"]) or not has_version:
            raise ValueError(f"invalid inventory metadata on line {line_number}")
        name = stores[store].add(item, modified)
        if requested and name == requested and line_number > after and len(members) <= MAX_MEMBERS:
            members.append({"line": line_number, "store": store, "path": item["path"]})
    return members


def review_holds(review, inventory, retired_at, window):
    if not isinstance(review, dict):
        yield "review missing"
        return
    if not window.covers(review, retired_at):
        yield "review missing dates, expired or outside the inventory window"
    for field in ("writer_stopped", "retained_case_reopened"):
        if review.get(field) is not True:
            yield f"{field} unconfirmed"
    for field in ZERO_COUNTS:
        count = review.get(field)
        if not natural(count) or count != 0:
            yield f"{field} unknown or nonzero"
    expected = review.get("inventory")
    for store, actual in inventory.items():
        prior = expected.get(store) if isinstance(expected, dict) else None
        if not isinstance(prior, dict) or not natural(prior.get("count")) or not natural(prior.get("bytes")):
            yield f"{store} inventory evidence invalid"
        elif prior != actual:
            yield f"{store} inventory missing or changed"


def generation_report(name, generation, stores, window, common_holds):
    inventories = {kind: store.by_generation[name] for kind, store in stores.items()}
    inventory = {kind: entries.summary() for kind, entries in inventories.items()}
    result = {"roots": {kind: generation[kind] for kind in STORES}, "inventory": inventory}
    holds = common_holds.copy()
    for kind, entries in inventories.items():
        if not entries.count:
            holds.append(f"no {kind} inventory")
    state = generation.get("state")
    if state != "retired":
        holds.append("active" if state == "active" else "unknown state")
    elif not generation.get("retired_at"):
        holds.append("retirement time missing")
    else:
        retired_at = instant(generation["retired_at"])
        latest = max([retired_at] + [e.newest for e in inventories.values() if e.newest])
        ready_at = latest + window.retention
        result["retention_until"] = ready_at.isoformat().replace("+00:00", "Z")
        if window.listed_at < ready_at:
            holds.append("retention period has not elapsed")
        holds.extend(review_holds(generation.get("review"), inventory, retired_at, window))
    return {**result, "eligible": not holds, "holds": holds}


def listing_holds(stores, complete):
    for kind, store in stores.items():
        if not isinstance(complete, dict) or complete.get(kind) is not True:
            yield f"incomplete {kind} listing"
        if store.unknown:
            yield f"unassigned {kind} items"


def validate_policy(policy, header, members, after):
    environment = policy.get("environment")
    if not isinstance(environment, str) or not environment.strip() or header.get("environment") != environment:
        raise ValueError("inventory environment mismatch")
    generations = policy.get("generations")
    if not isinstance(generations, dict) or not generations or not natural(policy.get("retention_days"), 1):
        raise ValueError("declare the generations and a positive retention period")
    if any(not name.strip() or not isinstance(value, dict) for name, value in generations.items()):
        raise ValueError("each generation needs a name and a declaration")
    if (members is not None and members not in generations) or not natural(after) or (after and not members):
        raise ValueError("request a declared generation and a nonnegative line number")


def review(policy, lines, now, members=None, after=0):
    header = read_object(next(lines, ""))
    validate_policy(policy, header, members, after)
    listed_at = instant(header["listed_at"])
    if listed_at > now:
        raise ValueError("inventory date is in the future")
    stores = {kind: Storage(kind, policy) for kind in STORES}
    page = scan(lines, stores, listed_at, members, after)
    holds = list(listing_holds(stores, header.get("complete")))
    window = ReviewWindow(listed_at, now, timedelta(days=policy["retention_days"]))
    results = {
        name: generation_report(name, entry, stores, window, holds)
        for name, entry in policy["generations"].items()
    }
    report = {
        "environment": policy["environment"],
        "listed_at": header["listed_at"],
        "reviewed_at": now.isoformat().replace("+00:00", "Z"),
        "storage": {kind: store.summary() for kind, store in stores.items()},
        "generations": results,
    }
    if members and results[members]["eligible"]:
        report["members"] = page[:MAX_MEMBERS]
        if len(page) > MAX_MEMBERS:
            report["next_after_line"] = report["members"][-1]["line"]
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--members", help="show a page of file and object names for one eligible generation")
    parser.add_argument("--after-line", type=int, default=0, help="continue on the same inventory after this line")
    args = parser.parse_args()
    try:
        policy = read_object(args.policy.read_text(encoding="utf-8"))
        with args.inventory.open(encoding="utf-8") as lines:
            report = review(policy, lines, datetime.now(timezone.utc), args.members, args.after_line)
    except (OSError, ValueError, KeyError, TypeError, OverflowError) as error:
        parser.error(f"Cannot review this inventory ({error})")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
