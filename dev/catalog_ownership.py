"""Validate ownership and lossless fragmentation of the published locale dictionaries."""

import json
import re
import tomllib
from collections import Counter
from dataclasses import dataclass
from pathlib import PurePosixPath


OWNER_ID = re.compile(r"model|engine\.[a-z0-9-]+\.(?:portable|knowledge|provider)|(?:family|feature|front)\.[a-z0-9-]+")
KEY = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")


def catalog_text(dictionary):
    return json.dumps(dictionary, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def prefix_owner(prefixes, key):
    while (parent := key.rpartition(".")[0]):
        if parent + "." in prefixes:
            return prefixes[parent + "."]
        key = parent
    return None


def insert_unique(rules, value, owner):
    if value in rules:
        raise ValueError(f"{value!r} has two ownership rules ({rules[value]} and {owner})")
    rules[value] = owner


@dataclass(frozen=True)
class Ownership:
    fragments: dict[str, str]
    prefixes: dict[str, str]
    exact: dict[str, str]
    browser_owners: frozenset[str]
    browser_limits: dict[str, int]

    @classmethod
    def read(cls, path):
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        if set(data) != {"owners"} or not isinstance(data["owners"], dict) or not data["owners"]:
            raise ValueError("expected an [owners] table")
        fragments, paths, prefixes, exact = {}, {}, {}, {}
        browser_owners = set()
        browser_limits = {}
        for owner, entry in data["owners"].items():
            if not OWNER_ID.fullmatch(owner) or not isinstance(entry, dict):
                raise ValueError(f"invalid owner {owner!r}")
            if set(entry) - {"fragment", "prefixes", "keys", "browser", "browser_limit"}:
                raise ValueError(f"unknown ownership fields for {owner}")
            fragment = entry.get("fragment")
            if (not isinstance(fragment, str) or not fragment or "\\" in fragment
                    or (directory := PurePosixPath(fragment)).is_absolute()
                    or directory.as_posix() != fragment or fragment == "." or ".." in directory.parts):
                raise ValueError(f"{owner} needs a repository-relative fragment directory")
            insert_unique(paths, fragment, owner)
            fragments[owner] = fragment
            linked = entry.get("browser", False)
            if not isinstance(linked, bool) or ("browser" in entry and not owner.startswith("feature.")):
                raise ValueError(f"only a feature owner can declare browser linkage ({owner})")
            if (linked or owner == "model" or owner.startswith("family.")
                    or owner.startswith("engine.") and owner.endswith(".portable")):
                browser_owners.add(owner)
            if "browser_limit" in entry:
                limit = entry["browser_limit"]
                if type(limit) is not int or limit < 0 or owner in browser_owners:
                    raise ValueError(f"{owner}.browser_limit must be a nonnegative integer for an owner outside the browser")
                browser_limits[owner] = limit
            for field, rules in (("prefixes", prefixes), ("keys", exact)):
                values = entry.get(field, [])
                if not isinstance(values, list):
                    raise ValueError(f"{owner}.{field} must be an array")
                for value in values:
                    name = value.rstrip(".") if field == "prefixes" and isinstance(value, str) else value
                    if (not isinstance(name, str) or not KEY.fullmatch(name)
                            or value != (name + "." if field == "prefixes" else name)):
                        raise ValueError(f"invalid {field} rule {value!r} for {owner}")
                    insert_unique(rules, value, owner)

        ordered = sorted(prefixes)
        for parent, child in zip(ordered, ordered[1:]):
            if child.startswith(parent):
                raise ValueError(f"overlapping ownership prefixes {parent!r} ({prefixes[parent]}) "
                                 f"and {child!r} ({prefixes[child]})")
        for key, owner in exact.items():
            if inherited := prefix_owner(prefixes, key):
                raise ValueError(f"{key!r} has an exact rule ({owner}) and a prefix rule ({inherited})")
        return cls(fragments, prefixes, exact, frozenset(browser_owners), browser_limits)

    def resolve(self, english, map_path):
        keys = set(english) - {"_meta"}
        if obsolete := set(self.exact) - keys:
            raise ValueError(f"remove absent English keys from {map_path}: {', '.join(sorted(obsolete))}")
        owners = {key: self.exact.get(key) or prefix_owner(self.prefixes, key) for key in keys}
        if missing := sorted(key for key, owner in owners.items() if owner is None):
            raise ValueError(f"unowned English keys: {', '.join(missing)}\n"
                             f"Add a namespace prefix or exact key under its owner in {map_path}.")
        return owners

    def browser_findings(self, keys, owners):
        if unknown := set(keys) - owners.keys():
            raise ValueError("browser manifest names keys absent from English: " + ", ".join(sorted(unknown)))
        return [(key, owners[key]) for key in keys if owners[key] not in self.browser_owners]

    def check_browser_limits(self, findings, map_path):
        counts = Counter(owner for _, owner in findings)
        exceeded = []
        for owner, count in sorted(counts.items()):
            limit = self.browser_limits.get(owner, 0)
            if count > limit:
                exceeded.append(f"{owner}: {count} (limit {limit})")
        if exceeded:
            raise ValueError("browser ownership budget exceeded\n  " + "\n  ".join(exceeded)
                             + f"\nSee browser_limit in {map_path}.")


@dataclass
class Fragment:
    messages: dict[str, str]
    fingerprints: dict[str, str]


def project(dictionary, owners, fragments):
    """Partition messages and their fingerprints. Locale-wide metadata is separate."""
    metadata = dict(dictionary["_meta"])
    result = {path: Fragment({}, {}) for path in fragments.values()}
    for key, text in dictionary.items():
        if key == "_meta":
            continue
        if key not in owners:
            raise ValueError(f"translation key {key!r} is absent from English")
        result[fragments[owners[key]]].messages[key] = text
    if "source_hashes" in metadata:
        # Preserve historical fingerprints of removed keys in locale metadata.
        historical = {}
        for key, fingerprint in metadata["source_hashes"].items():
            if key in owners:
                result[fragments[owners[key]]].fingerprints[key] = fingerprint
            else:
                historical[key] = fingerprint
        metadata["source_hashes"] = historical
    return metadata, result


def add_fragment_values(merged, values):
    if duplicates := merged.keys() & values.keys():
        raise ValueError("duplicate keys while merging fragments: " + ", ".join(sorted(duplicates)))
    merged.update(values)


def merge(metadata, fragments):
    dictionary = {"_meta": dict(metadata)}
    fingerprints = dict(metadata.get("source_hashes", {}))
    for fragment in fragments.values():
        add_fragment_values(dictionary, fragment.messages)
        add_fragment_values(fingerprints, fragment.fingerprints)
    if fingerprints or "source_hashes" in metadata:
        dictionary["_meta"]["source_hashes"] = fingerprints
    return dictionary


def verify_round_trip(path, original, metadata, fragments):
    restored = catalog_text(merge(metadata, fragments)).encode("utf-8")
    if restored != original:
        raise ValueError(f"{path}: catalog fragments do not round-trip byte for byte")


def unique_properties(pairs):
    dictionary = dict(pairs)
    if len(dictionary) != len(pairs):
        raise ValueError("duplicate JSON property")
    return dictionary


def invalid_constant(spelling):
    raise ValueError(f"{spelling} is not valid JSON")


def read_dictionary(path):
    original = path.read_bytes()
    try:
        dictionary = json.loads(original, object_pairs_hook=unique_properties, parse_constant=invalid_constant)
        if not isinstance(dictionary, dict) or not isinstance(dictionary.get("_meta"), dict):
            raise ValueError("expected a message dictionary with _meta")
        hashes = dictionary["_meta"].get("source_hashes", {})
        if not isinstance(hashes, dict) or not all(isinstance(value, str) for value in hashes.values()):
            raise ValueError("expected a source fingerprint dictionary")
        if not all(isinstance(value, str) for key, value in dictionary.items() if key != "_meta"):
            raise ValueError("expected string templates")
    except ValueError as error:
        raise ValueError(f"{path}: {error}") from error
    return original, dictionary


def check(locales, map_path, browser_manifest):
    ownership = Ownership.read(map_path)
    english_path = locales / "en.json"
    original, english = read_dictionary(english_path)
    owners = ownership.resolve(english, map_path)
    dictionaries = sorted(locales.glob("*.json"))
    for path in dictionaries:
        source, dictionary = (original, english) if path == english_path else read_dictionary(path)
        metadata, fragments = project(dictionary, owners, ownership.fragments)
        verify_round_trip(path, source, metadata, fragments)

    keys = browser_manifest.read_text(encoding="utf-8").splitlines()
    if not keys or keys != sorted(set(keys)):
        raise ValueError(f"{browser_manifest}: expected a nonempty sorted list of unique keys")
    findings = ownership.browser_findings(keys, owners)

    print(f"Catalog ownership: {len(owners):,} keys, {len(ownership.fragments)} owners. "
          f"Byte-for-byte round trip verified for {len(dictionaries)} locale files.")
    print(f"Browser ownership: {len(keys):,} keys checked, {len(findings)} outside portable ownership")
    for key, owner in findings:
        print(f"  {key} -> {owner} ({ownership.fragments[owner]})")
    ownership.check_browser_limits(findings, map_path)
