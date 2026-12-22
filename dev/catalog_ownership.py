"""Assemble and validate the owner fragments and their published projections."""

import argparse
import json
import re
import tomllib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


INPUT_INDEX = "crates/culprit-model/locales/inputs.json"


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


def relative_directory(path, field):
    if (not isinstance(path, str) or not path or "\\" in path
            or (directory := PurePosixPath(path)).is_absolute()
            or directory.as_posix() != path or path == "." or ".." in directory.parts):
        raise ValueError(f"{field} needs a repository-relative directory")
    return path


@dataclass(frozen=True)
class Ownership:
    metadata: str
    fragments: dict[str, str]
    prefixes: dict[str, str]
    exact: dict[str, str]
    browser_owners: frozenset[str]
    browser_limits: dict[str, int]

    @classmethod
    def read(cls, path):
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        if set(data) != {"metadata", "owners"} or not isinstance(data["owners"], dict) or not data["owners"]:
            raise ValueError("expected a metadata directory and an [owners] table")
        metadata = relative_directory(data["metadata"], "metadata")
        fragments, prefixes, exact = {}, {}, {}
        paths = {metadata: "locale metadata"}
        browser_owners = set()
        browser_limits = {}
        for owner, entry in data["owners"].items():
            if not OWNER_ID.fullmatch(owner) or not isinstance(entry, dict):
                raise ValueError(f"invalid owner {owner!r}")
            if set(entry) - {"fragment", "prefixes", "keys", "browser", "browser_limit"}:
                raise ValueError(f"unknown ownership fields for {owner}")
            fragment = relative_directory(entry.get("fragment"), f"{owner}.fragment")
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
        return cls(metadata, fragments, prefixes, exact, frozenset(browser_owners), browser_limits)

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


def read_dictionary(path, *, metadata_only=False):
    original = path.read_bytes()
    try:
        dictionary = json.loads(original, object_pairs_hook=unique_properties, parse_constant=invalid_constant)
        if metadata_only:
            dictionary = {"_meta": dictionary}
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


def fragment_dictionary(fragment):
    metadata = {"source_hashes": fragment.fingerprints} if fragment.fingerprints else {}
    return {"_meta": metadata, **fragment.messages}


def projection_files(root, ownership, language, metadata, fragments):
    filename = f"{language}.json"
    files = {root / ownership.metadata / filename: metadata}
    files.update({root / directory / filename: fragment_dictionary(fragment) for directory, fragment in fragments.items()})
    return files


def write_projection(files):
    for path, dictionary in files.items():
        expected = catalog_text(dictionary).encode("utf-8")
        if not path.is_file() or path.read_bytes() != expected:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(expected)


def read_projection(root, ownership, language):
    filename = f"{language}.json"
    metadata_path = root / ownership.metadata / filename
    _, wrapper = read_dictionary(metadata_path, metadata_only=True)
    metadata = wrapper["_meta"]
    fragments = {}
    for directory in ownership.fragments.values():
        path = root / directory / filename
        _, dictionary = read_dictionary(path)
        fields = dictionary.pop("_meta")
        if set(fields) - {"source_hashes"}:
            raise ValueError(f"{path}: locale metadata belongs in {metadata_path}")
        fragments[directory] = Fragment(dictionary, fields.get("source_hashes", {}))
    return metadata, fragments


def locale_codes(root, ownership):
    return [path.stem for path in sorted((root / ownership.metadata).glob("*.json"))]


def read_locale(root, ownership, language):
    metadata, fragments = read_projection(root, ownership, language)
    return merge(metadata, fragments)


def bundle_index(ownership, browser_keys, owners, languages):
    return {
        "metadata": ownership.metadata,
        "fragments": ownership.fragments,
        "languages": languages,
        "browser_owners": sorted({owners[key] for key in browser_keys}),
    }


def browser_inputs(index):
    return {
        "index": INPUT_INDEX,
        "metadata": f'{index["metadata"]}/en.json',
        **{owner: f'{index["fragments"][owner]}/en.json' for owner in index["browser_owners"]},
    }


def sync_inputs(root, index, *, write):
    path = root / "dev/browser-inputs.toml"
    original = path.read_text(encoding="utf-8")
    inputs = browser_inputs(index)
    if tomllib.loads(original).get("catalog") != inputs:
        if not write:
            raise ValueError(f"{path}: catalog input paths changed. Run dev/catalog.py bundle --write.")
        group = [f'{json.dumps(key)} = {json.dumps(value)}' for key, value in inputs.items()]
        replacement = "[catalog]\n" + "\n".join(group) + "\n"
        previous = re.compile(r"^\[catalog\][^\S\n]*\n.*?(?=^\[|\Z)", re.M | re.S)
        updated, count = previous.subn(lambda _: replacement + "\n", original)
        path.write_text(updated.rstrip() + "\n" if count else original.rstrip() + "\n\n" + replacement,
                        encoding="utf-8")
    output_file(root / INPUT_INDEX, catalog_text(index).encode(), write)


def output_file(path, expected, write):
    if path.is_file() and path.read_bytes() == expected:
        return
    if not write:
        raise ValueError(f"{path}: generated projection differs. Run dev/catalog.py bundle --write.")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(expected)


def check(locales, map_path, browser_manifest, *, root=None, write=False, check_inputs=False):
    root = root if root is not None else map_path.parent.parent
    ownership = Ownership.read(map_path)
    english = read_locale(root, ownership, "en")
    owners = ownership.resolve(english, map_path)
    codes = locale_codes(root, ownership)

    keys = browser_manifest.read_text(encoding="utf-8").splitlines()
    if not keys or keys != sorted(set(keys)):
        raise ValueError(f"{browser_manifest}: expected a nonempty sorted list of unique keys")
    findings = ownership.browser_findings(keys, owners)
    ownership.check_browser_limits(findings, map_path)

    assembled, fragment_files = {}, {}
    for language in codes:
        metadata, fragments = read_projection(root, ownership, language)
        dictionary = merge(metadata, fragments)
        expected_meta, expected_parts = project(dictionary, owners, ownership.fragments)
        for part, expected in projection_files(root, ownership, language, expected_meta, expected_parts).items():
            if not write and part.read_bytes() != catalog_text(expected).encode("utf-8"):
                raise ValueError(f"{part}: fragment differs from the declared catalog projection. "
                                 "Run dev/catalog.py ownership --write.")
            fragment_files[part] = expected
        assembled[language] = catalog_text(dictionary).encode("utf-8")

    obsolete = {path.stem for path in locales.glob("*.json")} - set(codes)
    if obsolete:
        raise ValueError("published bundles with no locale metadata: " + ", ".join(sorted(obsolete)))
    if write:
        # Every language was read first, so a refusal can't leave a message moved in only some of them.
        write_projection(fragment_files)
    for language, data in assembled.items():
        path = locales / f"{language}.json"
        if not write and path.is_file():
            if path.read_bytes() != data:
                raise ValueError(f"{path}: catalog fragments do not round-trip byte for byte. "
                                 "Run dev/catalog.py bundle --write.")
        else:
            output_file(path, data, write)
    if check_inputs:
        sync_inputs(root, bundle_index(ownership, keys, owners, codes), write=write)
    print(f"Catalog ownership: {len(owners):,} keys, {len(ownership.fragments)} owners. "
          f"Byte-for-byte round trip verified for {len(codes)} locale files.")
    print(f"Browser ownership: {len(keys):,} keys checked, {len(findings)} outside portable ownership")
    for key, owner in findings:
        print(f"  {key} -> {owner} ({ownership.fragments[owner]})")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="check the published projections (default)")
    mode.add_argument("--write", action="store_true", help="regenerate projections from the owner fragments")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    try:
        check(root / "locales", root / "dev/catalog-owners.toml",
              root / "crates/culprit-model/browser-catalog.keys", write=args.write, check_inputs=True)
    except (OSError, ValueError) as error:
        parser.exit(1, f"catalog ownership: {error}\n")
