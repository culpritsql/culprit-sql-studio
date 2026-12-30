#!/usr/bin/env python3
"""Work on owner catalog fragments without editing translations by hand.

    python3 dev/catalog.py todo <code> [prefix]     the messages <code> lacks, as JSON {key: English}, to translate
    python3 dev/catalog.py add <code> <file.json>   put the translated {key: message} pairs in <file.json> into the catalog
    python3 dev/catalog.py status                   how much of English each language says
    python3 dev/catalog.py prune <code>             drop messages English no longer has, or whose arguments it changed
    python3 dev/catalog.py stale [<code>] [--check]   report changed English and translations without a source fingerprint
    python3 dev/catalog.py ownership --check        check materialized fragments and browser ownership
    python3 dev/catalog.py ownership --write        move messages to the owner the map now names, in every language
    python3 dev/catalog.py bundle --write           publish bundles and build inputs from owner fragments
    python3 dev/catalog.py review <code>            record that this catalog was reviewed against today's English
    python3 dev/catalog.py track <code>             recover source fingerprints from translation history, once

`add` refuses a key English doesn't have, so a typo can't slip in; `app/src/lib/catalogs.test.ts` and the Rust catalog
test then check that every message reads and keeps English's arguments. See docs/localization.md.
"""

import json
import hashlib
import subprocess
import sys
import tomllib
from pathlib import Path

import catalog_ownership

ROOT = Path(__file__).resolve().parent.parent
LOCALES = ROOT / "locales"
OWNERSHIP = ROOT / "dev/catalog-owners.toml"


BROWSER_CATALOG_RAW = {
    # Native analysis, engine descriptors, and shared presentation tables.
    "crates/culprit-model/src/engine_facts.rs": (
        "i18n::t(i18n::borrow_catalog_key(&r.message))", "i18n::t(i18n::borrow_catalog_key(&hint))",
    ),
    "crates/culprit-model/src/presentation.rs": ("i18n::t(self.key)", "Message::catalog(self.key)"),
    "crates/culprit-model/src/profile.rs": ("i18n::t(key)", "i18n::t(key)"),
    # Metric labels also retain their checked key for citation and translation.
    "crates/culprit-model/src/plan_leaves.rs": ("i18n::t(key)", "i18n::t(key)"),
    "crates/culprit-model/src/capability.rs": ("i18n::t(key)",),
    "crates/culprit-model/src/span.rs": ("Message::catalog(key)",),
    # The engine that has the setting or declares the read gives a checked key. A saved one is shown only if its sentence is one of ours.
    "crates/culprit-model/src/error/refusal.rs": (
        "Message::catalog(borrow_catalog_key(&self.words))", "Message::catalog(borrow_catalog_key(words))",
    ),
    # Native report readers. Source.reads is a CatalogKey, and workload selects from two checked literals.
    "crates/culprit-model/src/coverage.rs": ("i18n::t(self.reads)", "Message::catalog(self.reads)"),
    "crates/culprit-model/src/workload.rs": ("Message::catalog(key)",),
    # Unit/month dispatch and previously recorded, locally built messages.
    "crates/culprit-model/src/format.rs": ("i18n::t(UNITS[unit])", "i18n::t(name)"),
    "crates/culprit-model/src/i18n/recorded.rs": (
        "Self::Catalog", "Self::Catalog", "Self::catalog(pair)", "Self::Catalog", "super::t(borrow_catalog_key(key))",
        "Self::Catalog", "Self::Catalog", "Self::Catalog",
    ),
    # The recorder replays the key `t!` was given.
    "crates/culprit-model/src/i18n/recording.rs": ("Message::catalog(key)",),
    # Rules and variants selected from checked catalog_key! literals.
    "crates/culprit-plans/src/lib.rs": ("i18n::t(codec.label)",),
    "crates/culprit-plans/src/insights/mod.rs": ("Message::catalog(key)",),
    "crates/culprit-plans/src/plan_diff.rs": ("i18n::t(key)", "i18n::t(key)"),
}
def browser_catalog_source_dirs(root, manifest):
    crates = ("culprit-model", "culprit-plans", "culprit-wasm", "culprit-portable-roster")
    paths = [root / "crates" / crate / "src" for crate in crates]
    paths.extend(root / owner.path / "src" for owner in manifest.owners)
    paths.append(root / "crates/engines/postgres-family/portable/src")
    return paths


def load(code, ownership=None):
    return catalog_ownership.read_locale(ROOT, ownership or catalog_ownership.Ownership.read(OWNERSHIP), code)


def save(code, catalog):
    ownership = catalog_ownership.Ownership.read(OWNERSHIP)
    owners = ownership.resolve(catalog if code == "en" else load("en"), OWNERSHIP)
    metadata, fragments = catalog_ownership.project(catalog, owners, ownership.fragments)
    catalog_ownership.write_projection(catalog_ownership.projection_files(ROOT, ownership, code, metadata, fragments))


def languages():
    return catalog_ownership.locale_codes(ROOT, catalog_ownership.Ownership.read(OWNERSHIP))


def fingerprint(message):
    return hashlib.sha256(message.encode("utf-8")).hexdigest()


def source_hashes(catalog):
    return catalog["_meta"].setdefault("source_hashes", {})


def stale_messages(english, own):
    sources = own["_meta"].get("source_hashes", {})
    return {key: {"status": "untracked" if key not in sources else "stale", "english": english[key]}
            for key in own if key != "_meta" and key in english and sources.get(key) != fingerprint(english[key])}


def todo(code, prefix=""):
    english, own = load("en"), load(code)
    revisit = stale_messages(english, own)
    missing = {k: v for k, v in english.items() if k != "_meta" and (k not in own or k in revisit) and k.startswith(prefix)}
    missing["_meta"] = {"source_hashes": {key: fingerprint(value) for key, value in missing.items()}}
    print(json.dumps(missing, indent=2, ensure_ascii=False, sort_keys=True))


def add(code, path):
    english, own = load("en"), load(code)
    found = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(found, dict):
        sys.exit("translation batch must be an object of messages")
    metadata = found.pop("_meta", None)
    unknown = sorted(k for k in found if k not in english or k == "_meta")
    if unknown:
        sys.exit("keys English doesn't have: " + ", ".join(unknown))
    if metadata is not None:
        submitted_sources = metadata.get("source_hashes", {}) if isinstance(metadata, dict) else {}
        if not isinstance(submitted_sources, dict):
            sys.exit("_meta.source_hashes must be an object")
        changed = sorted(key for key in found if submitted_sources.get(key) != fingerprint(english[key]))
        if changed:
            sys.exit("English changed since this batch was exported; review and export again: " + ", ".join(changed))
    bad = sorted(k for k, v in found.items() if not isinstance(v, str) or not v.strip())
    if bad:
        sys.exit("not a message: " + ", ".join(bad))
    mismatched = sorted(k for k, value in found.items() if arguments(value) != arguments(english[k]))
    if mismatched:
        sys.exit("arguments differ from English: " + ", ".join(mismatched))
    own.update(found)
    source_hashes(own).update({key: fingerprint(english[key]) for key in found})
    save(code, own)
    print(f"{code}: {len(found)} messages added or replaced, {len(own) - 1} of {len(english) - 1}")


def arguments(message):
    """The arguments a message uses, {name: kind}, as app/src/lib/message-format.ts reads them: `{x}` is text,
    `{x, plural, ...}` and `{x, select, ...}` name their kind; the text of a case is not an argument."""
    found, i = {}, 0

    def body(i):  # text and arguments up to the "}" closing a case (or the end); returns the index after it
        while i < len(message):
            c = message[i]
            if c == "}":
                return i + 1
            if c == "{":
                i = argument(i + 1)
            else:
                i += 1
        return i

    def argument(i):  # just after "{": name, then "}" or ", kind, cases }"
        j = i
        while j < len(message) and message[j] not in ",}":
            j += 1
        name = message[i:j].strip()
        if j >= len(message) or message[j] == "}":
            found.setdefault(name, "text")
            return j + 1
        k = message.index(",", j + 1) if "," in message[j + 1:] else len(message)
        kind = message[j + 1:k].strip()
        found[name] = kind
        i = k + 1
        while i < len(message):
            while i < len(message) and message[i].isspace():
                i += 1
            if i < len(message) and message[i] == "}":
                return i + 1
            while i < len(message) and message[i] != "{":  # the case's selector: one, other, =0, a select value
                i += 1
            i = body(i + 1)
        return i

    body(i)
    return found


def prune(code):
    english, own = load("en"), load(code)
    gone = sorted(k for k in own if k != "_meta" and k not in english)
    changed = sorted(k for k in own if k != "_meta" and k in english and arguments(own[k]) != arguments(english[k]))
    for k in gone + changed:
        del own[k]
    sources = source_hashes(own)
    for key in list(sources):
        if key not in own:
            del sources[key]
    save(code, own)
    print(f"{code}: {len(gone)} messages English no longer has removed" + (": " + ", ".join(gone) if gone else ""))
    print(f"{code}: {len(changed)} messages whose arguments English changed removed, to translate again"
          + (": " + ", ".join(changed) if changed else ""))


def status():
    english = load("en")
    total = len(english) - 1
    for code in languages():
        own = load(code)
        said = sum(1 for k in own if k != "_meta" and k in english)
        revisit = stale_messages(english, own) if code != "en" else {}
        print(f"{code:8} {own['_meta']['english_name']:12} {said:5} of {total} ({100 * said // max(total, 1)}%)"
              + (f", {len(revisit)} need source review" if revisit else ""))


def stale(code=None, check=False):
    ownership = catalog_ownership.Ownership.read(OWNERSHIP)
    english = load("en", ownership)
    codes = [code] if code else [language for language in languages() if language != "en"]
    found = {language: stale_messages(english, load(language, ownership)) for language in codes}
    found = {language: messages for language, messages in found.items() if messages}
    print(json.dumps(found, indent=2, ensure_ascii=False, sort_keys=True))
    return 1 if check and found else 0


def review(code):
    english, own = load("en"), load(code)
    source_hashes(own).update({key: fingerprint(english[key]) for key in own if key != "_meta" and key in english})
    save(code, own)


def track(code):
    """Recover the English present when each existing translation last changed. This preserves old sources rather
    than pretending an existing translation was reviewed against a later English rewording."""
    def git(*args, check=True):
        return subprocess.run(["git", "-C", str(ROOT), *args], check=check, capture_output=True, text=True)

    ownership_path = OWNERSHIP.relative_to(ROOT).as_posix()
    ownership = catalog_ownership.Ownership.read(OWNERSHIP)

    def history_paths(language):
        filename = f"{language}.json"
        return [f"locales/{filename}", f"{ownership.metadata}/{filename}",
                *(f"{directory}/{filename}" for directory in ownership.fragments.values())]

    def at_revision(revision, language):
        filename = f"{language}.json"

        def file(path):
            result = git("show", f"{revision}:{path}", check=False)
            return result.stdout if result.returncode == 0 else None

        if past_rules := file(ownership_path):
            past = tomllib.loads(past_rules)
            if metadata := file(f'{past["metadata"]}/{filename}'):
                fragments = {}
                for entry in past["owners"].values():
                    path = f'{entry["fragment"]}/{filename}'
                    if (text := file(path)) is None:
                        raise ValueError(f"{revision}: catalog fragment missing from history: {path}")
                    dictionary = json.loads(text)
                    meta = dictionary.pop("_meta")
                    fragments[path] = catalog_ownership.Fragment(dictionary, meta.get("source_hashes", {}))
                return catalog_ownership.merge(json.loads(metadata), fragments)
        # Revisions before the fragment landing published only the assembled dictionaries.
        published = file(f"locales/{filename}")
        return json.loads(published) if published else {}

    commits = git("log", "--reverse", "--format=%H", "--", *history_paths(code)).stdout.splitlines()
    previous, recovered = {}, {}
    for commit in commits:
        catalog = at_revision(commit, code)
        changed = {key: value for key, value in catalog.items() if key != "_meta" and value != previous.get(key)}
        if changed:
            english = at_revision(commit, "en")
            for key, value in changed.items():
                if key in english:
                    recovered[key] = (value, fingerprint(english[key]))
        previous = catalog
    own = load(code)
    sources = source_hashes(own)
    for key, (value, source) in recovered.items():
        if key not in sources and own.get(key) == value:
            sources[key] = source
    save(code, own)


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["todo"] and len(args) in (2, 3):
        todo(*args[1:])
    elif args[:1] == ["add"] and len(args) == 3:
        add(*args[1:])
    elif args[:1] == ["prune"] and len(args) == 2:
        prune(args[1])
    elif args == ["status"]:
        status()
    elif args and args[0] in {"ownership", "bundle"} and args[1:] in (["--check"], ["--write"]):
        try:
            catalog_ownership.check(LOCALES, OWNERSHIP, root=ROOT, write=args[1] == "--write", check_inputs=True)
        except (OSError, ValueError) as error:
            sys.exit(f"catalog ownership: {error}")
    elif args[:1] == ["stale"] and len(args) <= 3:
        rest = [arg for arg in args[1:] if arg != "--check"]
        if len(rest) > 1:
            sys.exit(__doc__)
        sys.exit(stale(rest[0] if rest else None, "--check" in args))
    elif args[:1] == ["review"] and len(args) == 2:
        review(args[1])
    elif args[:1] == ["track"] and len(args) == 2:
        track(args[1])
    else:
        sys.exit(__doc__)
