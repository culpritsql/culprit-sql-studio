#!/usr/bin/env python3
"""Counts that may only fall, kept in dev/budgets.toml.

Fails when a count is over its limit, when the limit has room left (so an improvement is kept), and when a limit is
gone or higher than the lowest one ever committed. A limit loosened to a number starts again from that number. The last
two need the full Git history.

    python3 -B dev/budgets.py
"""
import json
import re
import subprocess
import sys
import tomllib
from collections import Counter, defaultdict
from functools import cache
from pathlib import Path

import boundary_rust as rust
from boundary_engines import binding_owner

ROOT = Path(__file__).resolve().parent.parent
BUDGET = "dev/budgets.toml"
# The guards, the trials that forget a step on purpose, and the tests of both. Generators and smoke tests aren't here.
GUARD = re.compile(r"dev/(?:(?:check-boundaries|boundary_\w+|warehouse-read-boundary|check-source-catalog|check-vendored"
                   r"|driver_safety_inputs|signature_probes|budgets|gated_tests|rule_mutation|\w+_trial)"
                   r"|test_(?:check_boundaries|boundary_\w+|check_source_catalog|signature_probes|budgets|gated_tests"
                   r"|rule_mutation|\w+_trial|seventh_engine_touchpoints))\.py")
# How far this count may stay below its limit. A deleted guard leaves so much room for the next one.
ROOM = {"guard-lines": 300}
# How a declaration says that its read was approved without numbers, whatever its file calls the type. The reason or the servers follow.
UNMEASURED = r"\b(?:Cost::(?:ApprovedUnmeasured|UnmeasuredButWritesNoLog)|\w+::WithoutNumbers)\(\s*+"
NAME_LOOKUP = re.compile(r'\.(?:optional_)?saved_route\((?!")')
# Characters of a text may be cut: that hides no case.
CUT_LIST = re.compile(r"\.truncate\(|(?<!chars\(\))\.take\((?:\d+|[A-Z][A-Z_]+)\)")
# A format string, a date built from numbers that were read, or a hand-written calendar (days in 400 years, days to 1970).
CLOCK = re.compile(r"\bparse_from_str\(|\bfrom_ymd(?:_opt)?\((?!\s*-?\d)|\b146_?097\b|\b719_?(?:468|162|163)\b")
# The packages every engine shares, below Workspace. Storage packages are left out: they use SQLite and ClickHouse too.
SHARED = [f"crates/culprit-{name}/src" for name in
          ("model", "protocol", "check-kit", "checks", "plans", "evidence", "core")]
# Where the shared packages declare what an engine says about itself. Every engine fills these structs in.
SETTINGS = [f"crates/culprit-{crate}/src/{name}.rs" for crate, names in (
    ("model", "profile policy_values dialect/grammar"), ("protocol", "editor scan_sources wait_semantics/rules"), ("check-kit",
     "engine_policy evidence/requirements own_policies sections/generic_decl sql_lint/mod wait_policy")) for name in names.split()]
# Core asks each engine through the traits in native/. The engines answer beside it.
QUESTIONS = "crates/culprit-core/src/engines"
FOR_TESTS = re.compile("test|fixture")
# Where an engine may be named: its own packages, the lists that dev/engine-roster.py generates from one file, the wire
# protocol that several engines speak, and the archives a user can choose, one of which is ClickHouse.
MAY_NAME_ENGINES = re.compile(r"crates/(?:engines/|culprit-\w+-roster/|culprit-pgwire(?:-host)?/|telemetry/"
                              r"|culprit-workspace/store-registry/"
                              r"|culprit-workspace/src/(?:inventory_onboarding|warehouse_connections)|culprit-protocol/src/warehouse_connection\.rs)")
# What only one engine needs under a name that every engine could have. Found by looking for what no other engine uses.
NEUTRAL = {
    "collect_memory_failures", "collect_page_wait_targets", "collect_session_memory", "collect_task_space",
    "OperationalSpace", "SuspectPages", "TuningFact", "TuningObservation", "configured_log_rates", "instance_resources"}
# The library behind the files that Culprit itself writes.
OWN_TOOLS = re.compile(r"\b(?:rusqlite|SQLITE_\w+|SqliteFailure)\b")
# The names of all products, and next to them what only one engine has: its history or its storage.
ROSTER = "app/src/gen/engines.json"
ONE_ENGINE_PARTS = {"Query Store", "DocDB", "InnoDB"}
SECRET = "crates/culprit-model/src/secret.rs"
UNPROVEN = "crates/culprit-workspace/src/source_host/tests/startup/acceptance/every_trouble/without_a_proof.rs"
UNPROVEN_SHARED = "crates/culprit-workspace/src/source_host/tests/startup/acceptance/every_trouble/shared_without_a_proof.rs"
UNSCHEDULED = "crates/culprit-workspace/src/source_host/tests/monitoring/opens_by_itself/not_scheduled.rs"
# The methods of `Secret`, also ones added later. All but `is_empty` hand out or copy what it holds.
OPENS = re.compile(r"\bfn\s+(?!is_empty\b)(\w+)[^;{(]*\(\s*(?:&\s*)?(?:mut\s+)?self\b")
# Field names that only a credential has. "token" is also a cursor or a lease, so there the type has to say it.
CREDENTIALS = set("password primary_password access_token refresh_token session_token bearer_token sas_token device_code "
                  "access_key_id secret_access_key secret_key client_secret api_key private_key routing_key sas webhook_url "
                  "connection_string ConnectionSpec.token NewConnection.input".split())
IN_SECRET = re.compile(r"(?:&\s*(?:'\w+\s+)?|Option\s*<\s*)*(?:\w+\s*::\s*)*Secret(?:\s*<\s*Vec\s*<\s*u8\s*>)?[\s>]*")
RECORD = re.compile(r"\b(?:struct|enum|union)\s+(\w+)[^;{]*\{")
# A wiped buffer that is kept (`Zeroizing` prints), and a second type that wipes itself.
WIPED = re.compile(r"\b(?:struct|static|type)\s+\w+[^;{]*\bZeroizing\b|\bZeroizing\s+as\b|[.:]\s*zeroize\s*\("
                   r"|\bderive\s*\([^)]*\bZeroizeOnDrop\b|\bZeroizeOnDrop\s+for\b")
# An example's connection, password included, that doesn't become a `Secret` at once.
PLAIN_INPUT = re.compile(r'"CULPRIT_(?:MSSQL_ADO|PG_URL|MYSQL_URL)"\s*\)(?!\s*\.map\((?:\w+::)*Secret::from\))')
ITEM = re.compile(r"(?<!')\b(fn|struct|enum|type|const|static)\s+(?!fn\b|mut\b)(\w+)")
TRAIT = re.compile(r"\btrait\s+(\w+)[^{;]*\{")
ANSWERS = re.compile(r"\bimpl\s+(?:\w+::)*(\w+)\s+for\s[^{;]*\{")
FUNCTION = re.compile(r"\bfn\s+(\w+)")
USE = re.compile(r"\buse\s+([^;]+);")
FIELD = re.compile(r"\s*(?:#\s*\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(\w+)\s*(:(?!:)|$)")


def git(root, *args, asks=None):
    return subprocess.run(["git", "-C", str(root), *args], input=asks, check=True, capture_output=True, encoding="utf-8").stdout


@cache  # Most counts ask for the same few folders.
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


@cache
def compiled(root):
    """The code of each Rust file that a Cargo target contains, without what only tests compile."""
    root = root.resolve()
    sources = rust.RustSources(root)
    for name in tracked(root, "crates", "app/src-tauri"):
        if name.endswith("/Cargo.toml"):
            sources.load_crate((root / name).parent)
    return {path.relative_to(root).as_posix(): sources.read(path).code
            for path in {module.path for modules in sources.target_modules.values() for module in modules}}


def secret_openings(root):
    """How often each package takes the value out of a `Secret`, or copies one."""
    if not (root / SECRET).is_file():
        return {}
    methods = OPENS.findall(rust.mask_tokens((root / SECRET).read_text(encoding="utf-8"), literals=True))
    opened = re.compile(rf"(?<!\bfn )\b(?:{'|'.join(methods)})\b")
    found = Counter()
    for name, code in compiled(root).items():
        if opened.search(code):
            found[re.split("/(?:src|examples)/", name)[0]] += len(opened.findall(rust.mask_tokens(code, literals=True)))
    return +found


def credentials_outside_secret(root):
    found = 0
    for name, code in compiled(root).items():
        if name == SECRET:
            continue
        syntax = rust.mask_tokens(code, literals=True)
        found += len(PLAIN_INPUT.findall(code)) + len(WIPED.findall(syntax))
        for record in RECORD.finditer(syntax):
            body = syntax[record.end():rust.after_balanced(syntax, record.end(), rust.BRACES, "{")]
            found += len(re.findall(r"\bZeroizing\b", body))
            found += sum(not IN_SECRET.fullmatch(kept) for field, kept in re.findall(r"(\w+)\s*:(?!:)\s*([^,}]*)", body)
                         if field in CREDENTIALS or f"{record[1]}.{field}" in CREDENTIALS)
    return found


def check_names_as_text(root):
    """A name without a hyphen, such as `config`, is an ordinary word and isn't looked for."""
    code = compiled(root)
    lists = {name for name in code if name.endswith("/check_list.rs")}
    names = {check for name in lists for check in re.findall(r'=\s*"(\w+-[\w-]+)"', code[name])}
    return sum(text.split(":")[0] in names for name in code.keys() - lists
               for _, text in rust.rust_string_literals(code[name]))


def clock_files(root):
    return sum(bool(CLOCK.search(text)) for text in production(root, "crates", "app/src-tauri"))


def said(pattern, *paths, within=""):
    return lambda root: sum(len(pattern.findall(text)) for text in production(root, *paths) if within in text)


def engines(root):
    return sorted({name.split("/")[2] for name in tracked(root, "crates/engines") if "/provider/" in name})


def engine_name(root):
    """Finds a word that names an engine. A family of engines, such as postgres-family, is shared."""
    return re.compile(rf"\w*?({'|'.join(engines(root))})(?!_family)\w*", re.I)


def one_engine_code(root):
    """Struct fields, functions, enums, types and constants that name one engine and no other."""
    if not engines(root):
        return 0
    named = engine_name(root)
    found = 0
    for name in tracked(root, *SHARED):
        inside = name.split("/src/", 1)[1]
        # A file named after an engine is that engine's own.
        if not name.endswith(".rs") or MAY_NAME_ENGINES.match(name) or FOR_TESTS.search(inside) or named.search(inside):
            continue
        text = (root / name).read_text(encoding="utf-8")
        if not named.search(text):
            continue
        code = rust.mask_tokens(rust.production_source(text), literals=True)
        imported = {local: engine[1].lower() for use in USE.finditer(code)
                    for path, local in rust.import_paths(use[1]) if (engine := named.fullmatch(path[0]))}

        def names_one(part):
            words = re.findall(r"\w+", part)
            return len({imported.get(word) or engine[1].lower() for word in words
                        if (engine := named.fullmatch(word)) or word in imported}) == 1

        for item in ITEM.finditer(code):
            parts = [code[item.start():rust.item_end(code, item.end())]]
            if item[1] == "struct" and parts[0].endswith("}"):
                parts = [part for _, part in rust.comma_separated(parts[0].split("{", 1)[1][:-1])]
            found += sum(map(names_one, parts))
    return found


def engine_lines(root):
    """Lines of code of a single engine in each package that all engines share."""
    if not engines(root):
        return {}
    named, lines = engine_name(root), Counter()
    for name, code in compiled(root).items():
        package, _, inside = name.partition("/src/")
        if not inside or MAY_NAME_ENGINES.match(name):
            continue
        whole_file = named.search(inside)
        code = OWN_TOOLS.sub("", rust.mask_tokens(code, literals=True))
        if whole_file or named.search(code):
            lines[package] += sum(bool(whole_file and line.strip() or named.search(line)) for line in code.splitlines())
    return +lines


def engine_packages(root):
    """Packages of an engine that a shared package depends on, for each manifest. The generated lists pass them on."""
    manifests = {name.removesuffix("/Cargo.toml"): tomllib.loads((root / name).read_text(encoding="utf-8"))
                 for name in tracked(root, "crates") if name.endswith("/Cargo.toml")}
    own = {manifest["package"]["name"] for place, manifest in manifests.items()
           if place.startswith("crates/engines/") and "package" in manifest}
    found = {place: len(own & set(manifest.get("dependencies", {}))) for place, manifest in manifests.items()
             if not MAY_NAME_ENGINES.match(place + "/")}
    return +Counter(found)


def watched_lines(root):
    """The rest of shared files that use the packages of one engine and no other. An upper limit: part of such a file can
    serve every engine."""
    owners = {}
    for name in tracked(root, "crates/engines"):
        if name.endswith("/Cargo.toml") and (package := tomllib.loads((root / name).read_text(encoding="utf-8")).get("package")):
            owners[package["name"].replace("-", "_")] = name.split("/")[2]
    if not owners:
        return 0
    named, used, lines = engine_name(root), re.compile(rf"\b(?:{'|'.join(owners)})\b"), 0
    for name, code in compiled(root).items():
        inside = name.partition("/src/")[2]
        if not inside or MAY_NAME_ENGINES.match(name) or named.search(inside):
            continue
        code = rust.mask_tokens(code, literals=True)
        if len({owners[package] for package in used.findall(code)}) == 1:
            lines += sum(bool(line.strip() and not named.search(line)) for line in code.splitlines())
    return lines


def neutral_names(root):
    """Lines in shared packages that use a name which only one engine needs, though the name doesn't say so."""
    lines = Counter()
    owners = engines(root)
    for name, code in compiled(root).items():
        if not name.startswith("crates/engines/") and not binding_owner(name, owners):
            for line in rust.mask_tokens(code, literals=True).splitlines():
                lines.update({word for word in re.findall(r"\w+", line) if word in NEUTRAL})
    return lines


def engine_texts(root):
    """English texts of shared packages and of the app that name an engine, or that choose their words by the engine."""
    if not (root / ROSTER).is_file():
        return {}
    roster = json.loads((root / ROSTER).read_text(encoding="utf-8"))
    names = ONE_ENGINE_PARTS | {listed["label"] for engine in roster.values() for listed in [engine, *engine["products"]]}
    named = re.compile(rf"(?<!\w)(?:{'|'.join(map(re.escape, sorted(names)))})(?!\w)")
    chosen = re.compile(rf",\s*select\s*,.*?\b(?:{'|'.join(roster)})\s*\{{", re.S)
    found = {"named": set(), "chosen": set()}
    for name in tracked(root, "crates", "app/locales"):
        if not name.endswith("/en.json") or "/locales/" not in name or name.startswith("crates/engines/"):
            continue
        for key, text in json.loads((root / name).read_text(encoding="utf-8")).items():
            words = json.dumps(text, ensure_ascii=False) if key != "_meta" else ""
            found["named"].update([key] if named.search(words) else [])
            found["chosen"].update([key] if chosen.search(words) else [])
    allowed = tomllib.loads((root / BUDGET).read_text(encoding="utf-8")).get("texts-that-may-name-an-engine", {})
    allowed = {key for keys in allowed.values() for key in keys}
    return +Counter({"named": len(found["named"] - allowed), "chosen": len(found["chosen"]),
                     "allowed-for-nothing": len(allowed - found["named"])})


def borrowed_texts(root):
    """Texts in an engine's package that shared code says, or that only another engine says, for each package saying them."""
    names = engines(root)

    def owner(name):
        return next((engine for engine in names if name.startswith(f"crates/engines/{engine}/")), "a family")

    owned = {key: owner(name) for name in tracked(root, "crates/engines") if name.endswith("/en.json") and "/locales/" in name
             for key in json.loads((root / name).read_text(encoding="utf-8")) if key != "_meta"}
    said = defaultdict(set)
    for name, code in compiled(root).items() if owned else ():
        own = owner(name) if name.startswith("crates/engines/") else None
        if own or not MAY_NAME_ENGINES.match(name):
            for _, text in rust.rust_string_literals(code):
                if text in owned:
                    said[text].add((re.split("/(?:src|examples)/", name)[0], own))
    borrowed = Counter()
    for text, places in said.items():
        others = {own for _, own in places if own}
        # What two engines of a family say belongs to the family, whether or not its own code says it too.
        at_home = owned[text] in others or owned[text] == "a family" and len(others) > 1
        borrowed.update(package for package, own in places if own is None or not at_home)
    return borrowed


def one_engine_questions(root):
    """Functions of Core's native traits that one engine answers itself, while every other keeps the default."""
    def functions(blocks, code):
        for block in blocks.finditer(code):
            body = code[block.end():rust.after_balanced(code, block.end(), rust.BRACES, "{")]
            yield from ((block[1], function) for function in FUNCTION.findall(body))

    known = set(engines(root))
    asked, answered = set(), defaultdict(set)
    for name in tracked(root, QUESTIONS) if known else []:
        inside = name.removeprefix(QUESTIONS)
        if not name.endswith(".rs") or FOR_TESTS.search(inside):
            continue
        code = rust.mask_tokens(rust.production_source((root / name).read_text(encoding="utf-8")), literals=True)
        if inside.startswith("/native/"):
            asked.update(functions(TRAIT, code))
            continue
        engine = engine_name(root).search(inside)
        for question in functions(ANSWERS, code):
            answered[question].add(engine[1].lower() if engine else inside)
    return sum(len(owners) == 1 and owners <= known for question, owners in answered.items() if question in asked)


def one_engine_settings(root):
    """Fields of the engine profile and its policies where one engine's value differs from a value all others share."""
    declared = {}
    for name in tracked(root, *SETTINGS):
        code = rust.mask_tokens(rust.production_source((root / name).read_text(encoding="utf-8")), literals=True)
        for struct in re.finditer(r"\bstruct\s+(\w+)\s*\{", code):
            body = code[struct.end():rust.after_balanced(code, struct.end(), rust.BRACES, "{") - 1]
            declared[struct[1]] = {field[1] for _, part in rust.comma_separated(body) if (field := FIELD.match(part))}
    if not declared:
        return 0
    filled = re.compile(rf"(?<!struct )(?<!for )(?<!-> )\b({'|'.join(declared)})\s*\{{")
    values = {}
    for engine in engines(root):
        said = values[engine] = defaultdict(list)
        for name in tracked(root, f"crates/engines/{engine}/portable/src", f"crates/engines/{engine}/knowledge/src"):
            if not name.endswith(".rs") or FOR_TESTS.search(name.split("/src/", 1)[1]):
                continue
            code = rust.production_source((root / name).read_text(encoding="utf-8"))
            syntax = rust.mask_tokens(code, literals=True)
            bodies = [(struct[1], struct.end(), rust.after_balanced(syntax, struct.end(), rust.BRACES, "{") - 1)
                      for struct in filled.finditer(syntax)]
            for struct, begin, end in bodies:
                # A struct inside a struct has its own fields, so its values count there.
                inside = [(start, stop) for _, start, stop in bodies if begin < start and stop < end]
                text = rust.blank_ranges(code, inside)
                for start, part in rust.comma_separated(syntax[begin:end]):
                    field = FIELD.match(part)
                    if field and field[1] in declared[struct]:
                        value = text[begin + start + field.end():begin + start + len(part)] or field[1]
                        said[struct, field[1]].append(re.sub(r"\s+|,(?=\s*[])}])", "", value))
    found = 0
    for field in set().union(*values.values()):
        answers = sorted(Counter(tuple(sorted(said.get(field, ()))) for said in values.values()).values())
        found += len(answers) == 2 and answers[0] == 1 and len(values) > 2
    return found


def listed(pattern):
    """The names in the lists of what is still missing. Each reason there has a list of names."""
    return lambda root: sum(len(re.findall(r'"[\w.-]+"', names)) for path in root.glob(pattern)
                            for names in re.findall(r"&\[([^][]*)\]", path.read_text(encoding="utf-8")))


COUNTS = {"approvals-only-azure-can-measure": said(re.compile(UNMEASURED + r"ONLY_AZURE\b"), "crates/engines"),
          "approvals-without-numbers": said(re.compile(UNMEASURED + r"(?!ONLY_AZURE\b|[a-z_])"), "crates/engines"), "borrowed-texts": borrowed_texts,
          "check-names-as-text": check_names_as_text, "clock-files": clock_files, "credentials-outside-secret": credentials_outside_secret,
          "cut-lists": said(CUT_LIST, "crates", within="Diagnosis for"), "engine-lines": engine_lines, "engine-packages": engine_packages,
          "engine-texts": engine_texts, "guard-lines": guard_lines,
          "name-lookups": said(NAME_LOOKUP, "crates/culprit-workspace", "crates/culprit-native-collector"), "neutral-names": neutral_names,
          "one-engine-code": one_engine_code, "one-engine-questions": one_engine_questions, "one-engine-settings": one_engine_settings,
          "secret-openings": secret_openings, "unnamed-culprits": said(re.compile(r"\bUnnamed\s*\{\s*missing:\s*\|\|"), "crates"),
          "unproven-incidents": listed(UNPROVEN), "unproven-shared-incidents": listed(UNPROVEN_SHARED),
          "unscheduled-incidents": listed(UNSCHEDULED)}


def flat(counts):
    """A count for each package becomes a count of its own, `name package`."""
    return {f"{name} {part}".strip(): count for name, counted in counts.items()
            for part, count in (counted.items() if isinstance(counted, dict) else [("", counted)])}


def tightest(root, loosened):
    """The lowest limit committed for each count, or for a loosened one the lowest since it may go up to that number."""
    if git(root, "rev-parse", "--is-shallow-repository").strip() == "true":
        sys.exit("The budget check needs the full history: fetch with `git fetch --unshallow`.")
    lowest = {}
    # --full-history keeps versions that a merge dropped.
    committed = git(root, "log", "--full-history", "--diff-filter=AM", f"--format=%H:{BUDGET}", "--", BUDGET)
    for version in git(root, "cat-file", "--batch=%%%%", asks=committed).split("%%\n")[1:]:  # No TOML has this line.
        try:
            budget = tomllib.loads(version)
        except tomllib.TOMLDecodeError:
            continue  # That commit failed its own check, and no later one can repair it.
        for name, limit in flat(budget.get("limits", {})).items():
            to = loosened.get(name, {}).get("to")
            if to is None or budget.get("loosened", {}).get(name, {}).get("to") == to:
                lowest[name] = min(limit, lowest.get(name, limit))
    return lowest


def problems(budget, counts, lowest):
    limits, loosened = flat(budget["limits"]), budget.get("loosened", {})
    # A package that isn't listed has a limit of 0.
    packages = {name: 0 for name in limits.keys() | counts.keys() | lowest.keys() if " " in name}
    limits, counts = packages | limits, packages | counts
    for name in sorted(limits.keys() | counts.keys() | lowest.keys() | loosened.keys()):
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
        ceiling = min(lowest.get(name, limit), allowed.get("to", limit))
        if limit > ceiling:
            yield f"{name}: the limit is {limit}, but it was {ceiling} before. Limits only go down."
        elif counts[name] > limit:
            yield f"{name}: {counts[name]} now, and the limit is {limit}."
        elif counts[name] < limit - ROOM.get(name, 0):
            yield f"{name}: down to {counts[name]}. Lower the limit from {limit} to keep the improvement."


def main(root=ROOT):
    budget = tomllib.loads((root / BUDGET).read_text(encoding="utf-8"))
    compiled.cache_clear()
    tracked.cache_clear()
    counts = {name: count(root) for name, count in COUNTS.items()}
    for name, allowed in budget.get("loosened", {}).items():
        print(f"LOOSENED {name}: {allowed.get('reason', 'no reason given')}")
    found = list(problems(budget, flat(counts), tightest(root, budget.get("loosened", {}))))
    totals = {name: sum(count.values()) if isinstance(count, dict) else count for name, count in counts.items()}
    print("\n".join(found) if found else ", ".join(f"{name} {total}" for name, total in totals.items()))
    print(f"Without a limit: {watched_lines(root)} more lines in shared files that use the packages of only one engine.")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())
