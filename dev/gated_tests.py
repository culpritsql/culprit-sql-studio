#!/usr/bin/env python3
"""Fails when a pull request leaves a Rust test out without a reason, because no step compiles and selects it, or, for the
short run on Windows, the tests of a module whose code asks for the operating system.

The tests come from the source, with their module path, their cfg conditions and #[ignore]. The steps come from the
workflows. For the live databases, dev/smoke-providers.py itself says what each of its fixtures would run; nothing is
started. The reasons stand in dev/gated_tests.toml. A test that only a later workflow runs needs one too.

    python3 -B dev/gated_tests.py
    python3 -B dev/gated_tests.py FOLDER   # that each test of these compiled programs is in exactly one part of a job

The source doesn't show the names of tests that a macro writes, and a program does.
"""
import ast
import contextlib
import importlib.util
import io
import json
import re
import shlex
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import NamedTuple
from unittest import mock

from boundary_rust import BRACES, BRACKETS, TEST_ATTR, after_balanced, comma_separated, mask_tokens, production_source
from telemetry_fixture import SHARED_LIST

ROOT = Path(__file__).resolve().parent.parent
RUNNER = "dev/smoke-providers.py"
ITEM = re.compile(r"\bmod\s+(\w+)\s*([;{])|\bfn\s+(\w+)|#\s*!?\s*\[|[;{}]")

REASONS = "dev/gated_tests.toml"
CI = ".github/workflows/ci.yml"
SYSTEM = re.compile(r"\bcfg!?\s*\([^\]]*?\b(?:windows|unix|target_os)\b")
WINDOWS = re.compile(r'os: windows-latest\n\s+platform_tests: "([^"]*)"')
# `#[ts_rs::writer]` keeps an item only where the contracts of the interface are written.
WRITER = 'feature = "culprit-typescript/contracts"'
FOR_TESTS = re.compile(r"(?:\b|_)(?:tests?|fixture)(?:\b|_)")


class Test(NamedTuple):
    package: str
    target: str
    name: str
    conditions: tuple = ()
    ignored: bool = False


class Step(NamedTuple):
    """One `cargo test`. No package means the whole workspace, and no target means every target."""
    packages: tuple
    targets: tuple
    features: frozenset
    filters: tuple = ()
    skips: tuple = ()
    ignored: bool = False
    exact: bool = False
    excluded: tuple = ()

    def runs(self, test):
        if self.packages and test.package not in self.packages or test.package in self.excluded:
            return False
        if self.targets and test.target not in self.targets or self.ignored != test.ignored:
            return False
        if self.exact:
            selected = test.name in self.filters
        else:
            selected = not self.filters or any(part in test.name for part in self.filters)
        features = {feature if package == test.package else f"{package}/{feature}" for package, feature in self.features}
        return selected and not any(part in test.name for part in self.skips) \
            and all(True in possible(condition, features) for condition in test.conditions)


def possible(condition, features):
    """The values a cfg condition can have: features are known, everything else depends on the machine."""
    condition = condition.strip()
    if feature := re.fullmatch(r'feature\s*=\s*"([^"]+)"', condition):
        return {feature[1] in features}
    group = re.fullmatch(r"(any|all|not)\s*\((.*)\)", condition, re.S)
    if not group:
        return {True} if condition == "test" else {True, False}
    values = [possible(part, features) for _, part in comma_separated(group[2]) if part.strip()]
    if group[1] == "not":
        return {not value for value in values[0]}
    decisive = group[1] == "any"
    found = {decisive} if any(decisive in value for value in values) else set()
    return found | ({not decisive} if all((not decisive) in value for value in values) else set())


def tests_in(path, name=(), conditions=(), folder=None, body=None):
    """Every (name, conditions, ignored) below this file, following its modules. `body` is that of an inline module."""
    inline = body is not None
    if not inline:
        body = mask_tokens(path.read_text(encoding="utf-8"))
        folder = folder or path.parent
    syntax = mask_tokens(body, literals=True)
    pending, position = [], 0
    while item := ITEM.search(syntax, position):
        position = item.end()
        if item[0].startswith("#"):
            position = after_balanced(syntax, item.end(), BRACKETS, "[")
            contents = body[item.end():position - 1].strip()
            if "!" in item[0]:
                conditions += cfgs([contents])
            else:
                pending.append(contents)
            continue
        found, pending = pending, []
        if item[3]:
            if any(TEST_ATTR.fullmatch(attribute) for attribute in found):
                yield "::".join((*name, item[3])), conditions + cfgs(found), any(a.startswith("ignore") for a in found)
        elif item[2] == "{":
            position = after_balanced(syntax, item.end(), BRACES, "{")
            yield from tests_in(path, (*name, item[1]), conditions + cfgs(found), folder / item[1],
                                body[item.end():position - 1])
        elif item[2]:
            override = next((m[1] for a in found if (m := re.fullmatch(r'path\s*=\s*"([^"]+)"', a))), None)
            child = folder / item[1]
            if override:
                file = ((folder if inline else path.parent) / override).resolve()
                child = file.parent if file.name == "mod.rs" else file.with_suffix("")
            else:
                file = child.with_suffix(".rs") if child.with_suffix(".rs").is_file() else child / "mod.rs"
            yield from tests_in(file, (*name, item[1]), conditions + cfgs(found), child)


def cfgs(attributes):
    found = (WRITER if a == "ts_rs::writer" else m[1] if (m := re.fullmatch(r"cfg\s*\((.*)\)", a, re.S)) else None for a in attributes)
    return tuple(condition for condition in found if condition)


def features_on(packages, roots, requested=(), defaults=True):
    """Every (package, feature) that is on when Cargo builds these packages and their tests."""
    todo = [(root, "default") for root in roots if defaults]
    for name in requested:
        owner, _, feature = name.rpartition("/")
        todo += [(owner, feature)] if owner else [(root, feature) for root in roots]
    on, seen = set(), set()

    def use(name):
        if name in seen or name not in packages:
            return
        seen.add(name)
        for dependency in packages[name]["dependencies"]:
            if not dependency.get("optional") and (dependency.get("kind") != "dev" or name in roots):
                depend(dependency)

    def depend(dependency):
        if dependency.get("uses_default_features", True):
            todo.append((dependency["name"], "default"))
        todo.extend((dependency["name"], feature) for feature in dependency["features"])
        use(dependency["name"])

    for root in roots:
        use(root)
    while todo:
        name, feature = todo.pop()
        if (name, feature) in on or feature not in packages.get(name, {"features": {}})["features"]:
            continue
        on.add((name, feature))
        for enabled in packages[name]["features"][feature]:
            other, _, its = enabled.removeprefix("dep:").partition("/")
            dependencies = [d for d in packages[name]["dependencies"] if other.rstrip("?") in (d["name"], d.get("rename"))]
            if its or enabled.startswith("dep:"):
                for dependency in dependencies:
                    if not other.endswith("?"):
                        depend(dependency)
                    if its:
                        todo.append((dependency["name"], its))
            else:
                todo.append((name, enabled))
    return frozenset(on)


def cargo_test(packages, arguments):
    """The step of one `cargo test` command line."""
    own, _, program = " ".join(arguments).partition(" -- ")
    options, filters, features = {}, [], []
    words = iter(own.split())
    for word in words:
        if word in ("-p", "--package", "--features", "--test", "--exclude", "--config"):
            options.setdefault(word.replace("--package", "-p"), []).append(next(words))
        elif word.startswith("-"):
            options[word] = True
        else:
            filters.append(word)
    skips, words = [], iter(program.split())
    for word in words:
        if word == "--skip":
            skips.append(next(words))
        elif not word.startswith("-"):
            filters.append(word)
    excluded = options.get("--exclude", [])
    chosen = tuple(options.get("-p", ()))
    features = [feature for names in options.get("--features", ()) for feature in names.split(",")]
    roots = chosen or [name for name in packages if name not in excluded]
    targets = [name for name, option in (("lib", "--lib"), ("bin", "--bins")) if option in options] + options.get("--test", [])
    return Step(chosen, tuple(targets),
                features_on(packages, roots, features, "--no-default-features" not in options),
                tuple(filters), tuple(skips), "--ignored" in program, "--exact" in program, tuple(excluded))


def runner_steps(packages, arguments, root=ROOT):
    """What dev/smoke-providers.py starts from its one build for these arguments. It compiles nothing here and starts no server."""
    spec = importlib.util.spec_from_file_location("listed_runner", root / RUNNER)
    runner = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = runner
    spec.loader.exec_module(runner)
    found, features = [], set()

    def compiled(build):
        features.update(cargo_test(packages, build).features)
        return {(package, target): mock.Mock(path=(package, target))
                for flag, package in zip(build, build[1:]) if flag == "-p" for target in ("lib", "all")}

    def record(_, command, **options):
        (package, target), *words = command
        step = cargo_test({}, ["--lib" if target == "lib" else f"--test {target}", "--", *words])
        found.append(step._replace(packages=(package,), features=features))
        return 0, "test result: ok. 1 passed"

    # What a fixture does before its tests. Its tests come from verify(), which runs unchanged.
    before = {"__enter__": lambda self: self, "__exit__": lambda *_: None, "seed": lambda _: None,
              "wait_until_ready": lambda _: None, "environment": lambda _: {}, "receipt_environment": lambda _: {},
              "receipt_directories": lambda self: {role: "" for role, *_ in self.members},
              "require_owned": lambda _: "", "sql": lambda *_, **__: (0, "")}
    fixtures = [kind for kind in vars(runner).values() if isinstance(kind, type) and hasattr(kind, "verify")]
    script = {"IMAGE": "", "verify": lambda *_: found.extend(script_steps(packages, root / "dev/smoke-clickhouse-source.py", ()))}
    with mock.patch.object(runner.Commands, "run", record), mock.patch.object(sys, "argv", [RUNNER, *arguments]), \
            mock.patch.multiple(runner, seed_subscription_failure=lambda _: None, test_programs=compiled,
                                side_by_side=lambda groups, _: [group.run() for group in groups] and [],
                                runpy=mock.Mock(run_path=lambda _: script)), \
            mock.patch.object(runner.postgres_log_rotation, "capture", lambda *_: None), \
            contextlib.redirect_stdout(io.StringIO()), contextlib.ExitStack() as patches:
        for kind in fixtures:
            for name, stand_in in before.items():
                if name in vars(kind):
                    patches.enter_context(mock.patch.object(kind, name, stand_in))
        runner.main()
    return found


def script_steps(packages, script, arguments):
    """Another live script starts one test program for the tests it names in full, or for those that end with an argument."""
    tree = ast.parse(script.read_text(encoding="utf-8"))
    for call in ast.walk(tree):
        if isinstance(call, ast.Call) and getattr(call.func, "id", "") == "test_binary":
            package, = (ast.literal_eval(argument) for argument in call.args)
            options = {keyword.arg: ast.literal_eval(keyword.value) for keyword in call.keywords}
            target = ["--test", options["integration"]] if options.get("integration") else ["--lib"]
            features = ["--features", ",".join(options["features"])] if options.get("features") else []
            names = {node.value for node in ast.walk(tree) if isinstance(node, ast.Constant)
                     and isinstance(node.value, str) and re.fullmatch(r"\w+(::\w+)+", node.value)}
            chosen = {name for name in names if name.rpartition("::")[2] in arguments} or names
            yield cargo_test(packages, ["-p", package, *target, *features, "--", "--ignored", "--exact", *sorted(chosen)])


def workflow_lines(text):
    """The commands of a workflow, one line each, once for every value that its matrix gives them."""
    text = re.sub(r"\s*\\\n\s*", " ", "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#")))
    for line in text.splitlines():
        lines = [line.strip().removeprefix("- ").removeprefix("run:").strip().strip("'\"")]
        for name in dict.fromkeys(re.findall(r"\$\{\{ matrix\.([\w-]+) \}\}", line)):
            values = re.findall(rf"""\b{name}: +(?:"([^"]*)"|'([^']*)'|([^,\s}}]+))""", text)
            lines = [each.replace("${{ matrix.%s }}" % name, "".join(value)) for each in lines for value in values]
        yield from lines


def windows_lines(text):
    """The commands of the platform tests with what they select on Windows."""
    return [line for chosen in WINDOWS.findall(text) for raw in text.splitlines() if "matrix.platform_tests" in raw
            for line in workflow_lines(raw.replace("${{ matrix.platform_tests }}", chosen))]


def steps(packages, lines, root=ROOT):
    """Every `cargo test` that these command lines start, directly or through a script."""
    for line in dict.fromkeys(lines):
        if command := re.search(r"\bcargo test (.*)", line):
            yield cargo_test(packages, shlex.split(command[1]))
        elif command := re.search(r"\bpython3 -B dev/shared_tests\.py run (.*)", line):
            yield cargo_test(packages, shlex.split(command[1]))
        elif command := re.search(r"\bpython3 -B (dev/smoke-[\w-]+\.py)(?! --pull)(.*)", line):
            words = shlex.split(command[2])
            yield from runner_steps(packages, words, root) if command[1] == RUNNER else script_steps(packages, root / command[1], words)


def forgotten(tests, taken, excused):
    """The tests that no step runs and nothing excuses, and the excuses that no longer hold."""
    taken = list(taken)
    idle = {(test.package, test.name) for test in tests if not any(step.runs(test) for step in taken)}
    return sorted(idle - set(excused)), sorted(set(excused) - idle)


def untested_modules(package, tests, taken):
    """The modules of a package whose code asks for the operating system, and with a test that none of these steps runs."""
    taken = [step for step in taken if package["name"] in step.packages]
    idle = {test.name.rpartition("::")[0] + "::" for test in tests if test.package == package["name"]
            and test.target in ("lib", "bin") and not test.ignored and not any(step.runs(test) for step in taken)}
    folder = Path(package["manifest_path"]).parent / "src"
    for file in folder.rglob("*.rs"):
        parts = file.relative_to(folder).with_suffix("").parts
        if not FOR_TESTS.search("/".join(parts)) and SYSTEM.search(production_source(file.read_text(encoding="utf-8"))):
            module = "::".join(part for part in parts if part not in ("lib", "main", "mod"))
            if not taken or any(path.startswith(module and module + "::") for path in idle):
                yield package["name"], module


def not_in_one_part(folder, lines):
    """The tests in the programs of dev/shared_tests.py that none of these command lines runs, or more than one."""
    parts = [step for line in lines if "dev/shared_tests.py run" in line for step in steps({}, [line])]
    for package, target, program, _ in json.loads((folder / SHARED_LIST).read_text(encoding="utf-8"))["programs"]:
        every, ignored = (subprocess.run([folder / program, "--list", "--format", "terse", *only], check=True, text=True,
                                         stdout=subprocess.PIPE).stdout.splitlines() for only in ([], ["--ignored"]))
        if not every:
            yield f"{package} {target}: it has no tests"
        for name in sorted(line.removesuffix(": test") for line in {*every} - {*ignored}):
            if (count := sum(step.runs(Test(package, target, name)) for step in parts)) != 1:
                yield f"{package} {name}: {count} parts of a job in ci.yml run it, and it has to be one"


def main(folder=None):
    if folder:
        problems = list(not_in_one_part(Path(folder), workflow_lines((ROOT / CI).read_text(encoding="utf-8"))))
        print("\n".join(problems) or "Each test of these programs is in one part")
        return bool(problems)
    metadata = subprocess.run(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=ROOT,
                              check=True, capture_output=True, encoding="utf-8").stdout
    packages = {package["name"]: package for package in json.loads(metadata)["packages"]}
    tests = [Test(name, target["name"] if target["kind"] == ["test"] else "bin" if target["kind"] == ["bin"] else "lib", *test)
             for name, package in packages.items() for target in package["targets"] if target["test"]
             for test in tests_in(Path(target["src_path"]))]
    lines, later, windows = [], [], []
    for file in ROOT.glob(".github/workflows/*.yml"):
        text = file.read_text(encoding="utf-8")
        commands = list(workflow_lines(text))
        (lines if re.search(r"^  pull_request:", text, re.M) else later).extend(commands)
        windows += windows_lines(text)
    reasons = {kind: {tuple(name.partition(" ")[::2]) for name in table}
               for kind, table in tomllib.loads((ROOT / REASONS).read_text(encoding="utf-8")).items()}
    now, there = list(steps(packages, lines)), list(steps(packages, windows))
    idle, runs = forgotten(tests, [*now, *steps(packages, later)], reasons["never"])
    waits, runs_now = forgotten(tests, now, reasons["never"] | reasons["scheduled"] | set(idle))
    modules = {module for package in packages.values() for module in untested_modules(package, tests, there)}
    problems = {
        f"no workflow runs it. Let a step select it, or give the reason under [never] in {REASONS}": idle,
        f"only a later workflow runs it. Let ci.yml select it, or give the reason under [scheduled] in {REASONS}": waits,
        "it asks for the operating system, and ci.yml leaves out tests of it on Windows. Let the platform tests select them, "
        f"or give the reason under [windows] in {REASONS}": modules - reasons["windows"],
        f"it is gone or tested by now. Take it out of {REASONS}": {*runs, *runs_now, *reasons["windows"] - modules} - set(idle)}
    for problem, places in problems.items():
        for place in sorted(places):
            print(f"{' '.join(place).strip()}: {problem}")
    if not any(problems.values()):
        print(f"A pull request runs {len(tests) - len(reasons['never'] | reasons['scheduled'])} Rust tests. "
              f"{len(reasons['scheduled'])} run later and {len(reasons['never'])} nowhere")
    return any(problems.values())


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
