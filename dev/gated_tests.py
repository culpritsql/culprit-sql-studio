#!/usr/bin/env python3
"""Fails when no workflow runs a test: a Rust test that no step compiles and selects, or a Python test in dev/.

Rust tests come from the source, with their module path, their cfg conditions and #[ignore]. The steps come from the
workflows. For the live databases, dev/smoke-providers.py itself says what each of its fixtures would run; nothing is
started. A test that CI can't run stands in NOT_RUN with the reason.

    python3 -B dev/gated_tests.py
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
from pathlib import Path
from typing import NamedTuple
from unittest import mock

from boundary_rust import BRACES, BRACKETS, TEST_ATTR, after_balanced, comma_separated, mask_tokens

ROOT = Path(__file__).resolve().parent.parent
RUNNER = "dev/smoke-providers.py"
ITEM = re.compile(r"\bmod\s+(\w+)\s*([;{])|\bfn\s+(\w+)|#\s*!?\s*\[|[;{}]")

# Tests that no workflow runs, and why.
_MSSQL_HOST, _WORKSPACE, _DAY = "culprit-mssql-host", "culprit-workspace", "source_host::tests::startup::simulated_day::"
_CHILD = "another test starts it as a process of its own"
NOT_RUN = {
    ("culprit-workspace", "source_host::tests::startup::real_trouble::a_controlled_wait_is_told_with_the_statement_"
     "that_the_server_recorded_or_with_none"): "It needs somebody who makes the wait on the server, and no script does yet",
    **{("culprit-cli", f"tests::{name}_stack_fixture"): _CHILD for name in ("stalled", "saved_report_small")},
    ("culprit-mssql-provider", "tables::native_tests::temporal::owned_sql2016_temporal_retention_columns_remain_"
     "unsupported_without_erasing_native_roles"): "SQL Server 2016 has no container image",
    ("culprit-mssql-provider", "read::native_tests::stops::a_stopped_read_says_how_it_ended"): "a person names its server",
    (_MSSQL_HOST, "native_captures::mars_census::owned_census_idle_connections_measure_small_medium_"
     "and_require_real_mars_and_foreign_request_witnesses"): "needs a .NET client that downloads a package",
    (_MSSQL_HOST, "native_captures::investigation_cost::every_declared_read_is_sent_through_its_installed_"
     "source"): "dev/measure_investigations.py runs it on a server of its own",
    (_WORKSPACE, "source_host::tests::startup::archive_outage::the_default_queue_covers_more_than_an_hour_without_"
     "an_archive"): "collects more than 8,000 captures",
    (_WORKSPACE, _DAY + "a_whole_day_with_refused_reads_and_without_a_warehouse_for_two_hours_publishes_"
     "everything"): "takes about an hour",
    (_WORKSPACE, _DAY + "a_slow_and_then_a_missing_archive_needs_no_operator"): "takes more than ten minutes",
    (_WORKSPACE, _DAY + "a_pool_that_is_full_for_hours_needs_no_operator_and_comes_back"): "takes more than ten minutes",
    (_WORKSPACE, "collected_evidence::vendor_conformance::export_vendor_field_conformance_from_canonical_original_"
     "evidence"): "writes a file for a person who asks for it",
}


class Test(NamedTuple):
    package: str
    target: str
    name: str
    conditions: tuple = ()
    ignored: bool = False


class Step(NamedTuple):
    """One `cargo test`. No package means the whole workspace, and no target means every target."""
    packages: tuple
    target: str | None
    features: frozenset
    filters: tuple = ()
    skips: tuple = ()
    ignored: bool = False
    exact: bool = False
    excluded: tuple = ()

    def runs(self, test):
        if self.packages and test.package not in self.packages or test.package in self.excluded:
            return False
        if self.target not in (None, test.target) or self.ignored != test.ignored:
            return False
        if self.exact:
            selected = test.name in self.filters
        else:
            selected = not self.filters or any(part in test.name for part in self.filters)
        features = {feature for package, feature in self.features if package == test.package}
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
    return tuple(m[1] for a in attributes if (m := re.fullmatch(r"cfg\s*\((.*)\)", a, re.S)))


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
        if word in ("-p", "--package", "--features", "--test", "--exclude"):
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
    return Step(chosen, "lib" if "--lib" in options else options.get("--test", [None])[0],
                features_on(packages, roots, features, "--no-default-features" not in options),
                tuple(filters), tuple(skips), "--ignored" in program, "--exact" in program, tuple(excluded))


def runner_commands(arguments, root=ROOT):
    """The `cargo test` commands of dev/smoke-providers.py for these arguments. It starts no server and no test."""
    spec = importlib.util.spec_from_file_location("listed_runner", root / RUNNER)
    runner = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = runner
    spec.loader.exec_module(runner)
    found = []

    def record(_, command, **options):
        if command[:2] != ["cargo", "test"]:
            raise RuntimeError(f"listing the tests of {arguments} would run {command[:3]}")
        found.append(command[2:])
        return 0, "test result: ok. 1 passed"

    # What a fixture does before its tests. Its tests come from verify(), which runs unchanged.
    before = {"__enter__": lambda self: self, "__exit__": lambda *_: None, "seed": lambda _: None,
              "wait_until_ready": lambda _: None, "environment": lambda _: {}, "receipt_environment": lambda _: {},
              "receipt_directories": lambda self: {role: "" for role, *_ in self.members},
              "require_owned": lambda _: "", "sql": lambda *_, **__: (0, "")}
    fixtures = [kind for kind in vars(runner).values() if isinstance(kind, type) and hasattr(kind, "verify")]
    with mock.patch.object(runner.Commands, "run", record), mock.patch.object(sys, "argv", [RUNNER, *arguments]), \
            contextlib.redirect_stdout(io.StringIO()), contextlib.ExitStack() as patches:
        patches.enter_context(mock.patch.object(runner, "seed_subscription_failure", lambda _: None))
        patches.enter_context(mock.patch.object(runner.postgres_log_rotation, "capture", lambda *_: None))
        for kind in fixtures:
            for name, stand_in in before.items():
                if name in vars(kind):
                    patches.enter_context(mock.patch.object(kind, name, stand_in))
        runner.main()
    return found


def script_commands(source):
    """The `cargo test` commands of another live script: one test program, and the tests it names in full."""
    tree = ast.parse(source)
    for call in ast.walk(tree):
        if isinstance(call, ast.Call) and getattr(call.func, "id", "") == "test_binary":
            package, = (ast.literal_eval(argument) for argument in call.args)
            options = {keyword.arg: ast.literal_eval(keyword.value) for keyword in call.keywords}
            target = ["--test", options["integration"]] if options.get("integration") else ["--lib"]
            features = ["--features", ",".join(options["features"])] if options.get("features") else []
            names = {node.value for node in ast.walk(tree) if isinstance(node, ast.Constant)
                     and isinstance(node.value, str) and re.fullmatch(r"\w+(::\w+)+", node.value)}
            yield ["-p", package, *target, *features, "--", "--ignored", "--exact", *sorted(names)]


def workflow_lines(text):
    """The commands of a workflow, one line each, once for every value that its matrix gives them."""
    text = re.sub(r"\s*\\\n\s*", " ", "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#")))
    for line in text.splitlines():
        lines = [line.strip().removeprefix("- ").removeprefix("run:").strip().strip("'\"")]
        for name in dict.fromkeys(re.findall(r"\$\{\{ matrix\.([\w-]+) \}\}", line)):
            values = re.findall(rf"""\b{name}: +(?:"([^"]*)"|'([^']*)'|([^,\s}}]+))""", text)
            lines = [each.replace("${{ matrix.%s }}" % name, "".join(value)) for each in lines for value in values]
        yield from lines


def steps(packages, lines, root=ROOT):
    """Every `cargo test` that these command lines start, directly or through a script."""
    for line in dict.fromkeys(lines):
        if command := re.search(r"\bcargo test (.*)", line):
            yield cargo_test(packages, shlex.split(command[1]))
        elif command := re.search(r"\bpython3 -B (dev/smoke-[\w-]+\.py)(.*)", line):
            if command[1] == RUNNER:
                commands = runner_commands(shlex.split(command[2]), root)
            else:
                commands = script_commands((root / command[1]).read_text(encoding="utf-8"))
            yield from (cargo_test(packages, arguments) for arguments in commands)


def forgotten(tests, taken, excused):
    """The tests that no step runs and nothing excuses, and the excuses that no longer hold."""
    taken = list(taken)
    idle = {(test.package, test.name) for test in tests if not any(step.runs(test) for step in taken)}
    return sorted(idle - set(excused)), sorted(set(excused) - idle)


def never_run_python(files, commands):
    """The (module, test class) pairs that no workflow runs. `files` maps each test module to its text."""
    classes = {module: re.findall(r"^class (\w+)\(unittest\.", text, re.M) for module, text in files.items()}
    ran = {(module, name) for module in files if f"{module}.py" in commands for name in classes[module]}
    todo = list(dict.fromkeys(module for module, _ in ran))
    while todo:
        for module, names in re.findall(r"^from (\w+) import (\([^)]*\)|.*)", files[todo.pop()], re.M):
            found = {(module, name) for name in classes.get(module, ()) if re.search(rf"\b{name}\b", names)} - ran
            ran |= found
            todo += {module for module, _ in found}
    return sorted((module, name) for module in files for name in classes[module] if (module, name) not in ran)


def main():
    metadata = subprocess.run(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=ROOT,
                              check=True, capture_output=True, encoding="utf-8").stdout
    packages = {package["name"]: package for package in json.loads(metadata)["packages"]}
    tests = [Test(name, target["name"] if target["kind"] == ["test"] else "bin" if target["kind"] == ["bin"] else "lib", *test)
             for name, package in packages.items() for target in package["targets"] if target["test"]
             for test in tests_in(Path(target["src_path"]))]
    workflows = [file.read_text(encoding="utf-8") for file in sorted(ROOT.glob(".github/workflows/*.yml"))]
    lines = [line for text in workflows for line in workflow_lines(text)]
    idle, stale = forgotten(tests, steps(packages, lines), NOT_RUN)
    for package, name in idle:
        print(f"{package}: no workflow runs {name}. Let a step select it, or give the reason in dev/gated_tests.py")
    for package, name in stale:
        print(f"{package}: {name} is gone or runs now. Take it out of NOT_RUN in dev/gated_tests.py")
    modules = {file.stem: file.read_text(encoding="utf-8") for file in ROOT.glob("dev/test_*.py")}
    unnamed = never_run_python(modules, "\n".join(lines))
    for module, name in unnamed:
        print(f"dev/{module}.py: no workflow runs {name}. Add the file to the Python tooling step in guards.yml")
    if not (idle or stale or unnamed):
        print(f"The workflows run {len(tests) - len(NOT_RUN)} Rust tests and every Python test ({len(modules)} files); "
              f"{len(NOT_RUN)} Rust tests can't run there")
    return bool(idle or stale or unnamed)


if __name__ == "__main__":
    sys.exit(main())
