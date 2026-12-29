"""Shared compilation and process checks for owned telemetry correctness fixtures."""
import json
import os
import re
import subprocess
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
BUILD_BUDGET = 1200


def command(arguments, *, timeout=120, **kwargs):
    result = subprocess.run(arguments, cwd=ROOT, check=False, timeout=timeout, **kwargs)
    if result.returncode and result.stdout:
        print(result.stdout, end="" if isinstance(result.stdout, str) else None)
    result.check_returncode()
    return result


def container_name(kind):
    """On a shared machine CULPRIT_FIXTURE_PREFIX says whose container it is. Without it Docker chooses a name."""
    prefix = os.environ.get("CULPRIT_FIXTURE_PREFIX")
    return ["--name", f"{prefix}-{kind}"] if prefix else []


def remove(container):
    """With its data. The image of a server puts that into a volume, which Docker keeps unless somebody asks for it."""
    command(["docker", "rm", "--force", "--volumes", container], timeout=30, stdout=subprocess.DEVNULL)


class Program(NamedTuple):
    """A compiled test program and the folder of its package, where `cargo test` would start it."""
    path: str
    folder: Path


# A folder with programs that dev/shared_tests.py has compiled, here or in another job.
SHARED = "CULPRIT_TEST_PROGRAMS"
SHARED_LIST = "programs.json"
EVERY_TARGET = "every target"
EVERY_PACKAGE = "every package"


def selection(arguments):
    """What a `cargo test` command chooses: its packages, its features and its kinds of programs."""
    chosen, words = {"packages": set(), "excluded": set(), "features": set(), "targets": set()}, iter(arguments)
    for word in words:
        if word == "-p":
            chosen["packages"].add(next(words))
        elif word == "--workspace":
            chosen["packages"].add(EVERY_PACKAGE)
        elif word == "--exclude":
            chosen["excluded"].add(next(words))
        elif word == "--config":
            next(words)  # It changes how the programs are compiled, not which ones.
        elif word == "--features":
            chosen["features"].update(next(words).split(","))
        elif word == "--test":
            chosen["targets"].add(next(words))
        elif word in ("--lib", "--bins"):
            chosen["targets"].add(word.removeprefix("--"))
        else:
            raise ValueError(f"Shared programs don't know what {word} means")
    # A feature without its package belongs to the only one there is.
    owner = next(iter(chosen["packages"])) if len(chosen["packages"]) == 1 else None
    chosen["features"] = {name if "/" in name else f"{owner}/{name}" for name in chosen["features"]}
    chosen["targets"] = chosen["targets"] or {EVERY_TARGET}
    return chosen


def chooses(chosen, package):
    return bool(chosen["packages"] & {package, EVERY_PACKAGE}) and package not in chosen["excluded"]


def shared_programs(folder, arguments):
    """The programs that are already there. One that lacks a feature would leave out tests, and nobody would notice."""
    listed = json.loads((folder / SHARED_LIST).read_text(encoding="utf-8"))
    built, asked = selection(listed["arguments"]), selection(arguments)
    # Who asks for every package also asks for those that the build excluded.
    every = built["excluded"] - asked["excluded"] if EVERY_PACKAGE in asked["packages"] else set()
    lacking = {"packages": {name for name in asked["packages"] | every if not chooses(built, name)},
               **{kind: set() if EVERY_TARGET in built[kind] else asked[kind] - built[kind] for kind in ("features", "targets")}}
    for kind, missing in lacking.items():
        if missing:
            raise RuntimeError(f"The shared test programs were built without these {kind}: {', '.join(sorted(missing))}")
    return {(package, target): Program(str(folder / path), ROOT / home) for package, target, path, home in listed["programs"]}


def test_programs(arguments):
    """Compiles with one Cargo command, unless the programs are shared. Returns them by package and target: "lib", or the
    name of an integration test."""
    if folder := os.environ.get(SHARED):
        return shared_programs(Path(folder).resolve(), arguments)
    build = subprocess.run(["cargo", "test", "--locked", "--no-run", "--message-format=json-render-diagnostics", *arguments],
                           cwd=ROOT, check=True, timeout=BUILD_BUDGET, text=True, stdout=subprocess.PIPE)
    programs = {}
    for artifact in (json.loads(line) for line in build.stdout.splitlines() if line.startswith("{")):
        if artifact["reason"] == "compiler-artifact" and artifact["profile"]["test"] and artifact["executable"]:
            # The ID ends with `folder#0.7.4`, or with `folder#package@0.7.4` when the folder has another name.
            package = re.search(r"([\w-]+)[#@][^#@]+$", artifact["package_id"])[1]
            # The library of a package can have another kind, such as `proc-macro` or `cdylib`.
            named = {"bin", "test", "example", "bench"} & set(artifact["target"]["kind"])
            target = artifact["target"]["name"] if named else "lib"
            if (package, target) in programs:
                raise RuntimeError(f"{package} has two test programs with the name {target}")
            programs[package, target] = Program(artifact["executable"], Path(artifact["manifest_path"]).parent)
    return programs


def test_binary(package, *, integration=None, features=()):
    selection = ["--test", integration] if integration else ["--lib"]
    if features:
        selection += ["--features", ",".join(features)]
    return test_programs(["-p", package, *selection])[package, integration or "lib"].path


def run_test(binary, test, environment):
    result = command([binary, "--ignored", "--exact", test, "--nocapture"], timeout=600, text=True,
                     env={**os.environ, **environment}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(result.stdout, end="")
    if "1 passed; 0 failed" not in result.stdout:
        raise RuntimeError(f"The intended native correctness test did not execute: {test}")
