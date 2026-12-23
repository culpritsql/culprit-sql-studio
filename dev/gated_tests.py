#!/usr/bin/env python3
"""Fails when nobody runs a test: a Rust test behind a Cargo feature that no CI job turns on, or a Python test in
dev/ that no workflow runs.

A feature counts as on when a default or a dependency in this workspace enables it, or when a CI command names it.
A Python test runs when a workflow names its file, or when a file that runs imports its test classes.

    python3 -B dev/gated_tests.py
"""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CFG = re.compile(r"#!?\[cfg\(((?:[^()]|\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))*)\)\]")
FEATURE = re.compile(r'feature\s*=\s*"([^"]+)"')


def gates(path, source):
    """The features that decide whether some test in this file is compiled."""
    in_tests = "test" in path
    for condition in CFG.findall(source):
        if in_tests or re.search(r"\btest\b", FEATURE.sub("", condition)):
            yield from FEATURE.findall(re.sub(r"\bnot\((?:[^()]|\([^()]*\))*\)", "", condition))


def turned_on(packages, commands):
    """Every (package, feature) that is built somewhere, following what each feature enables in turn."""
    features = {package["name"]: package["features"] for package in packages}
    todo = [(name, "default") for name in features]
    todo += [(dependency["name"], feature) for package in packages for dependency in package["dependencies"]
             for feature in dependency["features"]]
    words = set(re.findall(r"[\w-]+", commands))
    todo += [(name, feature) for name, declared in features.items() for feature in declared if feature in words]
    on = set()
    while todo:
        name, feature = todo.pop()
        if (name, feature) in on or feature not in features.get(name, {}):
            continue
        on.add((name, feature))
        for enabled in features[name][feature]:
            other, _, its = enabled.partition("/")
            todo.append((other.rstrip("?"), its) if its else (name, enabled))
    return on


def never_run(packages, sources, commands):
    """(package, feature, file) for each gate that stays closed. `sources` lists (package, path, text)."""
    on = turned_on(packages, commands)
    declared = {package["name"]: package["features"] for package in packages}
    return sorted({(name, feature, path) for name, path, text in sources for feature in gates(path, text)
                   if feature in declared[name] and (name, feature) not in on})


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


def ci_commands(root):
    """What CI runs, without comments: the workflows, and the script they start live databases with."""
    files = [*sorted((root / ".github/workflows").glob("*.yml")), root / "dev/smoke-providers.py"]
    lines = (line for file in files for line in file.read_text(encoding="utf-8").splitlines())
    return "\n".join(line for line in lines if not line.lstrip().startswith("#"))


def main():
    metadata = subprocess.run(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=ROOT,
                              check=True, capture_output=True, encoding="utf-8").stdout
    packages = json.loads(metadata)["packages"]
    sources = []
    for package in packages:
        folder = Path(package["manifest_path"]).parent
        for file in [*folder.glob("src/**/*.rs"), *folder.glob("tests/**/*.rs")]:
            sources.append((package["name"], file.relative_to(folder).as_posix(), file.read_text(encoding="utf-8")))
    commands = ci_commands(ROOT)
    closed = never_run(packages, sources, commands)
    for name, feature, path in closed:
        print(f"{name}: tests in {path} need the feature {feature}, and no CI job turns it on")
    modules = {file.stem: file.read_text(encoding="utf-8") for file in ROOT.glob("dev/test_*.py")}
    forgotten = never_run_python(modules, commands)
    for module, name in forgotten:
        print(f"dev/{module}.py: no workflow runs {name}. Add the file to the Python tooling step in guards.yml")
    if not closed and not forgotten:
        print(f"CI turns on every test feature ({len(sources)} files) and runs every Python test ({len(modules)} files)")
    return bool(closed or forgotten)


if __name__ == "__main__":
    sys.exit(main())
