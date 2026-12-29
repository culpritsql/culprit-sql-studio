#!/usr/bin/env python3
"""Checks that each package compiles alone. In a build of the workspace, another package can turn on a feature that this
one needs and forgot to ask for. It takes an hour, so full-suite.yml runs it before a release.

    python3 -B dev/packages_alone.py [package ...]

Cargo's `feature-unification = "package"` promises the same in one build. Cargo 1.100.1 still gives most packages
dependencies with features that others turned on (rust-lang/cargo#16529), so it would miss what this looks for.
"""
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Cargo builds one package at a time in a target folder, and most of that time only one core works.
LANES = 3
# Somebody can build it with the engines of their choice.
PROVIDERS = "culprit-provider-roster"


def check(lane, names):
    """The packages of a lane that fail. A name can be followed by features."""
    failed = []
    for name in names:
        # First without the tests: what they depend on can hide a missing feature too.
        for tests in ([], ["--all-targets"]):
            command = ["cargo", "check", "--locked", "--target-dir", f"target/alone-{lane + 1}", "-p", *name.split(), *tests]
            done = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8")
            if done.returncode:
                failed.append(name)
                print(f"{' '.join(command)}\n{done.stdout}", flush=True)
                break
        else:
            print(f"{name} compiles alone", flush=True)
    return failed


def main():
    metadata = subprocess.run(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=ROOT, check=True,
                              capture_output=True, encoding="utf-8").stdout
    packages = {package["name"]: package for package in json.loads(metadata)["packages"]}
    engines = packages[PROVIDERS]["features"]["all-engines"]
    # The desktop app needs the built interface and its system's libraries. No other package uses it, and ci.yml lints it.
    names = sys.argv[1:] or [*sorted(packages.keys() - {"culprit-app"}),
                             *(f"{PROVIDERS} --no-default-features --features {engine}" for engine in engines)]
    with ThreadPoolExecutor(LANES) as pool:
        failed = sum(pool.map(check, range(LANES), (names[lane::LANES] for lane in range(LANES))), [])
    print(f"::error::Packages that don't compile when built alone: {', '.join(sorted(failed))}" if failed
          else f"All {len(names)} packages and choices of an engine compile alone")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
