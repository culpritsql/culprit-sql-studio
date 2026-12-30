#!/usr/bin/env python3
"""Checks that each package compiles alone. In a build of the workspace, another package can turn on a feature that this
one needs and forgot to ask for.

    python3 -B dev/packages_alone.py [--lists FOLDER] [--write FILE] [--minutes 9] [--pull-request] [--all]

The lints compile every package with the current code of all others. So a package that compiled alone can only stop doing
so when something changes that sets the two builds apart. The key of a check is made of that:

- the files of the package itself
- the code of our other packages behind a feature that is on in one build and off in the other
- the packages of others that have different features in the two builds, with their versions
- the command, the version of Rust, its flags, and this script

What passed with a key isn't compiled again. Before a release everything is, because three things stay unseen, each in a
package whose own files don't change:
- Code behind `not(feature)` can break when something without a feature changes in a package below it.
- A build script can read other files than Rust, and make something else of them for other features.
- With a `*` import, a name can pass from an item that is always there to one behind a feature.

Cargo's `feature-unification = "package"` promises the same in one build. Cargo 1.100.1 still gives most packages
dependencies with features that others turned on (rust-lang/cargo#16529), so it would miss what this looks for.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from functools import cache
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from typing import NamedTuple

import boundary_rust as rust

ROOT = Path(__file__).resolve().parent.parent
# Cargo builds one package at a time in a target folder, and most of that time only one core works.
LANES = 3
# Somebody can build it with the engines of their choice.
PROVIDERS = "culprit-provider-roster"
# It needs the built interface and the libraries of its system. No other package uses it, and the lints compile it.
APP = "culprit-app"
FEATURE = re.compile(r'\bfeature\s*=\s*(?:"([^"]+)"|\$\w+)|\bCARGO_FEATURE_(\w+)')
SYSTEM = re.compile(r'"[^"]*"|\$\w+|\b(?:any|all|not|test|feature|unix|windows|debug_assertions|doc|target_\w+)\b')
# A build script sets any other name, from the features that it asks for. This one is never set without that feature.
SCRIPTED = {"culprit_browser_catalog": "browser-catalog"}
ELSEWHERE = re.compile(r'(?:#\s*\[\s*path\s*=|\binclude!\s*\()\s*"([^"]+\.rs)"')
MODULE = re.compile(r"\bmod\s+(\w+)\s*;")


def digest(*parts):
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:20]


class Switch(NamedTuple):
    features: frozenset
    exported: bool  # Possibly in a macro. Then the features of the package that uses it count.
    code: str
    files: tuple


class Unit(NamedTuple):
    package: str
    features: frozenset
    same: str  # Equal for what Cargo compiles only once in a target folder.


class Tree:
    """The packages of a checkout, and what Cargo would compile for each of them alone and for all together."""

    def __init__(self, root):
        self.root = root
        listed = self.output("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard").split("\0")
        self.files = [name for name in sorted(listed) if (root / name).is_file()]
        packages = json.loads(self.output("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"))["packages"]
        self.features = {package["name"]: package["features"] for package in packages}
        self.folders = {package["name"]: Path(package["manifest_path"]).parent.relative_to(root).as_posix() for package in packages}
        self.names = {folder: name for name, folder in self.folders.items()}
        self.own = {name: [] for name in self.folders}
        for file in self.files:
            if owner := next((self.names[folder.as_posix()] for folder in Path(file).parents if folder.as_posix() in self.names), None):
                self.own[owner].append(file)
        builds = [*(["-p", name] for name in sorted(self.folders.keys() - {APP})),
                  *(["-p", PROVIDERS, "--no-default-features", "--features", engine]
                    for engine in self.features.get(PROVIDERS, {}).get("all-engines", []))]
        # What the tests depend on can hide a missing feature too.
        self.checks = {" ".join(build): build for simple in builds for build in (simple, [*simple, "--all-targets"])}
        with ThreadPoolExecutor(os.cpu_count()) as pool:
            together, *alone = pool.map(self.units, [["--workspace", "--all-targets"], *self.checks.values()])
        self.alone = dict(zip(self.checks, alone))
        self.together = {}
        for unit in together:
            self.together[unit.package] = self.together.get(unit.package, frozenset()) | unit.features

    def output(self, *command):
        done = subprocess.run(command, cwd=self.root, env={**os.environ, "RUSTC_BOOTSTRAP": "1"}, capture_output=True, encoding="utf-8")
        return done.stdout if not done.returncode else sys.exit(done.stderr)

    def units(self, build):
        graph = json.loads(self.output("cargo", "check", "--locked", *build, "--unit-graph", "-Zunstable-options"))["units"]

        @cache
        def same(index):
            unit = graph[index]
            return digest(json.dumps([unit["pkg_id"], unit["target"], unit["mode"], unit["features"]]),
                          *sorted(same(below["index"]) for below in unit["dependencies"]))
        return {Unit(self.package(unit["pkg_id"]), frozenset(unit["features"]), same(index)) for index, unit in enumerate(graph)}

    @cache
    def package(self, identity):
        """The name of a package of ours. For one of others the version too, and its files if we have them here."""
        source, _, version = identity.partition("#")
        if not source.startswith("path+"):
            return identity
        folder = Path(source.removeprefix("path+file://")).relative_to(self.root).as_posix()
        return self.names.get(folder) or f"{folder}#{version} {self.contents(self.below(folder))}"

    def below(self, folder):
        return tuple(file for file in self.files if file.startswith(f"{folder}/"))

    @cache
    def text(self, file):
        return (self.root / file).read_text(encoding="utf-8")

    @cache
    def contents(self, files):
        return digest(*(f"{file} {hashlib.sha256((self.root / file).read_bytes()).hexdigest()}" for file in files))

    @cache
    def sources(self, name, tests=False):
        """Its manifest and its Rust files, with those that it takes from another folder."""
        left_out = () if tests else tuple(f"{self.folders[name]}/{part}/" for part in ("tests", "examples", "benches"))
        found = [file for file in self.own[name] if file.endswith((".rs", ".toml")) and not file.startswith(left_out)]
        for file in found:
            for place in ELSEWHERE.findall(self.text(file)):
                found += sorted({other for other in self.module(self.place(file, place)) if other.endswith(".rs")} - set(found))
        return tuple(found)

    def place(self, file, path):
        """The file that a `#[path]` means. Each module around it that has no file of its own counts as a folder."""
        places = (os.path.normpath(Path(file).parent / ("inline/" * depth) / path) for depth in range(4))
        return next((place for place in places if (self.root / place).is_file()), None) or sys.exit(f"{file} names {path}, which isn't there")

    def module(self, file):
        """The file of a module, and those of the modules in it."""
        folder = re.sub(r"(/mod)?\.rs$", "/", file)
        return [other for other in self.files if other == file or other.startswith(folder)]

    def modules(self, file, start, end, code):
        """The files of the modules that a piece of code names."""
        folder, path = Path(file).parent, Path(file)
        for found in MODULE.finditer(code, start, end):
            if place := rust.PATH_ATTR.search(code[:found.start()]):
                yield from self.module(self.place(file, place[1]))
                continue
            base = folder if path.name in ("lib.rs", "main.rs", "mod.rs") else path.with_suffix("")
            # Inside a module without a file of its own, the folder is another one.
            yield from self.module(f"{base}/{found[1]}.rs") or [other for other in self.below(folder.as_posix()) if f"/{found[1]}" in other]

    def features_in(self, name, condition):
        """The features that decide it. A macro can fill in any of the package, and a build script those that it asks for."""
        script = f"{self.folders[name]}/build.rs"
        for other in set(re.findall(r"[a-z]\w+", SYSTEM.sub("", FEATURE.sub("", condition)))):
            condition += f' feature = "{SCRIPTED[other]}"' if other in SCRIPTED else self.text(script) if script in self.files else ""
        found = {plain or script.lower().replace("_", "-") for plain, script in FEATURE.findall(condition)}
        return frozenset(self.features[name] if "" in found else found)

    @cache
    def switches(self, name):
        """All code of a package behind a feature. That of a module includes its files."""
        found = []
        for file in self.sources(name):
            raw = self.text(file)
            if not file.endswith(".rs") or not re.search(r"\bcfg|CARGO_FEATURE_", raw):
                continue
            code, syntax, exported = rust.mask_tokens(raw), rust.mask_tokens(raw, literals=True), "#[macro_export]" in raw
            attributes = []
            for attribute in rust.ATTR.finditer(syntax):
                start, end = attribute.start(), rust.after_balanced(syntax, attribute.end(), rust.BRACKETS, "[")
                condition = re.match(r"cfg(_attr)?\s*\((.*)\)\s*\]", code[attribute.end():end], re.S)
                attributes.append(range(start, end))
                if condition and (features := self.features_in(name, next(rust.comma_separated(condition[2]))[1] if condition[1] else condition[2])):
                    start, end = (0, len(code)) if attribute[1] else (start, rust.item_end(syntax, end))
                    found.append(Switch(features, exported, " ".join(code[start:end].split()), tuple(sorted(set(self.modules(file, start, end, code))))))
            # `cfg!(feature = "…")`, and what a build script asks for.
            found += (Switch(self.features_in(name, other[0]), exported, " ".join(code.split()), ()) for other in FEATURE.finditer(code)
                      if not any(other.start() in attribute for attribute in attributes))
        return found

    @cache
    def difference(self, name, changed, changed_anywhere):
        """What sets a package here apart from the same package in the workspace."""
        return digest(*(f"{switch.code} {self.contents(switch.files)}" for switch in self.switches(name)
                        if switch.features & (changed_anywhere if switch.exported else changed)))

    def keys(self):
        """For each check its key, and a digest of the package's own files."""
        ours = {check: sorted({unit[:2] for unit in units if unit.package in self.own}, key=str) for check, units in self.alone.items()}
        files = {check: [self.contents(self.sources(build[1], tests="--all-targets" in build))] for check, build in self.checks.items()}
        # A user can build a package without a feature that it has alone, and with others. Code that such a combination
        # breaks fails neither alone nor in the workspace. So one check of a user has to know all files of the package.
        for name, features in {pair for pairs in ours.values() for pair in pairs}:
            asked = frozenset().union(*(switch.features for switch in self.switches(name)))
            alone = next((features for package, features in ours.get(f"-p {name}", ()) if package == name), frozenset())
            if asked & (features ^ self.together[name]) and asked & alone - features:
                user = min((check for check in ours if (name, features) in ours[check]), key=lambda check: (len(self.alone[check]), check))
                files[user].append(self.contents(self.sources(name)))
        how = self.output("rustc", "-vV") + os.environ.get("RUSTFLAGS", "") + self.contents(self.below(".cargo")) + Path(__file__).read_text(encoding="utf-8")
        found = {}
        for check, units in self.alone.items():
            name = self.checks[check][1]
            changed = {unit: unit.features ^ self.together[unit.package] for unit in units}
            anywhere = frozenset().union(*(changed[unit] for unit in units if unit.package in self.own))
            parts = {f"{unit.package} {sorted(unit.features if unit.package == name else changed[unit])}" for unit in units
                     if unit.package == name or unit.package not in self.own and changed[unit]}
            parts |= {self.difference(unit.package, changed[unit], anywhere) for unit in units if unit.package in self.own and unit.package != name}
            found[check] = digest(how, check, *sorted(parts), files[check][0], *sorted(files[check][1:])), files[check][0]
        return found

    def missing(self, check, output):
        """Which package lacks which feature, as far as the compiler or the two builds tell."""
        lacks = {}
        for unit in self.alone[check]:
            if features := self.together[unit.package] - unit.features - {"default"}:
                lacks.setdefault(re.sub(r".*#(.*)@.*|.*?([^/]*)#.*", r"\1\2", unit.package), set()).update(features)
        for note in re.findall(r"configured out\n(.*?)\n\s*\n", output + "\n\n", re.S):
            for name, files in self.own.items():
                named = {feature for feature, _ in FEATURE.findall(note)} & lacks.get(name, set())
                if named and any(f"--> {file}:" in note for file in files):
                    return f" There, {name} lacks {', '.join(sorted(named))}."
        errors = re.sub(r"^ +(?:Checking|Compiling) .*", "", output, flags=re.M)
        named = [name for name in sorted(lacks) if re.search(rf"\b{re.sub('[-_]', '[-_]', name)}\b", errors)]
        return f" There, {'; '.join(f'{name} lacks ' + ', '.join(sorted(lacks[name])) for name in named)}." if named else ""


class Run:
    """Compiles what no list has as proven, in the target folders side by side, until the time is up."""

    def __init__(self, tree, options):
        self.tree, self.options, self.keys, self.lock = tree, options, tree.keys(), threading.Lock()
        lists = {file: json.loads(file.read_text()) for file in (options.lists.rglob("*.json") if options.lists else ())}
        self.earlier = {key: own for found in lists.values() for key, own in found["proven"].items()}
        self.left = {check for check, (key, _) in self.keys.items() if options.all or key not in self.earlier}
        self.proven = {key: own for check, (key, own) in self.keys.items() if check not in self.left}
        # Otherwise a push that repairs nothing could run out of time before it gets there, and pass.
        self.first = {check for found in lists.values() for check in found["broken"]}
        faults = {check: fault for file, found in lists.items() if file.parent.name == "main"
                  for check, fault in found["broken"].items() if check in self.left}
        # A pull request doesn't answer for what main has broken. On main a fault stays one until the package compiles.
        self.on_main, self.broken = (faults, {}) if options.pull_request else ({}, faults)
        self.excused = {check for check, fault in self.on_main.items() if fault["key"] == self.keys[check][0]}
        self.left -= self.excused
        self.save()
        print(f"{len(self.left)} of {len(self.keys)} checks to do", flush=True)
        self.end = time.monotonic() + options.minutes * 60
        with ThreadPoolExecutor(LANES) as pool:
            list(pool.map(self.lane, range(LANES)))

    def lane(self, number):
        built = set()
        while time.monotonic() < self.end:
            with self.lock:
                if not self.left:
                    return
                # After what failed the last time come the packages that changed, and then what takes the least here.
                check = min(self.left, key=lambda check: (check not in self.first, self.keys[check][1] in self.earlier.values(),
                                                          len(self.tree.alone[check] - built), check))
                self.left.remove(check)
            start = time.monotonic()
            try:
                done = subprocess.run([*self.command(check), "--target-dir", f"target/alone-{number + 1}", "--color=never"], cwd=self.tree.root,
                                      encoding="utf-8", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=max(self.end - start, 1))
            except subprocess.TimeoutExpired:
                with self.lock:
                    self.left.add(check)
                return
            built |= self.tree.alone[check]
            with self.lock:
                self.broken.pop(check, None)
                if done.returncode:
                    self.judge(check, done.stdout)
                else:
                    self.proven.update([self.keys[check]])
                    print(f"{check[3:]} compiles alone ({time.monotonic() - start:.0f} s)", flush=True)
                self.save()

    def command(self, check):
        return ["cargo", "check", "--locked", *self.tree.checks[check]]

    def judge(self, check, output):
        errors = sorted(set(re.findall(r"^error(?!: could not compile).*", output, re.M)))
        if check in self.on_main and errors and set(errors) <= set(self.on_main[check]["errors"]):
            self.excused.add(check)
            return
        self.broken[check] = {"key": self.keys[check][0], "errors": errors}
        missed = " Main has proven this very key, so the key misses something: see dev/packages_alone.py." if self.keys[check][0] in self.earlier else ""
        print(f"{output}\n::error::{check[3:]} doesn't compile alone.{self.tree.missing(check, output)} "
              f"Repeat it with: {' '.join(self.command(check))}{missed}", flush=True)

    def save(self):
        """After each check, because a push can end the run of the one before it."""
        if self.options.write:
            unfinished = self.options.write.with_suffix(".new")
            unfinished.write_text(json.dumps({"proven": self.proven, "broken": self.broken}, indent=1))
            unfinished.replace(self.options.write)

    def summary(self):
        lines = [f"{title}: {', '.join(check[3:] for check in sorted(checks))}" for title, checks in (
            (f"{len(self.broken)} don't compile alone", self.broken), ("Already broken on main, and not by this pull request", self.excused),
            (f"There was no time for {len(self.left)}. The next push goes on with them, and main does the rest", self.left)) if checks]
        return lines or [f"All {len(self.keys)} checks are proven. Nothing is left"]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lists", type=Path, help="the folder where proven_packages.sh puts the lists of earlier runs")
    parser.add_argument("--write", type=Path, help="where the list of this run goes")
    parser.add_argument("--minutes", type=float, default=1000, help="how long to compile at most")
    parser.add_argument("--pull-request", action="store_true", help="don't fail for what is broken on main")
    parser.add_argument("--all", action="store_true", help="compile what is proven too, as before a release")
    run = Run(Tree(ROOT), parser.parse_args())
    lines = run.summary()
    print("\n".join(f"::warning::{line}" if run.left or run.excused else line for line in lines))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as file:
            file.write("\n\n".join(lines) + "\n")
    return bool(run.broken)


if __name__ == "__main__":
    sys.exit(main())
