#!/usr/bin/env python3
"""Add a real shared check to a scratch copy, count its hand edits and find the forgotten steps that no guard notices.

    python3 -B dev/shared_check_trial.py <scratch folder> [--of new_incident_trial/one_engine [--build]]
    python3 -B dev/shared_check_trial.py --write [new_incident_trial/one_engine]

It runs the guards that need no compiler, and names each step that it didn't try because only a build or a test notices it.
With `--build` it runs those too, for a trial whose steps file has their commands. That takes many minutes. With `--write` it
only writes what these trials, or all, add into this checkout. Lint does that and compiles it, so that none gets out of date.
`shared_check_trial/trial.toml` lists the steps. Each is left out once, and once the work stops halfway. The trial's own
tests are removed first, so only the repo's normal guards can notice. A result that differs from
`shared_check_trial/expected.toml` fails, in either direction: when a gap is closed, its entry has to go.
`--of` does the same for another folder of dev/ with a `trial.toml`. Each of those is a trial, and no list names them.
"""
import argparse
from collections import Counter
from contextlib import contextmanager, suppress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import tomllib
from typing import NamedTuple

from boundary_rust import mask_tokens

ROOT = Path(__file__).resolve().parents[1]
UNNOTICED = "UNNOTICED"
OWN_TESTS = "\n#[cfg(test)]\n"
BUILT = "target/guards"
PYTHON = (sys.executable, "-B")

FAST = {
    "catalog ownership": (*PYTHON, "dev/catalog.py", "ownership", "--check"),
    "stale translations": (*PYTHON, "dev/catalog.py", "stale", "--check"),
    "source catalogs": (*PYTHON, "dev/check-source-catalog.py"),
    "dependency page": (*PYTHON, "dev/dependency_page.py", "--check"),
    "table of reads": (*PYTHON, "dev/declared_reads.py"),
}


class Addition(NamedTuple):
    """What a trial adds: its steps and expected results, the guards that it runs, and what else CI has that may notice a
    forgotten step. The first guard to fail ends a run."""

    what: str
    definition: Path
    guards: dict
    builds: tuple = ("compiler",)

    def expected(self):
        return tomllib.loads((self.definition / "expected.toml").read_text(encoding="utf-8"))


def trials():
    return sorted(found.parent.relative_to(ROOT / "dev").as_posix() for found in (ROOT / "dev").rglob("trial.toml"))


def described(folder, build=False):
    """Its steps file says what a trial adds and what CI has besides. Only some say how to run that."""
    spec = tomllib.loads((definition := ROOT / "dev" / folder).joinpath("trial.toml").read_text(encoding="utf-8"))
    guards, builds = {name: FAST[name] for name in spec["guards"]}, spec["builds"]
    return Addition(spec["what"], definition, guards | builds if build else guards, () if build else tuple(builds))


class TrialError(Exception):
    """The trial can't run, so it says nothing about the guards."""


def copy_checkout(source, target):
    """Copy what git would commit, so build output and ignored files stay behind."""
    listed = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                            cwd=source, check=True, capture_output=True, text=True).stdout
    for name in filter(None, listed.split("\0")):
        path = source / name
        if path.is_symlink() or path.is_file():
            (target / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(path, target / name, follow_symlinks=False)


@contextmanager
def workplace(root, scratch=None):
    """A copy of the checkout to change and compile in BUILT, one at a time. The next one finds no package of Culprit there."""
    (built := root / BUILT).mkdir(parents=True, exist_ok=True)
    with open(built / "in-use", "w") as held, tempfile.TemporaryDirectory(prefix="culprit-copy-", dir=scratch) as folder:
        with suppress(ImportError):  # Windows has no such lock.
            import fcntl
            fcntl.flock(held, fcntl.LOCK_EX)
        copy_checkout(root, tree := Path(folder).resolve() / "tree")
        yield tree
        for package in built.glob("debug/build/culprit-*"):
            shutil.rmtree(package, ignore_errors=True)


def with_line(text, step):
    """Add the step's lines after its anchor, looking only inside the block that `within` opens."""
    lines = text.split("\n")

    def moved(wanted, problem):
        return TrialError(f"step {step['name']}: expected the line {wanted!r} once in {step['file']}{problem}. "
                          "The code around it moved: fix the step in trial.toml")

    def only(wanted, start=0, end=len(lines)):
        found = [index for index in range(start, end) if lines[index] == wanted]
        if not found and (trimmed := wanted.strip()):
            candidates = [index for index in range(start, end) if lines[index].strip() == trimmed]
            if not candidates and step["file"].endswith(".rs"):
                code, target = mask_tokens(text).split("\n"), mask_tokens(wanted).strip()
                candidates = [index for index in range(start, end) if target and code[index].strip() == target]
            elif not candidates and "#" not in wanted and step["file"].endswith((".toml", ".py")):
                candidates = [index for index in range(start, end) if lines[index].split("#", 1)[0].strip() == trimmed]
            if len(candidates) == 1:
                found = candidates
        if len(found) != 1:
            raise moved(wanted, f"{' inside its block' if start else ''}, found it {len(found)} times")
        return found[0]

    start, end = 0, len(lines)
    if "within" in step:
        within = only(step["within"])
        start = within + 1
        indent = " " * (len(lines[within]) - len(lines[within].lstrip()))
        closed = (f"{indent}]", f"{indent}}}")
        end = next((index for index in range(start, end) if lines[index].startswith(closed)), end)
    anchor = only(step["after"], start, end)
    shift = (len(lines[anchor]) - len(lines[anchor].lstrip())) - (len(step["after"]) - len(step["after"].lstrip()))
    inserted = "\n".join(
        "" if not line.strip() else (" " * shift + line if shift >= 0 else line[min(-shift, len(line) - len(line.lstrip())):])
        for line in step["insert"].split("\n")
    ) if shift else step["insert"]
    lines.insert(anchor + 1, inserted)
    return "\n".join(lines)


class Trial:
    """The steps, and the scratch copy they are applied to."""

    def __init__(self, definition, tree):
        spec = tomllib.loads((definition / "trial.toml").read_text(encoding="utf-8"))
        self.owner, self.halfway = spec["owner"], spec["halfway"]
        self.generate = (*PYTHON, *spec["generate"]) if "generate" in spec else ()
        self.steps, self.definition, self.tree = spec["step"], definition, tree
        self.before = {}
        for step in self.steps:
            path = tree / step["file"]
            if path.exists() == ("new" in step):
                raise TrialError(f"step {step['name']}: {step['file']} {'already exists' if 'new' in step else 'is gone'}. "
                                 "Fix the step in trial.toml")
            self.before[step["file"]] = None if "new" in step else path.read_text(encoding="utf-8")

    def files(self, omit=(), own_tests=False):
        """Every file the steps touch, as it reads with some steps left out. None means the file doesn't exist."""
        files = dict(self.before)
        for step in self.steps:
            if step["name"] in omit:
                continue
            text = files[step["file"]]
            if "new" in step:
                text = (self.definition / step["new"]).read_text(encoding="utf-8")
                if not own_tests:
                    text = text.partition(OWN_TESTS)[0]
            elif "messages" in step:
                text = json.dumps(json.loads(text) | step["messages"], indent=2, ensure_ascii=False, sort_keys=True) + "\n"
            else:
                text = with_line(text, step)
            files[step["file"]] = text
        return files

    def has_own_tests(self):
        """A test over everything that is registered can cover the addition too. Then it needs none, and forgets none."""
        return self.files() != self.files(own_tests=True)

    def write(self, files):
        """Leave an unchanged file alone, so Cargo rebuilds only what a step touches."""
        for name, text in files.items():
            path = self.tree / name
            if text is None:
                path.unlink(missing_ok=True)
            elif not path.exists() or path.read_text(encoding="utf-8") != text:
                path.write_text(text, encoding="utf-8")

    def noticed_by(self, guards, omit=(), own_tests=False):
        """Apply the steps, then name the first guard that fails and what it said."""
        if "generate" in omit:
            self.write(self.before)
            run(self.generate, self.tree)
        self.write(self.files(omit, own_tests))
        checks = {"generator": self.generate} | guards if self.generate and "generate" not in omit else guards
        for name, command in checks.items():
            failure = run(command, self.tree)
            if failure:
                return name, failure
        return UNNOTICED, ""


def run(command, tree):
    """What the command printed if it failed, or nothing."""
    # Incremental files fill a disk, and `reason` reads plain text.
    environment = os.environ | {"CARGO_INCREMENTAL": "0", "CARGO_TERM_COLOR": "never"}
    result = subprocess.run(command, cwd=tree, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)
    output = result.stdout.replace(f"{tree}/", "").strip()
    if result.returncode:
        return output or f"exit code {result.returncode}"
    # A filter that finds nothing passes too, and would let every step pass.
    return "it ran no test" if "\nrunning 0 tests\n" in output else ""


def reason(output):
    """The line that says what went wrong: a compiler error, a failed assertion, or the last line."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    for line, following in zip(lines, lines[1:]):
        if line.startswith("error") or " panicked at " in line:
            return (line if line.startswith("error") else following)[:160]
    return lines[-1][:160]


def edits_outside(trial):
    """How many hand edits each other package or folder takes."""
    outside = Counter()
    for step in trial.steps:
        if not step["file"].startswith(trial.owner):
            parts = step["file"].split("/")
            outside["/".join(parts[:2]) if parts[0] == "crates" else parts[0]] += 1
    return outside


def differences(what, expected, edits, outside, results, builds=()):
    """Where the trial disagrees with the expected list."""
    problems = []
    if edits != expected["hand_edits"]:
        problems.append(f"{what} takes {edits} hand edits, but the list says {expected['hand_edits']}")
    for place in sorted(outside.keys() | expected["outside"].keys()):
        listed = expected["outside"].get(place, {"now": 0})["now"]
        if outside[place] != listed:
            problems.append(f"{place} takes {outside[place]} of them, but the list says {listed}")
    listed = expected["noticed_by"]
    for name in sorted(results.keys() ^ listed.keys()):
        problems.append(f"{name}: only in {'the list' if name in listed else 'the trial'}")
    for name, now in results.items():
        was = listed.get(name, now)
        if was == now or now == UNNOTICED and was in builds:
            continue
        problems.append(f"{name}: {was} used to notice this, now nothing does" if now == UNNOTICED else
                        f"{name}: {now} notices this now, but the list says {was}")
    return problems


def trial_run(addition, scratch):
    guards, expected = addition.guards, addition.expected()
    with tempfile.TemporaryDirectory(prefix="culprit-trial-", dir=scratch) as temporary:
        tree = Path(temporary) / "tree"
        copy_checkout(ROOT, tree)
        trial = Trial(addition.definition, tree)
        names = [step["name"] for step in trial.steps if "pinned" not in step]
        files = dict.fromkeys(step["file"] for step in trial.steps)
        outside = edits_outside(trial)
        print(f"{len(trial.steps)} hand edits in {len(files)} files. Outside {trial.owner}:")
        for place, count in outside.items():
            goal = expected["outside"].get(place, {}).get("goal", count)
            print(f"  {count} in {place}{f' (the goal is {goal})' if goal != count else ''}")
        print(*(f"    {name}" for name in files if not name.startswith(trial.owner)), sep="\n", flush=True)

        guard, output = trial.noticed_by(guards, own_tests=True)
        if guard != UNNOTICED:
            raise TrialError(f"with every step in place, {guard} still fails. Fix the trial, or add the edit that "
                             f"{addition.what} now needs to trial.toml:\n{output[-4000:]}")
        results = {}
        print(f"\n{'Left out':20}Noticed by")
        # The messages differ only in the last steps, so the packages that embed them are built once before those.
        halfway = [name for name in names if name not in trial.halfway]
        for name, omit in [*([("own tests", [])] if trial.has_own_tests() else []), ("abandoned halfway", halfway),
                           *((name, [name]) for name in names), *([("generate", ["generate"])] if trial.generate else [])]:
            guard, output = trial.noticed_by(guards, omit)
            results[name] = guard
            if name == "own tests":
                # A guard that asks for the missing tests would answer for every later step too.
                guards = {key: command for key, command in guards.items() if key != guard}
            was = expected["noticed_by"].get(name, UNNOTICED)
            shown = f"left to the build ({was})" if guard == UNNOTICED and was in addition.builds else guard
            print(f"{name:20}{shown}{f': {reason(output)}' if output else ''}", flush=True)
        for step in trial.steps:
            if "pinned" in step:
                print(f"{step['name']:20}not tried: {step['pinned']} fails")
        if left := [name for name, guard in results.items()
                    if guard == UNNOTICED and expected["noticed_by"].get(name) in addition.builds]:
            print(f"\nNot tried, because only a build or a test notices it: {', '.join(left)}")
    return differences(addition.what, expected, len(trial.steps), outside, results, addition.builds)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scratch", type=Path, nargs="?", help="folder for the temporary copy, outside this checkout")
    parser.add_argument("--write", nargs="*", metavar="FOLDER", help="only write what these folders of dev/, or all, add into this checkout")
    parser.add_argument("--of", metavar="FOLDER", default="shared_check_trial", help="add what is described in this folder of dev/ instead")
    parser.add_argument("--build", action="store_true", help="try every step, also with the compiler and the tests")
    options = parser.parse_args()
    for folder in () if options.write is None else options.write or trials():
        trial = Trial(ROOT / "dev" / folder, ROOT)
        trial.write(trial.files(own_tests=True))
        if trial.generate and (failure := run(trial.generate, ROOT)):
            sys.exit(failure)
    if options.write is not None:
        return
    if options.build and options.of == "shared_check_trial":
        parser.error("--build needs --of: only such a trial says how to run its builds")
    addition = described(options.of, options.build)
    if not options.scratch or (scratch := options.scratch.resolve()).is_relative_to(ROOT):
        parser.error("the scratch folder must be outside this checkout")
    scratch.mkdir(parents=True, exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    try:
        problems = trial_run(addition, scratch)
    except TrialError as error:
        sys.exit(f"The trial of {addition.what} can't run: {error}")
    if problems:
        expected = addition.definition.relative_to(ROOT) / "expected.toml"
        sys.exit(f"\nDifferent from {expected}:\n" + "\n".join(f"  {line}" for line in problems))
    print("\nAs expected.")


if __name__ == "__main__":
    main()
