#!/usr/bin/env python3
"""Add a real shared check to a scratch copy, count its hand edits and find the forgotten steps that no guard notices.

    python3 -B dev/shared_check_trial.py <scratch folder>          only the guards that need no compiler
    python3 -B dev/shared_check_trial.py <scratch folder> --full   also compile, and run the owner's tests

`shared_check_trial/trial.toml` lists the steps. Each is left out once, and once the work stops halfway. The trial's own
tests are removed first, so only the repo's normal guards can notice. A result that differs from
`shared_check_trial/expected.toml` fails, in either direction: when a gap is closed, its entry has to go.
"""
import argparse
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

ROOT = Path(__file__).resolve().parents[1]
TRIAL = ROOT / "dev/shared_check_trial"
UNNOTICED = "UNNOTICED"
OWN_TESTS = "\n#[cfg(test)]\n"
DIGEST = re.compile(r' *"[0-9a-f]{64}",?')
PYTHON = (sys.executable, "-B")

FAST = {
    "catalog ownership": (*PYTHON, "dev/catalog.py", "ownership", "--check"),
    "stale translations": (*PYTHON, "dev/catalog.py", "stale", "--check"),
    "source catalogs": (*PYTHON, "dev/check-source-catalog.py"),
    "dependency page": (*PYTHON, "dev/dependency_page.py", "--check"),
}
# The first guard to fail ends a run, so the slow ones only see what the others missed. The message test comes first:
# a missing message then fails before the packages that embed the messages are rebuilt.
FULL = FAST | {
    "message keys": ("cargo", "test", "--locked", "-p", "culprit-model", "--lib", "every_key_the_code_uses"),
    "compiler": ("cargo", "clippy", "--locked", "-p", "culprit-checks", "-p", "culprit-core", "--lib", "--no-deps", "--",
                 "-D", "warnings"),
    "owner's tests": ("cargo", "test", "--locked", "-p", "culprit-checks", "--lib"),
    "boundaries": (*PYTHON, "dev/check-boundaries.py", "--source-only"),
}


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


def with_line(text, step):
    """Add the step's line after its anchor, looking only inside the list that `within` opens.

    A step without a line to insert stands for a digest to replace: it has to follow the anchor, and stays as it is."""
    lines = text.split("\n")

    def moved(wanted, problem):
        return TrialError(f"step {step['name']}: expected the line {wanted!r} once in {step['file']}{problem}. "
                          "The code around it moved: fix the step in dev/shared_check_trial/trial.toml")

    def only(wanted, start=0, end=len(lines)):
        found = [index for index in range(start, end) if lines[index] == wanted]
        if len(found) != 1:
            raise moved(wanted, f"{' inside its list' if start else ''}, found it {len(found)} times")
        return found[0]

    start, end = 0, len(lines)
    if "within" in step:
        start = only(step["within"]) + 1
        end = next((index for index in range(start, end) if lines[index].startswith("]")), end)
    at = only(step["after"], start, end) + 1
    if "insert" in step:
        lines.insert(at, step["insert"])
    elif not DIGEST.fullmatch("".join(lines[at:at + 1])):
        raise moved(step["after"], ", followed by a digest")
    return "\n".join(lines)


class Trial:
    """The steps, and the scratch copy they are applied to."""

    def __init__(self, definition, tree):
        spec = tomllib.loads((definition / "trial.toml").read_text(encoding="utf-8"))
        self.owner, self.halfway, self.generate = spec["owner"], spec["halfway"], (*PYTHON, *spec["generate"])
        self.steps, self.definition, self.tree = spec["step"], definition, tree
        self.before = {}
        for step in self.steps:
            path = tree / step["file"]
            if path.exists() == ("new" in step):
                raise TrialError(f"step {step['name']}: {step['file']} {'already exists' if 'new' in step else 'is gone'}. "
                                 "Fix the step in dev/shared_check_trial/trial.toml")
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
        checks = guards if "generate" in omit else {"generator": self.generate} | guards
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
    return (output or f"exit code {result.returncode}") if result.returncode else ""


def reason(output):
    """The line that says what went wrong: a compiler error, a failed assertion, or the last line."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    for line, following in zip(lines, lines[1:]):
        if line.startswith("error") or " panicked at " in line:
            return (line if line.startswith("error") else following)[:160]
    return lines[-1][:160]


def left_to_full(was, now, full):
    """The fast run can't judge a step that only a slower guard notices."""
    return now == UNNOTICED and not full and was not in (UNNOTICED, "generator", *FAST)


def differences(expected, edits, results, full):
    """Where the trial disagrees with the expected list."""
    problems = []
    if edits != expected["hand_edits"]:
        problems.append(f"a shared check takes {edits} hand edits, but the list says {expected['hand_edits']}")
    listed = expected["noticed_by"]
    for name in sorted(results.keys() ^ listed.keys()):
        problems.append(f"{name}: only in {'the list' if name in listed else 'the trial'}")
    for name, now in results.items():
        was = listed.get(name, now)
        if was == now or left_to_full(was, now, full):
            continue
        problems.append(f"{name}: {was} used to notice this, now nothing does" if now == UNNOTICED else
                        f"{name}: {now} notices this now, but the list says {was}")
    return problems


def trial_run(scratch, full):
    guards = FULL if full else FAST
    expected = tomllib.loads((TRIAL / "expected.toml").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="shared-check-trial-", dir=scratch) as temporary:
        tree = Path(temporary) / "tree"
        copy_checkout(ROOT, tree)
        trial = Trial(TRIAL, tree)
        names = [step["name"] for step in trial.steps if "pinned" not in step]
        files = dict.fromkeys(step["file"] for step in trial.steps)
        print(f"{len(trial.steps)} hand edits in {len(files)} files. Outside {trial.owner}:")
        print(*(f"  {name}" for name in files if not name.startswith(trial.owner)), sep="\n", flush=True)

        guard, output = trial.noticed_by(guards, own_tests=True)
        if guard != UNNOTICED:
            raise TrialError(f"with every step in place, {guard} still fails. Fix the trial, or add the edit that a check "
                             f"now needs to dev/shared_check_trial/trial.toml:\n{output[-2000:]}")
        results = {}
        print(f"\n{'Left out':20}Noticed by")
        # The messages differ only in the last steps, so the packages that embed them are built once before those.
        halfway = [name for name in names if name not in trial.halfway]
        for name, omit in [("own tests", []), ("abandoned halfway", halfway), *((name, [name]) for name in names),
                           ("generate", ["generate"])]:
            guard, output = trial.noticed_by(guards, omit)
            results[name] = guard
            if name == "own tests":
                # A guard that asks for the missing tests would answer for every later step too.
                guards = {key: command for key, command in guards.items() if key != guard}
            was = expected["noticed_by"].get(name, UNNOTICED)
            shown = f"needs --full ({was})" if left_to_full(was, guard, full) else guard
            print(f"{name:20}{shown}{f': {reason(output)}' if output else ''}", flush=True)
        for step in trial.steps:
            if "pinned" in step:
                print(f"{step['name']:20}not tried: {step['pinned']} fails")
    return differences(expected, len(trial.steps), results, full)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scratch", type=Path, help="folder for the temporary copy, outside this checkout")
    parser.add_argument("--full", action="store_true", help="also compile, and run the owner's tests")
    options = parser.parse_args()
    scratch = options.scratch.resolve()
    if scratch.is_relative_to(ROOT):
        parser.error("the scratch folder must be outside this checkout")
    scratch.mkdir(parents=True, exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    try:
        problems = trial_run(scratch, options.full)
    except TrialError as error:
        sys.exit(f"The trial can't run: {error}")
    if problems:
        sys.exit("\nDifferent from dev/shared_check_trial/expected.toml:\n" + "\n".join(f"  {line}" for line in problems))
    print("\nAs expected." if options.full else "\nAs expected. Steps the list gives to a slower guard need --full.")


if __name__ == "__main__":
    main()
