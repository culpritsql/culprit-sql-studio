#!/usr/bin/env python3
"""Does the owner notice when one of its rules changes?

Flips one comparison or constant at a time and runs only that package's own tests. A change that no test notices is
printed. This is a report: it fails only when it can't measure. Your files are copied first and never edited.

    python3 -B dev/rule_mutation.py --since origin/main               # rules on lines changed since a commit
    python3 -B dev/rule_mutation.py --package culprit-checks          # a random sample of one package's rules
"""
import argparse
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
# The packages that decide rules. Everything else carries or shows them.
OWNERS = ("crates/culprit-checks", "crates/culprit-check-kit", "crates/culprit-plans", "crates/engines/*/knowledge")
FLIPS = ((" >= ", " < "), (" <= ", " > "), (" > ", " <= "), (" < ", " >= "), (" == ", " != "), (" != ", " == "),
         (" && ", " || "), (" || ", " && "), (".is_some()", ".is_none()"), (".is_none()", ".is_some()"))
CONSTANT = re.compile(r"\s*(?:pub(?:\([a-z]+\))? )?const \w+: (?:f64|u32|u64|i64|usize) = ([\d_]+(?:\.[\d_]+)?)")
NOT_A_RULE = ("//", "#", "use ", "where", "impl", "assert", "debug_assert")
TESTS_BEGIN = re.compile(r"^\s*#\[cfg\((?:all\()?test\b")
TEST_MODULE = re.compile(r"^(?:pub(?:\([a-z]+\))? )?mod \w+ \{$")
ITEM_ENDS = re.compile(r"^(?:\}|[^\s#/].*[;}]$)")


class Change(NamedTuple):
    path: str
    line: int
    column: int
    old: str
    new: str
    text: str

    def __str__(self):
        return f"{self.path}:{self.line} `{self.old.strip()}` to `{self.new.strip()}` in `{self.text}`"


def changes(path, source, lines=None):
    """Every rule change to try in a file, or only those on the given line numbers."""
    in_test_item = False
    for number, text in enumerate(source.split("\n"), 1):
        if in_test_item or (TESTS_BEGIN.match(text) and not text.startswith(" ")):
            if TEST_MODULE.match(text):
                return
            # A test-only declaration or function may come before the rules, so only skip as far as it goes.
            in_test_item = not ITEM_ENDS.match(text)
            continue
        if (lines is not None and number not in lines) or text.strip().startswith(NOT_A_RULE):
            continue
        constant = CONSTANT.match(text)
        if constant:
            value = constant.group(1)
            larger = str(float(value.replace("_", "")) * 3 + 1) if "." in value else str(int(value) * 3 + 1)
            yield Change(path, number, constant.start(1), value, larger, text.strip())
            continue
        for old, new in FLIPS:
            start = text.find(old)
            while start >= 0:
                before = text[:start]
                # An operator inside a string or a trailing comment isn't a rule.
                if before.count('"') % 2 == 0 and "//" not in before:
                    yield Change(path, number, start, old, new, text.strip())
                start = text.find(old, start + 1)


def is_test(path):
    return "/tests/" in path or path.endswith("tests.rs") or "/test_" in path


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True, encoding="utf-8").stdout


def changed_lines(diff):
    """New line numbers per file in a `git diff -U0`."""
    found, path = {}, None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
        elif line.startswith("@@ ") and path:
            start, _, count = line.split("+", 1)[1].split(" ", 1)[0].partition(",")
            found.setdefault(path, set()).update(range(int(start), int(start) + int(count or 1)))
    return found


def package_of(path):
    """The rule owner a file belongs to, as (folder, package name)."""
    for pattern in OWNERS:
        for folder in ROOT.glob(pattern):
            relative = folder.relative_to(ROOT).as_posix()
            if path.startswith(f"{relative}/src/"):
                return tomllib.loads((folder / "Cargo.toml").read_text(encoding="utf-8"))["package"]["name"]
    return None


def candidates(since, packages):
    """Rule changes to try, by package."""
    if since:
        # A moved rule counts as changed: its tests have to move with it.
        selected = changed_lines(git("diff", "-U0", "--no-renames", since, "--", "crates"))
    else:
        selected = dict.fromkeys(git("ls-files", "crates").splitlines())
    found = {}
    for path, lines in sorted(selected.items()):
        package = path.endswith(".rs") and not is_test(path) and package_of(path)
        if package and (not packages or package in packages) and (ROOT / path).is_file():
            found.setdefault(package, []).extend(changes(path, (ROOT / path).read_text(encoding="utf-8"), lines))
    return {package: rules for package, rules in found.items() if rules}


def copy_checkout(destination):
    for name in git("ls-files", "--cached", "--others", "--exclude-standard", "-z").split("\0"):
        if name and (ROOT / name).is_file():
            (destination / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, destination / name)


def run_tests(tree, package, seconds):
    """What the owner's tests say: passed, noticed or didn't compile."""
    # A rule behind a feature that is off isn't compiled, so no test could notice it.
    command = ["cargo", "test", "--locked", "-p", package, "--lib", "--all-features"]
    environment = {**os.environ, "CARGO_TARGET_DIR": str(tree.parent / "target"), "CARGO_TERM_COLOR": "never"}
    try:
        done = subprocess.run(command, cwd=tree, env=environment, capture_output=True, encoding="utf-8",
                              errors="replace", timeout=seconds)
    except subprocess.TimeoutExpired:
        return "noticed", "the tests never finished"  # A flipped loop condition.
    output = done.stdout + done.stderr
    if done.returncode == 0:
        return "passed", output
    return ("didn't compile" if "could not compile" in output else "noticed"), output


def try_change(tree, package, change, seconds):
    path = tree / change.path
    original = path.read_text(encoding="utf-8")
    lines = original.split("\n")
    text = lines[change.line - 1]
    assert text.startswith(change.old, change.column), f"{change} moved"
    lines[change.line - 1] = text[:change.column] + change.new + text[change.column + len(change.old):]
    path.write_text("\n".join(lines), encoding="utf-8")
    try:
        return run_tests(tree, package, seconds)[0]
    finally:
        path.write_text(original, encoding="utf-8")


def report(package, tried, total):
    outcomes = [outcome for _, outcome in tried]
    unnoticed = [change for change, outcome in tried if outcome == "passed"]
    counted = len(outcomes) - outcomes.count("didn't compile")
    yield f"### {package}: its tests noticed {counted - len(unnoticed)} of {counted} rule changes"
    if len(tried) < total:
        yield f"\nTried {len(tried)} of {total}, picked at random."
    if unnoticed:
        yield "\nNo test noticed:\n"
        yield from (f"- {change}" for change in unnoticed)
    yield ""


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--since", metavar="COMMIT", help="only rules on lines changed since this commit")
    parser.add_argument("--package", action="append", help="only this package (repeatable)")
    parser.add_argument("--most", type=int, default=40, help="changes to try in each package (default 40)")
    parser.add_argument("--minutes", type=float, default=60, help="stop trying after this long (default 60)")
    parser.add_argument("--seed", default="culprit", help="picks the random sample")
    options = parser.parse_args()
    if not options.since and not options.package:
        parser.error("give --since or --package")
    found = candidates(options.since, options.package)
    if not found:
        print("No rule changed." if options.since else "No rules found. Check the package name.")
        return 0 if options.since else 1
    written = []
    end = time.monotonic() + options.minutes * 60
    with tempfile.TemporaryDirectory(prefix="culprit-rules-") as folder:
        tree = Path(folder) / "tree"
        copy_checkout(tree)
        for position, (package, rules) in enumerate(found.items()):
            # Each package gets an even share of the time that is left.
            stop = time.monotonic() + (end - time.monotonic()) / (len(found) - position)
            outcome, output = run_tests(tree, package, None)
            if outcome != "passed":
                print(output[-4000:], file=sys.stderr)
                print(f"{package}: its own tests must pass before a rule can be changed.", file=sys.stderr)
                return 1
            started = time.monotonic()
            run_tests(tree, package, None)
            seconds = max(120, 20 * (time.monotonic() - started))
            tried = []
            for change in random.Random(options.seed).sample(rules, min(options.most, len(rules))):
                if tried and time.monotonic() > stop:
                    break
                tried.append((change, try_change(tree, package, change, seconds)))
                print(f"{tried[-1][1]:15} {change}", file=sys.stderr, flush=True)
            written += report(package, sorted(tried), len(rules))
    print("\n".join(written))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as file:
            file.write("\n".join(written) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
