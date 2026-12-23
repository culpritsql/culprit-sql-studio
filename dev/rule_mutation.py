#!/usr/bin/env python3
"""Does the owner notice when one of its rules changes?

Flips one comparison or constant at a time and runs only that package's own tests. A change that no test notices is
printed. This is a report: it fails only when it can't measure. Your files are copied first and never edited.

    python3 -B dev/rule_mutation.py --since origin/main               # rules on lines changed since a commit
    python3 -B dev/rule_mutation.py --package culprit-checks          # a random sample of one package's rules
    python3 -B dev/rule_mutation.py --answers                         # every engine's answers in Core

`--answers` fails when a test is missing. An engine that stops answering one of Core's questions looks the same as an
engine that never could, so nothing breaks. This silences each answer in turn, and one of Core's tests has to notice.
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

CORE = "culprit-core"
ENGINE_FACT = re.compile(r"^impl(?:<.*?>)? (?:[^{\n]* for )?(?:crate::facts::)?EngineFact \{\n(.*?)^\}\n", re.M | re.S)
METHOD = re.compile(r"^    (?:pub(?:\([a-z]+\))? )?fn (\w+)([^{]*?\bself\b[^{]*?) \{\n(.*?)^    \}\n", re.M | re.S)
ENGINE = re.compile(r"\b(?:Self|EngineFact)::([A-Z]\w+)\((?!_\))")
# Core asks a fact through `ask!`, which names the engines of each group once. What `RequiredAnswers` lists is asked of
# every engine.
ASKED = re.compile(r"\bask!\(\s*(\w+),\s*self,\s*\|fact\|\s*(?:RequiredAnswers::(\w+))?")
GROUP = re.compile(r"\((\w+), \$\(\$ask:tt\)\+\) => \{ ask!\(@ \[([\w ]+)\]")
REQUIRED = re.compile(r"^impl RequiredAnswers for ([A-Z][a-z]+)Fact\b[^{]*\{\n(.*?)^\}\n", re.M | re.S)
SAYS_NOTHING = ("", "None", "Ok(())", "FactShareDisposition::Keep")
# Every answer whose nothing isn't clear from its type alone.
NOTHING = {
    "FactShareDisposition": "FactShareDisposition::Keep",
    "crate::telemetry::TelemetryCollection": "crate::telemetry::TelemetryCollection::Snapshot(snapshot.dataset)",
}
# Added to the copy of Core. The first run notes which test asks which engine what. Later runs silence one answer.
SWITCH = """
pub(crate) fn silenced(engine: culprit_model::EngineId, question: &str) -> bool {
    use std::io::Write;
    let answer = format!("{engine}.{question}");
    if let Some(notes) = std::env::var_os("CULPRIT_ANSWER_NOTES") {
        let test = std::thread::current().name().unwrap_or("?").to_owned();
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(notes).unwrap();
        file.write_all(format!("{answer} {test}\\n").as_bytes()).unwrap();
    }
    std::env::var("CULPRIT_SILENCED").is_ok_and(|silenced| silenced == answer)
}
"""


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


def run_tests(tree, package, seconds, only=(), variables=None):
    """What the owner's tests say: passed, noticed or didn't compile."""
    # A rule behind a feature that is off isn't compiled, so no test could notice it.
    command = ["cargo", "test", "--locked", "-p", package, "--lib", "--all-features", "--", *only]
    environment = {**os.environ, "CARGO_TARGET_DIR": str(tree.parent / "target"), "CARGO_TERM_COLOR": "never",
                   **(variables or {})}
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


def nothing(answer):
    """What an answer of this type looks like when the engine has none, or None if its absence is an error."""
    fallible = re.fullmatch(r"(?:culprit_model::(?:error::)?)?Result<(.*)>", answer, re.S)
    if fallible:
        plain = fallible.group(1) == "()" or fallible.group(1).startswith("Option<")
        return f"Ok({nothing(fallible.group(1))})" if plain else None
    if answer.startswith(("Option<", "Vec<")):
        return "None" if answer.startswith("O") else "Vec::new()"
    return {"()": "()", "bool": "false", "culprit_model::EngineId": None, **NOTHING}[answer]


def answered_by(sources):
    """The engines in each group of questions, and the engines that have something to say to each required one."""
    named = {}
    for source in sources:
        named.update((group, engines.split()) for group, engines in GROUP.findall(source))
        for engine, answers in REQUIRED.findall(source):
            for question, _, body in METHOD.findall(answers):
                if body.strip() not in SAYS_NOTHING:
                    named.setdefault(f"required {question}", []).append(engine)
    return named


def silence(source, named):
    """The source with a switch at the start of every answer, and the (engine, question) pairs it can silence."""
    pairs, edited = [], source
    for block in ENGINE_FACT.findall(source):
        asked = block
        for question, signature, body in METHOD.findall(block):
            engines = set(ENGINE.findall(body))
            for group, required in ASKED.findall(body):
                engines.update(named[f"required {required}" if required else group])
            answer = "()" if signature.endswith(")") else signature.rsplit(") -> ", 1)[1]
            if engines and (empty := nothing(answer)):
                pairs += [(engine.lower(), question) for engine in sorted(engines)]
                switch = f'        if crate::silenced(self.engine(), "{question}") {{\n            return {empty};\n        }}\n'
                start = f"fn {question}{signature} {{\n"
                assert asked.count(start) == 1, f"two methods named {question}"
                asked = asked.replace(start, start + switch)
        edited = edited.replace(block, asked)
    return edited, pairs


def silent_answers(tree):
    """Every (engine, question) that Core's tests don't miss, and how many there are."""
    pairs = []
    core = {path: path.read_text(encoding="utf-8") for path in sorted(tree.glob(f"crates/{CORE}/src/**/*.rs"))
            if not is_test(path.relative_to(tree).as_posix())}
    named = answered_by(core.values())
    for path, source in core.items():
        edited, found = silence(source, named)
        path.write_text(edited, encoding="utf-8")
        pairs += found
    with (tree / f"crates/{CORE}/src/lib.rs").open("a", encoding="utf-8") as library:
        library.write(SWITCH)
    notes = tree.parent / "notes"
    outcome, output = run_tests(tree, CORE, None, variables={"CULPRIT_ANSWER_NOTES": str(notes)})
    if outcome != "passed":
        sys.exit(f"{output[-4000:]}\n{CORE}: its own tests must pass before an answer can be silenced.")
    asked = {}
    for note in set(notes.read_text(encoding="utf-8").splitlines()):
        answer, test = note.split(" ", 1)
        asked.setdefault(answer, set()).add(test)
    missed = []
    for engine, question in sorted(pairs):
        answer = f"{engine}.{question}"
        tests = sorted(asked.get(answer, ()))
        noticed = tests and run_tests(tree, CORE, 600, ["--exact", *tests], {"CULPRIT_SILENCED": answer})[0] == "noticed"
        print(f"{'noticed' if noticed else 'silent':8} {answer} (asked by {len(tests)} tests)", file=sys.stderr, flush=True)
        if not noticed:
            missed.append(answer)
    return missed, len(pairs)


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
    parser.add_argument("--answers", action="store_true", help="silence each engine's answers in Core, one at a time")
    parser.add_argument("--most", type=int, default=40, help="changes to try in each package (default 40)")
    parser.add_argument("--minutes", type=float, default=60, help="stop trying after this long (default 60)")
    parser.add_argument("--seed", default="culprit", help="picks the random sample")
    options = parser.parse_args()
    if options.answers:
        with tempfile.TemporaryDirectory(prefix="culprit-answers-") as folder:
            tree = Path(folder) / "tree"
            copy_checkout(tree)
            missed, total = silent_answers(tree)
        print("\n".join(f"{answer}: no test in {CORE} notices when this engine stops answering." for answer in missed)
              or f"Core's tests notice when any of {total} engine answers goes silent.")
        return bool(missed)
    if not options.since and not options.package:
        parser.error("give --since, --package or --answers")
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
