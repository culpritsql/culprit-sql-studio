#!/usr/bin/env python3
"""Does the owner notice when one of its rules changes?

Flips one comparison or constant at a time and runs only that package's own tests. Your files are copied first and never
edited.

    python3 -B dev/rule_mutation.py --since origin/main               # rules on lines changed since a commit
    python3 -B dev/rule_mutation.py --state changed-rules.json        # the same, and it goes on where it stopped before
    python3 -B dev/rule_mutation.py --package culprit-checks          # a random sample of one package's rules
    python3 -B dev/rule_mutation.py --answers                         # every engine's answers in Core

The first two fail when no test notices a change, unless `rule_mutation.toml` lists it with a reason. Rules that changed
before that file was added aren't asked for. What there was no time for is named. `--state` keeps it in the file, so the
next run tries it, and only a run that has nothing left moves the starting point. With `--since` as well, the starting
point stays, and the file only keeps what is done. The random sample only reports.

`--answers` fails when a test is missing. An engine that stops answering one of Core's questions looks the same as an
engine that never could, so nothing breaks. This silences each answer in turn, and one of Core's tests has to notice.
"""
import argparse
from collections import Counter
import hashlib
import json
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
SURVIVORS = "dev/rule_mutation.toml"
# The packages that decide what Culprit says about a database, what it hides, or which reads go on after a failure.
OWNERS = ("crates/culprit-checks", "crates/culprit-check-kit", "crates/culprit-plans", "crates/engines/*/knowledge",
          "crates/engines/*/portable", "crates/culprit-model", "crates/culprit-protocol", "crates/culprit-evidence",
          "crates/culprit-synthesis", "crates/culprit-core", "crates/culprit-pgwire-host")
# One change in Core takes about two minutes, because it joins every engine. So the check that fails only asks for this
# many of its changed rules, always the same ones, and names the others. The weekly sample is picked from all of them.
SAMPLED = {"culprit-core": 5}
# Every other package, by the reason why its rules aren't tried. A new package has to be in one of the two lists.
LEFT_OUT = {
    "It is built on Core, so one change takes even longer there. Only its own tests cover what it hides.": (
        "crates/culprit-workspace",),
    "It describes or decodes data, and decides nothing about it.": (
        "crates/culprit-portable-roster", "crates/culprit-querylog", "crates/culprit-model/engine-owners-derive"),
    "It decides how to talk to a server or a file, not what the answer means.": (
        "crates/engines/*/provider", "crates/engines/*/host", "crates/culprit-provider-contract",
        "crates/authentication/*", "crates/culprit-admission", "crates/culprit-cloud", "crates/culprit-driver-stream",
        "crates/culprit-http", "crates/culprit-pgwire", "crates/culprit-process", "crates/culprit-read",
        "crates/culprit-warehouse", "crates/notify/*", "crates/recovery/*", "crates/telemetry/*"),
    "It decides when to collect and what to run, not what a finding says.": (
        "crates/culprit-collector", "crates/culprit-native-collector", "crates/culprit-workspace/*"),
    "It is generated and only joins what the engines say. `--answers` silences each of these answers.": (
        "crates/culprit-knowledge-roster",),
    "It shows what the others decided.": (
        "crates/culprit-archive-web", "crates/culprit-cli", "crates/culprit-mcp", "crates/culprit-wasm"),
}
FLIPS = ((" >= ", " < "), (" <= ", " > "), (" > ", " <= "), (" < ", " >= "), (" == ", " != "), (" != ", " == "),
         (" && ", " || "), (" || ", " && "), (".is_some()", ".is_none()"), (".is_none()", ".is_some()"))
CONSTANT = re.compile(r"\s*(?:pub(?:\([a-z]+\))? )?const \w+: (?:f64|u32|u64|i64|usize) = ([\d_]+(?:\.[\d_]+)?)")
NOT_A_RULE = ("//", "#", "use ", "where", "impl", "assert", "debug_assert")
TESTS_BEGIN = re.compile(r"^\s*#\[cfg\((?:all\()?test\b")
TEST_MODULE = re.compile(r"^(?:pub(?:\([a-z]+\))? )?mod \w+ \{$")
ITEM_ENDS = re.compile(r"^(?:\}|[^\s#/].*[;}]$)")

CORE = "culprit-core"
# Says which engines each group of questions is asked of.
ROSTER = "crates/culprit-knowledge-roster/src/lib.rs"
ENGINE_FACT = re.compile(r"^impl(?:<.*?>)? (?:[^{\n]* for )?(?:crate::facts::)?EngineFact \{\n(.*?)^\}\n", re.M | re.S)
METHOD = re.compile(r"^    (?:pub(?:\([a-z]+\))? )?fn (\w+)([^{]*?\bself\b[^{]*?) \{\n(.*?)^    \}\n", re.M | re.S)
ENGINE = re.compile(r"\b(?:Self|EngineFact)::([A-Z]\w+)\((?!_\))")
# Core asks a fact through `ask!`, and the roster names the engines of each group. `RequiredAnswers` is asked of every one.
ASKED = re.compile(r"\bask!\(\s*(\w+),\s*self,\s*\|(?:fact|own)\|\s*(?:RequiredAnswers::(?:<\w+>::)?(\w+))?")
GROUP = re.compile(r"^    \((\w+), \[\$\(\$union:tt\)\+\], [^{]*\) => \{\n(.*?)^    \};\n", re.M | re.S)
GROUPED = re.compile(r"\$\(\$union\)\+::(\w+)\(\$fact\) => \$answer")
TRAIT = re.compile(r"^impl(?:<[^{]*?>)? (\w+)(?:<[^{]*?>)?\s+for ([A-Z][a-z]+)Fact\b[^{]*\{\n(.*?)^\}\n", re.M | re.S)
SAYS_NOTHING = ("", "None", "false", "Ok(())", "Ok(None)", "Ok(vec![])", "FactShareDisposition::Keep")
# Every answer whose nothing isn't clear from its type alone.
NOTHING = {
    "Extent": "Extent::default()",
    "FactShareDisposition": "FactShareDisposition::Keep",
    "TelemetryCollection": "TelemetryCollection::Snapshot(snapshot.dataset)",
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
        return f"{self.path}:{self.line} {self.flip}"

    @property
    def flip(self):
        return f"`{self.old.strip()}` to `{self.new.strip()}` in `{self.text}`"

    @property
    def rule(self):
        """Its name in the list of survivors. It has no line number, because lines move."""
        return f"{self.path} {self.flip}"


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


def name_once(rules):
    """Each change's name in the state file. Changes that read the same have none, so they are tried again."""
    names = [f"{change.rule} at {change.column}" for change in rules]
    counts = Counter(names)
    return {change: name for change, name in zip(rules, names) if counts[name] == 1}


def fixed_sample(package, rules):
    """The changed rules to ask for, and the others. A rule's place doesn't depend on what else changed."""
    ranked = sorted(rules, key=lambda change: hashlib.sha256(change.rule.encode()).digest())
    asked = set(ranked[:SAMPLED.get(package, len(rules))])
    return [change for change in rules if change in asked], [change for change in rules if change not in asked]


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
    # Two runs differ in one line, so most of the last build can be kept.
    environment = {**os.environ, "CARGO_TARGET_DIR": str(tree.parent / "target"), "CARGO_TERM_COLOR": "never",
                   "CARGO_INCREMENTAL": "1", "CARGO_PROFILE_DEV_DEBUG": "0", **(variables or {})}
    try:
        done = subprocess.run(command, cwd=tree, env=environment, capture_output=True, encoding="utf-8",
                              errors="replace", timeout=seconds)
    except subprocess.TimeoutExpired:
        return "noticed", "the tests never finished"  # A flipped loop condition.
    output = done.stderr + done.stdout  # The end counts: Cargo names a failed test on the standard output.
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
    if fallible := re.fullmatch(r"(?:culprit_model::(?:error::)?)?Result<(.*)>", answer, re.S):
        plain = fallible.group(1) == "()" or fallible.group(1).startswith(("Option<", "Vec<"))
        return f"Ok({nothing(fallible.group(1))})" if plain else None
    if answer.startswith(("Option<", "Vec<")):
        return "None" if answer.startswith("O") else "Vec::new()"
    return {"()": "()", "bool": "false", "culprit_model::EngineId": None, **NOTHING}[answer]


def says_nothing(body):
    """Whether an answer does nothing, even if it lists every kind of fact so that a new kind doesn't compile."""
    body = re.sub(r"//.*", "", body)
    body = re.sub(r"\blet [\w:]+\(_\) = self;", "", body)
    body = re.sub(r"\bmatch self \{(?:[^=]*=> \{\},?)+\s*\}", "", body)
    return body.strip() in SAYS_NOTHING


def answered_by(sources):
    """The engines in each group, those that answer a question of a trait, and those with nothing to say to it."""
    named = {}
    for source in sources:
        named.update((group, GROUPED.findall(arms)) for group, arms in GROUP.findall(source))
        for trait, engine, answers in TRAIT.findall(source):
            for question, _, body in METHOD.findall(answers):
                kind = "nothing" if says_nothing(body) else trait
                named.setdefault(f"{kind} {question}", []).append(engine)
    return named


def owners_sources(tree):
    """Where the engines answer what Core passes on, and the roster."""
    return [path.read_text(encoding="utf-8") for path in [*tree.glob("crates/engines/*/knowledge/src/**/*.rs"), tree / ROSTER]
            if not is_test(path.relative_to(tree).as_posix())]


def silence(source, named):
    """The source with a switch at the start of every answer, and the (engine, question) pairs it can silence."""
    pairs, edited = [], source
    for block in ENGINE_FACT.findall(source):
        asked = block
        for question, signature, body in METHOD.findall(block):
            engines = set(ENGINE.findall(body))
            for group, required in ASKED.findall(body):
                asked_of = named[f"RequiredAnswers {required}" if required else group]
                engines.update(set(asked_of) - set(named.get(f"nothing {question}", ())))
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
    named = answered_by([*core.values(), *owners_sources(tree)])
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


def measure(found, minutes, after_each=lambda *_: None):
    """Try the changes until the time is up: each package with its (change, outcome) pairs and the changes left over."""
    end = time.monotonic() + minutes * 60
    with tempfile.TemporaryDirectory(prefix="culprit-rules-") as folder:
        tree = Path(folder) / "tree"
        copy_checkout(tree)
        for position, (package, rules) in enumerate(found.items()):
            tried = []
            if not position or time.monotonic() < end:
                outcome, output = run_tests(tree, package, None)
                if outcome != "passed":
                    sys.exit(f"{output[-4000:]}\n{package}: its own tests must pass before a rule can be changed.")
                started = time.monotonic()
                run_tests(tree, package, None)
                seconds = max(120, 20 * (time.monotonic() - started))
                for change in rules:
                    if tried and time.monotonic() > end:
                        break
                    started = time.monotonic()
                    outcome = try_change(tree, package, change, seconds)
                    tried.append((change, outcome))
                    after_each(change, outcome)
                    print(f"{outcome:15} {time.monotonic() - started:4.0f} s  {change}", file=sys.stderr, flush=True)
            yield package, tried, rules[len(tried):]


def headline(package, tried):
    outcomes = [outcome for _, outcome in tried]
    counted = len(outcomes) - outcomes.count("didn't compile")
    return f"### {package}: its tests noticed {outcomes.count('noticed')} of {counted} rule changes"


def bullets(title, changes):
    return [f"\n{title}\n", *(f"- {change}" for change in changes)] if changes else []


def publish(lines, pending=()):
    """Keep the full queue in the job log without crowding test failures out of the step summary."""
    print("\n".join([*lines, *bullets("Not tried yet, the next run does it:", pending)]))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as file:
            file.write("\n".join(lines) + "\n")
            if pending:
                file.write(f"Remaining rule changes for the next run: {len(pending)}. See the job log for the list.\n\n")


def report_sample(package, most, seed, minutes):
    """How many of one package's rules its tests hold in place, from a random sample."""
    found = candidates(None, [package])
    if not found:
        sys.exit(f"{package}: no rules found. Check the package name.")
    sample = {package: random.Random(seed).sample(found[package], min(most, len(found[package])))}
    for _, tried, _ in measure(sample, minutes):
        missed = sorted(change for change, outcome in tried if outcome == "passed")
        publish([headline(package, tried), f"\nTried {len(tried)} of {len(found[package])}, picked at random.",
                 *bullets("No test noticed:", missed), ""])


def starting_point(since):
    """The commit to compare with. Rules that changed before the list of survivors was added aren't asked for."""
    added = git("log", "--diff-filter=A", "--format=%H", "--", SURVIVORS).split()
    first = added[-1] if added else git("rev-parse", "HEAD").strip()
    if since is None:
        return first
    before = subprocess.run(["git", "-C", str(ROOT), "merge-base", "--is-ancestor", since, first], capture_output=True)
    return first if before.returncode == 0 else git("rev-parse", "--verify", f"{since}^{{commit}}").strip()


def check_changed(since, packages, state, minutes):
    """Whether a changed rule has no test and no reason. The state file keeps what is left for the next run."""
    earlier = json.loads(state.read_text(encoding="utf-8")) if state and state.is_file() else {}
    done, stays = set(earlier.get("done", ())), since is not None
    since = starting_point(since or earlier.get("since"))
    listed = {entry["rule"]: entry["reason"]
              for entry in tomllib.loads((ROOT / SURVIVORS).read_text(encoding="utf-8")).get("survivor", ())}
    found, names = {}, {}
    for package, changed in candidates(since, packages).items():
        names |= name_once(changed)
        rules, others = fixed_sample(package, changed)
        if others:
            publish(bullets(f"Not asked for, because a change in {package} takes so long:", others))
        if left := [change for change in rules if names.get(change) not in done]:
            found[package] = left

    def keep(**now):
        if state:
            text = json.dumps({"since": since, "done": sorted(done)} | now, indent=1)
            state.write_text(f"{text}\n", encoding="utf-8")

    def after_each(change, outcome):
        settled = outcome == "didn't compile" or (outcome == "passed") == (change.rule in listed)
        if settled and change in names:
            done.add(names[change])
            keep()

    keep()
    missed, needless, waiting = [], [], 0
    # The packages with the fewest changes come first and the slow ones last, so a run that is cut short has asked most.
    fewest_first = dict(sorted(found.items(), key=lambda item: (item[0] in SAMPLED, len(item[1]))))
    for package, tried, left in measure(fewest_first, minutes, after_each):
        survived = [change for change, outcome in tried if outcome == "passed"]
        unlisted = [change for change in survived if change.rule not in listed]
        publish([headline(package, tried), *bullets("No test noticed:", unlisted),
                 *bullets("No test noticed, and the list says why:",
                          [f"{change}: {listed[change.rule]}" for change in survived if change.rule in listed]),
                 ""], pending=left)
        missed += unlisted
        needless += [change for change, outcome in tried if outcome == "noticed" and change.rule in listed]
        waiting += len(left)
    if missed:
        rules = dict.fromkeys(change.rule for change in missed)
        publish(["Write a test in the rule's own package. If no test can notice the change, or none should, add it to "
                 f"{SURVIVORS} with the reason:\n", "```toml",
                 *(f"[[survivor]]\nrule = '''{rule}'''\nreason = \"\"" for rule in rules), "```"])
    if needless:
        publish(bullets(f"A test notices these now. Take them out of {SURVIVORS}:", needless))
    if not missed and not needless and not waiting:
        if not stays:
            keep(since=git("rev-parse", "HEAD").strip(), done=[])
        publish([f"Every rule that changed since {since[:10]} has a test that notices, or a reason."])
    return bool(missed or needless)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--since", metavar="COMMIT", help="check the rules on lines changed since this commit")
    parser.add_argument("--state", type=Path, metavar="FILE", help="check what this file says is left, and update it")
    parser.add_argument("--package", action="append", help="only this package (repeatable)")
    parser.add_argument("--packages", action="store_true", help="print the names of the packages with rules, as JSON")
    parser.add_argument("--answers", action="store_true", help="silence each engine's answers in Core, one at a time")
    parser.add_argument("--most", type=int, default=40, help="changes to try in a random sample (default 40)")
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
    if options.packages:
        print(json.dumps(sorted(candidates(None, None))))
    elif options.since or options.state:
        return check_changed(options.since, options.package, options.state, options.minutes)
    elif options.package:
        for package in options.package:
            report_sample(package, options.most, options.seed, options.minutes)
    else:
        parser.error("give --since, --state, --package, --packages or --answers")
    return 0


if __name__ == "__main__":
    sys.exit(main())
